import { lookup as dnsLookup } from "node:dns/promises";
import { isIP } from "node:net";

import { FetchLike } from "@modelcontextprotocol/sdk/shared/transport.js";
import { Agent, fetch as undiciFetch } from "undici";

import logger from "@/utils/logger";

/**
 * Destination validation for the mcp-proxy's REMOTE-URL transports (SSE and
 * STREAMABLE_HTTP).
 *
 * Those two branches take `url` off the request query and have the backend
 * open a connection to it, forwarding the caller's `Authorization` header and
 * the matched server row's stored headers. The route is admin-gated, but the
 * gate is a session cookie, and a `SameSite=Lax` cookie rides along on a
 * top-level GET — so any page an admin visits can name a destination and the
 * backend will connect to it from INSIDE the network, with whatever the
 * backend's own network position reaches. That is the whole vulnerability
 * class: server-side request forgery, blind but sufficient, with cloud
 * instance-metadata sitting at a fixed link-local address behind it.
 *
 * The fix is a destination check, not a registry check: the operator's
 * "point the Inspector at a new server and see if it works" flow has to keep
 * working, so this refuses by ADDRESS RANGE rather than by "is this row
 * already in the database". A URL whose host resolves anywhere on the public
 * internet still connects exactly as before.
 *
 * Two layers, because one is not enough:
 *  - `assertPublicMcpUrl` runs before the transport is constructed, so a
 *    hostile URL is refused before anything is opened.
 *  - `createGuardedFetch` re-runs the same check on EVERY request the
 *    transport makes, including redirect hops and — for SSE — the POST
 *    endpoint the remote server itself advertises in its `endpoint` event,
 *    which is remote-controlled input that never passes through the route
 *    handler at all.
 */

/**
 * One refusal string for every way a DESTINATION can fail this check: the host
 * does not resolve, resolves to nothing, or resolves (or is a literal) into a
 * range this posture refuses.
 *
 * Deliberately says nothing about WHICH of those rules refused and never
 * echoes the caller's URL. A caller who can tell "blocked because private"
 * from "blocked because it did not resolve" has a network-mapping oracle: the
 * difference between those two answers is exactly the information a blind
 * SSRF is trying to recover. The specific reason goes to the log, where an
 * operator debugging their own misconfiguration can read it, and the message
 * says so.
 *
 * It names the class of cause, which is true under both postures. It used to
 * add "Remote MCP servers must be reachable at a public address", which is
 * false for the pooled data plane (private ranges are allowed there, so its
 * destination refusals are a dead name or a never-a-backend range such as the
 * metadata address, CGNAT, multicast or a reserved block) and for every
 * refusal that was not about an address at all, so an operator debugging a
 * failed backend was pointed at the wrong cause.
 */
export const NOT_A_PERMITTED_TARGET =
  "The MCP server URL, or a URL it redirected to, is not a permitted destination: its host does not resolve, or resolves to an address range this gateway does not connect to. The gateway log records the specific reason.";

/*
 * Refusals decided by the URL TEXT alone, before any resolver is asked. Each
 * names its own cause, unlike the destination refusal above: the caller can
 * compute every one of them from the string they sent (or the redirect their
 * server returned) without the network, so naming them tells the caller
 * nothing about what lies behind the gateway. A resolver-dependent cause must
 * never get a message of its own; it belongs under NOT_A_PERMITTED_TARGET.
 */

/** The URL did not parse as an absolute URL. */
export const MCP_URL_NOT_PARSABLE =
  "The MCP server URL is not a valid absolute URL.";

/** The URL, or a redirect hop, uses a scheme other than http or https. */
export const MCP_URL_SCHEME_NOT_HTTP =
  "The MCP server URL, or a URL it redirected to, does not use http or https.";

/** The URL, or a redirect hop, has an empty host once normalised. */
export const MCP_URL_HAS_NO_HOST =
  "The MCP server URL, or a URL it redirected to, has no host.";

/** A redirect `Location` that does not parse against the request URL. */
export const REDIRECT_TARGET_NOT_PARSABLE =
  "The MCP server URL redirected to a target that is not a valid URL.";

/**
 * A 307 or 308 to another origin for a request that carries a body, refused.
 * Those statuses replay the method and the body, and the body is the caller's
 * request (a tool call's arguments), which belongs to the destination the
 * caller chose, not to wherever that destination points next.
 */
export const CROSS_ORIGIN_BODY_REDIRECT_REFUSED =
  "The MCP server URL redirected a request across origins, and its request body is not resent to another origin.";

/** A redirect chain that never terminates is refused rather than followed. */
export const TOO_MANY_REDIRECTS =
  "The MCP server URL redirected too many times.";

/**
 * A body that cannot be replayed onto a method-preserving redirect.
 *
 * Both transports here send JSON strings, so this is a guard against a future
 * caller that streams a body, not a live case.
 */
export const UNREPLAYABLE_REDIRECT_BODY =
  "The MCP server URL redirected a request whose body cannot be resent.";

/** A response body that exceeded the byte ceiling and was aborted. */
export const RESPONSE_TOO_LARGE =
  "The MCP server response exceeded the maximum allowed size.";

/**
 * A redirect to a different origin, refused rather than followed.
 *
 * Used only under `refuseCrossOriginRedirect` (the pooled data plane): a
 * trusted internal backend does not redirect the gateway to another origin,
 * so one that tries is answering a request with a hostile hop.
 */
export const CROSS_ORIGIN_REDIRECT_REFUSED =
  "The MCP server URL redirected across origins, which is not permitted here.";

/**
 * Default response-byte ceiling and dispatcher idle timeout, both env-tunable.
 *
 * The byte ceiling (100 MiB) is a memory-exhaustion backstop, not an
 * operational limit; a single JSON-RPC response never approaches it. The
 * timeout (300000 ms) matches undici's own default, made explicit and tunable;
 * it is the headers/body IDLE timeout, so it bounds a stalled upstream without
 * capping a long-lived active stream. Read per call rather than captured at
 * import so a value can be corrected without a rebuild and varied by a test,
 * matching `allowedHostsFromEnv`.
 */
const DEFAULT_MAX_RESPONSE_BYTES = 100 * 1024 * 1024;
const DEFAULT_REQUEST_TIMEOUT_MS = 300000;

const envPositiveInt = (name: string, fallback: number): number => {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === "") return fallback;
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
};

const maxResponseBytesFromEnv = (): number =>
  envPositiveInt("MCP_PROXY_MAX_RESPONSE_BYTES", DEFAULT_MAX_RESPONSE_BYTES);

const requestTimeoutMsFromEnv = (): number =>
  envPositiveInt("MCP_PROXY_REQUEST_TIMEOUT_MS", DEFAULT_REQUEST_TIMEOUT_MS);

interface Ipv4Range {
  readonly base: string;
  readonly prefix: number;
  /** Why this range is not a legitimate destination for a remote MCP server. */
  readonly why: string;
  /**
   * True for the private ranges where a trusted, operator-configured backend
   * legitimately lives (RFC 1918 and loopback). The `allowPrivate` posture
   * (used by the pooled data plane, whose targets are DB-configured internal
   * services, not caller-supplied) permits these while still refusing the
   * ranges that are never a real backend: the cloud metadata address, CGNAT,
   * multicast and the reserved blocks stay blocked in both postures.
   */
  readonly internalService?: boolean;
}

/**
 * Every IPv4 range that is not "somewhere on the public internet".
 *
 * 169.254.0.0/16 is the one with teeth — 169.254.169.254 is the instance
 * metadata endpoint on every major cloud, unauthenticated and answering to
 * whatever process can reach it. The RFC 1918 blocks and loopback are the rest
 * of the internal network. 100.64.0.0/10 is carrier-grade NAT, which is also
 * how several overlay/VPN products address their private fabric. Multicast and
 * the 240/4 reserved block (255.255.255.255 included) are never a destination
 * anyone meant to type.
 */
const BLOCKED_IPV4_RANGES: readonly Ipv4Range[] = [
  { base: "0.0.0.0", prefix: 8, why: "this-network / unspecified" },
  {
    base: "10.0.0.0",
    prefix: 8,
    why: "private (RFC 1918)",
    internalService: true,
  },
  { base: "100.64.0.0", prefix: 10, why: "carrier-grade NAT (RFC 6598)" },
  { base: "127.0.0.0", prefix: 8, why: "loopback", internalService: true },
  {
    base: "169.254.0.0",
    prefix: 16,
    why: "link-local, including the cloud instance-metadata address",
  },
  {
    base: "172.16.0.0",
    prefix: 12,
    why: "private (RFC 1918)",
    internalService: true,
  },
  {
    base: "192.0.0.0",
    prefix: 24,
    why: "IETF protocol assignments (RFC 6890)",
  },
  {
    base: "192.88.99.0",
    prefix: 24,
    why: "6to4 relay anycast (RFC 7526) — reaches a relay, not a server",
  },
  {
    base: "192.168.0.0",
    prefix: 16,
    why: "private (RFC 1918)",
    internalService: true,
  },
  {
    base: "198.18.0.0",
    prefix: 15,
    why: "benchmarking (RFC 2544) — several VPN/SD-WAN products address their private fabric here",
  },
  { base: "224.0.0.0", prefix: 4, why: "multicast" },
  { base: "240.0.0.0", prefix: 4, why: "reserved, including broadcast" },
];

/** Dotted quad to a 32-bit value, or null if it is not one. */
const ipv4ToInt = (address: string): number | null => {
  const octets = address.split(".");
  if (octets.length !== 4) return null;

  let value = 0;
  for (const octet of octets) {
    if (!/^\d{1,3}$/.test(octet)) return null;
    const parsed = Number(octet);
    if (parsed > 255) return null;
    value = value * 256 + parsed;
  }
  return value;
};

const inIpv4Range = (value: number, base: number, prefix: number): boolean => {
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (value & mask) >>> 0 === (base & mask) >>> 0;
};

const allZero = (bytes: Uint8Array, from: number, until: number): boolean => {
  for (let i = from; i < until; i += 1) {
    if (bytes[i] !== 0) return false;
  }
  return true;
};

const embeddedIpv4 = (bytes: Uint8Array, offset: number): string =>
  `${bytes[offset]}.${bytes[offset + 1]}.${bytes[offset + 2]}.${bytes[offset + 3]}`;

/**
 * Expand an IPv6 literal to its 16 bytes, or null if it is not one.
 *
 * `isIP` has already accepted the shape, so this only has to handle the two
 * legal spellings that make the text form non-uniform: `::` compression and a
 * trailing dotted quad.
 */
const ipv6ToBytes = (address: string): Uint8Array | null => {
  if (isIP(address) !== 6) return null;

  // "::ffff:127.0.0.1" carries its last four bytes as IPv4 text. Fold that
  // into two hextets first so the group parse below is uniform.
  let text = address;
  const dotted = /:((?:\d{1,3}\.){3}\d{1,3})$/.exec(text);
  if (dotted) {
    const embedded = ipv4ToInt(dotted[1]);
    if (embedded === null) return null;
    text =
      text.slice(0, dotted.index + 1) +
      ((embedded >>> 16) & 0xffff).toString(16) +
      ":" +
      (embedded & 0xffff).toString(16);
  }

  const [head, tail] = text.split("::");
  const headGroups = head ? head.split(":") : [];
  const tailGroups = tail ? tail.split(":") : [];

  let groups: string[];
  if (tail === undefined) {
    if (headGroups.length !== 8) return null;
    groups = headGroups;
  } else {
    const missing = 8 - headGroups.length - tailGroups.length;
    if (missing < 0) return null;
    groups = [
      ...headGroups,
      ...Array<string>(missing).fill("0"),
      ...tailGroups,
    ];
  }

  const bytes = new Uint8Array(16);
  for (let i = 0; i < 8; i += 1) {
    const group = parseInt(groups[i], 16);
    if (!Number.isFinite(group)) return null;
    bytes[i * 2] = (group >> 8) & 0xff;
    bytes[i * 2 + 1] = group & 0xff;
  }
  return bytes;
};

/**
 * Why an IPv6 address is not public, or null if it is.
 *
 * The four "unwrap" branches exist because IPv6 has four different ways to
 * write an IPv4 destination, and each one reaches the same internal host as
 * the plain v4 literal would. Judging the text form instead of the address it
 * denotes is how these checks get bypassed.
 */
const blockedIpv6Reason = (
  bytes: Uint8Array,
  allowPrivate: boolean,
): string | null => {
  // ::ffff:0:0/96 — IPv4-mapped. `http://[::ffff:127.0.0.1]` is loopback.
  if (allZero(bytes, 0, 10) && bytes[10] === 0xff && bytes[11] === 0xff) {
    const inner = isBlockedSsrfAddress(embeddedIpv4(bytes, 12), allowPrivate);
    return inner ? `IPv4-mapped ::ffff:0:0/96 -> ${inner}` : null;
  }

  // ::ffff:0:0:0/96 — the IPv4-TRANSLATED form (SIIT, RFC 2765). Same idea as
  // the mapped form one hextet to the left, and mutually exclusive with it
  // because that one requires bytes 8-9 to be zero.
  if (
    allZero(bytes, 0, 8) &&
    bytes[8] === 0xff &&
    bytes[9] === 0xff &&
    allZero(bytes, 10, 12)
  ) {
    const inner = isBlockedSsrfAddress(embeddedIpv4(bytes, 12), allowPrivate);
    return inner ? `IPv4-translated ::ffff:0:0:0/96 -> ${inner}` : null;
  }

  // ::/96 — the deprecated IPv4-compatible form. `::` and `::1` live in this
  // prefix but are the unspecified and loopback addresses, not v4 wrappers.
  if (allZero(bytes, 0, 12)) {
    if (allZero(bytes, 12, 15) && bytes[15] <= 1) {
      // `::` (unspecified) is never a real backend and stays blocked in both
      // postures; `::1` (loopback) is where an internal backend can live, so
      // the allowPrivate posture permits it.
      if (bytes[15] === 0) return "::/128 unspecified";
      return allowPrivate ? null : "::1/128 loopback";
    }
    const inner = isBlockedSsrfAddress(embeddedIpv4(bytes, 12), allowPrivate);
    return inner ? `IPv4-compatible ::/96 -> ${inner}` : null;
  }

  // 64:ff9b:1::/48 — the LOCAL-USE NAT64 prefix (RFC 8215). Unlike the
  // well-known prefix below, the embedded v4 sits at a position that depends on
  // the deployed prefix length, so there is nothing dependable to unwrap and
  // judge. It is refused wholesale: a local NAT64 prefix exists precisely to
  // reach the local v4 network.
  if (
    bytes[0] === 0x00 &&
    bytes[1] === 0x64 &&
    bytes[2] === 0xff &&
    bytes[3] === 0x9b &&
    bytes[4] === 0x00 &&
    bytes[5] === 0x01
  ) {
    return "64:ff9b:1::/48 local-use NAT64";
  }

  // 64:ff9b::/96 — the well-known NAT64 prefix. A NAT64 gateway forwards to
  // the embedded v4, so this is a second route to the same internal hosts.
  if (
    bytes[0] === 0x00 &&
    bytes[1] === 0x64 &&
    bytes[2] === 0xff &&
    bytes[3] === 0x9b &&
    allZero(bytes, 4, 12)
  ) {
    const inner = isBlockedSsrfAddress(embeddedIpv4(bytes, 12), allowPrivate);
    return inner ? `NAT64 64:ff9b::/96 -> ${inner}` : null;
  }

  // 2002::/16 — 6to4 carries the v4 site address in the next four bytes.
  if (bytes[0] === 0x20 && bytes[1] === 0x02) {
    const inner = isBlockedSsrfAddress(embeddedIpv4(bytes, 2), allowPrivate);
    return inner ? `6to4 2002::/16 -> ${inner}` : null;
  }

  if (bytes[0] === 0xff) return "ff00::/8 multicast";
  if (bytes[0] === 0xfe && (bytes[1] & 0xc0) === 0x80) {
    return "fe80::/10 link-local";
  }
  if (bytes[0] === 0xfe && (bytes[1] & 0xc0) === 0xc0) {
    return "fec0::/10 site-local (deprecated)";
  }
  // fc00::/7 unique local is the IPv6 analogue of RFC 1918: an internal
  // backend can live here, so the allowPrivate posture permits it.
  if ((bytes[0] & 0xfe) === 0xfc) {
    return allowPrivate ? null : "fc00::/7 unique local";
  }

  return null;
};

/**
 * Why this address is not a public destination, or null if it is one.
 *
 * Anything that is not a recognisable IP literal is REFUSED rather than
 * passed. The only callers hand this either a URL host that `isIP` already
 * accepted or a string a resolver returned, so an unrecognisable value means
 * an assumption broke — and the safe reading of a broken assumption on this
 * path is "block".
 *
 * `allowPrivate` (default false) permits the private ranges where a trusted,
 * operator-configured backend legitimately lives (RFC 1918, loopback, and
 * their IPv6 unique-local/loopback/mapped forms). It NEVER relaxes the ranges
 * that are never a real backend: the cloud metadata address, CGNAT, multicast,
 * the unspecified address and the reserved blocks stay blocked either way.
 */
export const isBlockedSsrfAddress = (
  address: string,
  allowPrivate: boolean = false,
): string | null => {
  const family = isIP(address);

  if (family === 4) {
    const value = ipv4ToInt(address);
    if (value === null) return "unparsable IPv4 address";

    for (const range of BLOCKED_IPV4_RANGES) {
      const base = ipv4ToInt(range.base);
      if (base !== null && inIpv4Range(value, base, range.prefix)) {
        if (allowPrivate && range.internalService) return null;
        return `${range.base}/${range.prefix} ${range.why}`;
      }
    }
    return null;
  }

  if (family === 6) {
    const bytes = ipv6ToBytes(address);
    if (!bytes) return "unparsable IPv6 address";
    return blockedIpv6Reason(bytes, allowPrivate);
  }

  return "not a recognisable IP address";
};

/**
 * Reduce a host to the form the allowlist and the resolver both agree on.
 *
 * `URL.hostname` keeps the brackets on an IPv6 literal, and a trailing dot
 * names the same host in DNS as the form without one — so `example.com.` must
 * not be a way to look different from `example.com` to an allowlist while
 * resolving identically.
 */
const normalizeHostname = (value: string): string => {
  let host = value.trim().toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  while (host.endsWith(".")) host = host.slice(0, -1);
  return host;
};

/**
 * Hosts exempted from the range check, from `MCP_PROXY_URL_ALLOWED_HOSTS`.
 *
 * Read on every call rather than captured at import: this module is imported
 * by a router, and a value frozen at import time is one that cannot be
 * corrected without a rebuild, nor varied by a test.
 *
 * Empty by default. The default posture is block-internal / allow-public, and
 * this exists only for the deployment that genuinely fronts an MCP server on
 * a private address — most visibly the one running with
 * `TRANSFORM_LOCALHOST_TO_DOCKER_INTERNAL=true`, where a `localhost` URL is
 * rewritten to `host.docker.internal` and therefore resolves into the Docker
 * bridge network.
 */
const allowedHostsFromEnv = (): ReadonlySet<string> =>
  new Set(
    (process.env.MCP_PROXY_URL_ALLOWED_HOSTS ?? "")
      .split(",")
      .map(normalizeHostname)
      .filter((host) => host.length > 0),
  );

/**
 * Resolve through getaddrinfo, NOT through `dns.resolve4`/`resolve6`.
 *
 * The check is only meaningful if it resolves the host the same way the HTTP
 * client is about to. `dns.lookup` goes through the platform resolver, so
 * `/etc/hosts` and nsswitch are in play exactly as they are for the connection
 * itself; `dns.resolve*` queries DNS directly and would happily call a host
 * public that the hosts file points at an internal address.
 */
export const resolveHost = async (hostname: string): Promise<string[]> => {
  const records = await dnsLookup(hostname, { all: true, verbatim: true });
  return records.map((record) => record.address);
};

export interface McpUrlGuardOptions {
  /** Resolver seam. Production uses getaddrinfo via `resolveHost`. */
  lookup?: (hostname: string) => Promise<string[]>;
  /** Overrides `MCP_PROXY_URL_ALLOWED_HOSTS`. */
  allowedHosts?: Iterable<string>;
  /** Transport seam for `createGuardedFetch`. Production uses undici's fetch. */
  baseFetch?: PinnedFetch;
  /**
   * Optional positive-integer bound for cached pinned agents. A process-wide
   * fetcher can see indefinitely many DNS address sets, even for one URL;
   * evict its least-recently-used agent with a graceful close so active
   * responses finish. Omitted keeps existing transport lifetimes unchanged.
   */
  maxPinnedAgents?: number;
  /**
   * The ONE origin at which an allowlist entry may apply — the URL the
   * operator typed, already validated by the route. Every other destination
   * this fetch is asked for (a redirect target, the SSE back-channel endpoint
   * the remote server names) validates with an EMPTY allowlist.
   *
   * Without this the allowlist is a hole rather than an exemption: an
   * attacker's public server answers `302 http://host.docker.internal/` and
   * the entry that was meant to unblock the operator's own Docker host
   * unblocks the attacker's redirect into it instead.
   */
  allowlistOrigin?: string;
  /**
   * Permit the private ranges where a trusted, operator-configured backend
   * legitimately lives (RFC 1918, loopback, IPv6 unique-local) while still
   * pinning the socket and still refusing the never-a-backend ranges (cloud
   * metadata, CGNAT, multicast, reserved). The pooled data plane sets this:
   * its targets are DB-configured internal services, not caller-supplied URLs
   * like the Inspector's, so blocking every internal address (the default
   * posture) would refuse every legitimate backend. Off by default so the
   * Inspector path keeps its strict block-internal / allow-public posture.
   */
  allowPrivateAddresses?: boolean;
  /**
   * Refuse a redirect to a different origin outright instead of following it
   * with credentials stripped. The pooled data plane sets this: a
   * compromised backend answering `302` toward the metadata address or any
   * other host is the exact vector this closes, and legitimate internal
   * backends do not cross-origin-redirect. Same-origin redirects are still
   * followed and re-validated. Off by default so the Inspector keeps
   * following cross-origin redirects (for example an http->https upgrade
   * mid-session) with credentials dropped.
   */
  refuseCrossOriginRedirect?: boolean;
  /**
   * Follow redirects at all. Defaults to true; `false` hands a 3xx answer back
   * to the caller unfollowed (no second request, no re-validation of a
   * Location, the body still capped). For a fetch whose only legitimate answer
   * is the document at the URL it was given: the OAuth client metadata
   * document fetch treats any redirect as a refusal, because a redirect is the
   * cheapest way to make an allowlisted URL name some other host's content.
   * `refuseCrossOriginRedirect` cannot express that, it still follows
   * same-origin hops. Every other transport keeps the default.
   */
  followRedirects?: boolean;
  /**
   * Headers that speak for the caller of ONE executing request, deleted when a
   * redirect rewrites that request into a bodyless GET (a 303, or a 301 or 302
   * after a POST). The pooled data plane passes `x-umbrella-user-id`: the
   * verified caller is set only on a POST that executes backend code
   * (`verified-caller.ts`), and the GET a same-origin redirect produces
   * executes nothing on that caller's behalf, so it must not carry their
   * identity. 307 and 308 replay the same method and body, so the header
   * stays. Found by the Sol review of PR #238 (2026-11-07).
   */
  dropOnMethodRewriteHeaders?: readonly string[];
  /**
   * Hard ceiling on the bytes read from a single response body before the
   * request is aborted, guarding the gateway against a hostile or misbehaving
   * upstream that streams an unbounded response. Defaults to
   * `MCP_PROXY_MAX_RESPONSE_BYTES` (100 MiB). For a long-lived SSE stream the
   * count is cumulative over the connection, so the default is a generous
   * memory-exhaustion backstop, not an operational limit.
   */
  maxResponseBytes?: number;
  /**
   * Undici headers-and-body idle timeout (ms) applied to the pinned
   * dispatcher, defaulting to `MCP_PROXY_REQUEST_TIMEOUT_MS` (300000). It is
   * an idle timeout, reset on every received chunk, NOT a total-duration cap:
   * a total cap would kill a legitimately long-lived SSE stream, whereas this
   * bounds a hung or stalled upstream without that regression.
   */
  requestTimeoutMs?: number;
  /**
   * Header names (lowercase) this fetch sends only to an INTERNAL destination,
   * by the same `isInternalTarget` classification that gates the gateway trust
   * header, and deletes on every other hop. The pooled data plane passes the
   * caller-asserted `x-mcp-actor` (`asserted-actor.ts`): an operator's address
   * belongs on our own backends' audit rows, not with a third-party MCP server
   * someone configured. Unset by default, so the Inspector's #139 passthrough
   * is unchanged.
   */
  internalOnlyHeaders?: readonly string[];
  /**
   * A per-request credential this fetch mints and attaches only on a hop whose
   * destination is PROVEN internal by its resolved, pinned addresses. See
   * `InternalOnlyCredentials`. Setting it also refuses every cross-origin
   * redirect, whatever `refuseCrossOriginRedirect` says. Unset by default.
   */
  internalOnlyCredentials?: InternalOnlyCredentials;
}

/**
 * The request a hop is about to send, as a credential source sees it: the
 * method and body after any redirect rewrite.
 */
export interface GuardedHopRequest {
  method: string;
  body: RequestInit["body"];
}

/**
 * A credential that speaks for one person and may only ever reach one of our
 * own backends: the m365 injection's per-user Graph token and the user id
 * beside it (`lib/m365/injected-fetch.ts`).
 *
 * WHY IT LIVES IN THE GUARD. Only the guard knows where a hop actually goes:
 * it resolves the host, validates every address and pins the socket to them.
 * A wrapper outside it can only see the URL text, so it would have to mint
 * before the destination is known, or resolve the name a second time and send
 * through an unpinned connection, which DNS can answer differently. Here the
 * credential is minted after the hop's destination is validated and pinned,
 * and only when that destination is internal.
 *
 * THE RULE, per hop (hop 0 and every redirect):
 *  1. Every name in `headerNames` is deleted, whatever put it there: a stored
 *     server-row header, the transport's connection-level bearer, a previous
 *     hop.
 *  2. If the hop's destination is internal by ADDRESS (it resolved, every
 *     address is an internal-service range, and the socket is pinned to those
 *     addresses), `forInternalHop` is asked for the headers to set, and may
 *     mint.
 *  3. Otherwise `forInternalHop` is not called, so nothing is minted, and the
 *     request goes out without the credential. That includes a host on the
 *     `MCP_PROXY_URL_ALLOWED_HOSTS` allowlist: it is trusted by NAME, never
 *     resolved or pinned here, so nothing proves where its connection lands.
 *     `isInternalTarget` reads such a host as internal for the gateway trust
 *     header; this rule deliberately does not.
 * A redirect that rewrites a POST into a GET (303, or 301/302 after a POST)
 * reaches step 2 with the GET and no body, so a credential that is only for
 * executing requests is not set on it. A same-origin 307 or 308 replays the
 * POST, so it is set again for the new hop if that hop is internal. A
 * cross-origin redirect is refused before any of this runs.
 */
export interface InternalOnlyCredentials {
  /** Header names (lowercase) this source owns on every hop. */
  readonly headerNames: readonly string[];
  /**
   * The headers to set on an address-proven internal hop, or undefined for
   * none. May throw to refuse the request; the error reaches the caller and
   * nothing is sent for this hop.
   */
  readonly forInternalHop: (
    request: GuardedHopRequest,
  ) => Promise<Record<string, string> | undefined>;
  /**
   * Called instead of `forInternalHop` on any other hop, for diagnostics.
   * Must not mint or throw.
   */
  readonly onWithheld?: (
    request: GuardedHopRequest,
    reason: "not_internal" | "not_pinned",
  ) => void;
}

/**
 * The result of a passed check: the parsed URL, plus the addresses it resolved
 * to at that instant.
 *
 * `addresses` is what closes DNS rebinding. Validating a NAME and then handing
 * the URL to an HTTP client means the client resolves it a second time, and
 * nothing makes the second answer match the first — glibc and musl
 * getaddrinfo do not cache without nscd, which no container here runs, so a
 * TTL-0 record simply answers again. Callers pin the socket to these addresses
 * instead.
 *
 * EMPTY means "no pin": the host matched the operator's allowlist, was never
 * resolved here, and is trusted by configuration rather than by address.
 */
export interface ValidatedMcpTarget {
  url: URL;
  addresses: string[];
}

/**
 * The header the gateway stamps on an upstream request to prove the request
 * came from the gateway itself, not from something that merely reached a
 * backend's port. A backend that requires it refuses requests without it,
 * apart from its own open paths such as `/health`.
 * Header names are case-insensitive on the wire and `Headers` stores them
 * lowercased, which is why the constant is lowercase and the tests read it back
 * that way; it is the `X-Gateway-Auth` header.
 */
export const GATEWAY_BACKEND_AUTH_HEADER = "x-gateway-auth";

/**
 * Minimum accepted length of `GATEWAY_BACKEND_SECRET`. A shared secret this
 * header carries to a backend has to resist guessing; below this it is treated
 * as unset (see `readGatewayBackendSecret`), because a weak secret sent to a
 * backend is worse than none.
 */
const MIN_GATEWAY_BACKEND_SECRET_BYTES = 32;

/**
 * The gateway backend secret from `GATEWAY_BACKEND_SECRET`, or the reason it is
 * not usable.
 *
 * Read per call rather than captured at import, matching every other env read
 * in this module, so a value can be corrected without a rebuild and varied by a
 * test. A value shorter than the minimum FAILS CLOSED to `too_short` rather
 * than shipping a guessable credential: with no usable secret the gateway sends
 * no header, and a truncated secret must not silently opt into sending a weak
 * one. Backends that require the header refuse those requests either way, so
 * an unusable secret shows up as refused upstream calls, which is why it is
 * also announced at boot (`warnIfGatewayBackendSecretUnset`).
 */
const readGatewayBackendSecret = (): {
  value?: string;
  reason?: "unset" | "too_short";
} => {
  const raw = process.env.GATEWAY_BACKEND_SECRET;
  if (raw === undefined) return { reason: "unset" };
  // Trim BEFORE both the length check and the return: the length is measured on,
  // and the header carries, the TRIMMED value. Returning `raw` while testing
  // `raw.trim()` for emptiness let a trailing newline (a `.env` written by
  // `echo`, a copy-paste) ride into X-Gateway-Auth, so the gateway would stamp
  // a value a backend configured from the same secret without the newline would
  // reject, the two ends must not differ.
  const trimmed = raw.trim();
  if (trimmed === "") return { reason: "unset" };
  if (Buffer.byteLength(trimmed, "utf8") < MIN_GATEWAY_BACKEND_SECRET_BYTES) {
    return { reason: "too_short" };
  }
  return { value: trimmed };
};

/** The usable gateway backend secret, or undefined when none is configured. */
const gatewayBackendSecret = (): string | undefined =>
  readGatewayBackendSecret().value;

/**
 * Log ONE warning at boot when the gateway backend secret is not usable, so a
 * gateway that is not stamping the header is visible in the boot log rather
 * than silent. Backends that require the header refuse every request without
 * it apart from their open paths, so without this line the first sign would be
 * upstream tools failing with 401s.
 *
 * Never logs the value; there is none worth logging in either branch, and the
 * `unset` and `too_short` cases are distinguished so a truncated secret is not
 * mistaken for a deliberate opt-out. The module-level latch keeps a second
 * caller from repeating it, so "one warn at boot" holds even if the boot path
 * calls it more than once.
 */
let gatewayBackendSecretWarned = false;
export const warnIfGatewayBackendSecretUnset = (): void => {
  if (gatewayBackendSecretWarned) return;
  gatewayBackendSecretWarned = true;
  const { reason } = readGatewayBackendSecret();
  if (reason === "unset") {
    logger.warn(
      "GATEWAY_BACKEND_SECRET is not set: upstream requests to internal backends carry no gateway trust header, and backends that require it refuse them. Set the same value the backends are configured with.",
    );
  } else if (reason === "too_short") {
    logger.warn(
      `GATEWAY_BACKEND_SECRET is shorter than ${MIN_GATEWAY_BACKEND_SECRET_BYTES} bytes and is being ignored: no gateway trust header will be sent, and backends that require it refuse those requests. Set a value of at least ${MIN_GATEWAY_BACKEND_SECRET_BYTES} bytes.`,
    );
  }
};

/**
 * Whether one resolved address is an internal-service range: blocked under the
 * strict posture yet permitted under `allowPrivate`. The per-address half of
 * `isInternalTarget`, exported for a caller that has to judge each address of
 * an answer on its own (the Inspector proxy's registered-server resolver).
 */
export const isInternalAddress = (address: string): boolean =>
  isBlockedSsrfAddress(address, false) !== null &&
  isBlockedSsrfAddress(address, true) === null;

/**
 * Whether the guard classifies a validated target as an INTERNAL destination,
 * i.e. one that may receive the gateway trust header.
 *
 * Empty addresses mean the host matched the operator's allowlist and is trusted
 * by NAME (the `MCP_PROXY_URL_ALLOWED_HOSTS` escape hatch exists only for a
 * backend fronted on a private address), so it is internal by operator
 * designation. Otherwise a target is internal exactly when EVERY resolved
 * address is an internal-service range (`isInternalAddress`). Deriving that
 * from the one range table rather than a second copy of it means metadata /
 * CGNAT / multicast / reserved (blocked under both postures) and public
 * addresses (allowed under both) are both correctly external, and this
 * classification cannot drift from the SSRF check it rides on.
 */
export const isInternalTarget = (target: ValidatedMcpTarget): boolean => {
  if (target.addresses.length === 0) return true;
  return target.addresses.every(isInternalAddress);
};

/**
 * Set or strip the gateway trust header on an outgoing request for the target
 * it is about to reach.
 *
 * The header is set BY the gateway, so any inbound value is stripped FIRST: a
 * server row's stored `headers`, or a redirect, must never smuggle or forge
 * one. The real secret is then set only when it is configured AND the
 * destination is internal, so an external server a user configured never
 * receives it. Re-run per hop, because a cross-origin redirect drops it with
 * the other non-forwardable headers and the next hop may be internal again.
 * This lives in the guard because the internal/external decision needs the
 * validated, resolved addresses, which exist nowhere else on the path.
 */
const applyGatewayTrustHeader = (
  headers: Headers,
  target: ValidatedMcpTarget,
): void => {
  headers.delete(GATEWAY_BACKEND_AUTH_HEADER);
  const secret = gatewayBackendSecret();
  if (secret && isInternalTarget(target)) {
    headers.set(GATEWAY_BACKEND_AUTH_HEADER, secret);
  }
};

/**
 * Delete the caller's internal-only headers (`internalOnlyHeaders`) when the
 * hop's destination is not internal. Re-run per hop beside the trust header,
 * for the same reason: a redirect can change the destination's status.
 */
const dropInternalOnlyHeaders = (
  headers: Headers,
  target: ValidatedMcpTarget,
  names: readonly string[] | undefined,
): void => {
  if (!names || names.length === 0 || isInternalTarget(target)) return;
  for (const name of names) headers.delete(name);
};

/**
 * Whether a hop's destination is internal by its resolved, pinned addresses:
 * at least one address, and every one an internal-service range. Stricter
 * than `isInternalTarget`, which also accepts an allowlisted host trusted by
 * name (no addresses, no pin). See `InternalOnlyCredentials`.
 */
export const isAddressProvenInternal = (target: ValidatedMcpTarget): boolean =>
  target.addresses.length > 0 && isInternalTarget(target);

/**
 * Apply `InternalOnlyCredentials` to one hop: strip its headers, then set them
 * only for an address-proven internal destination. Re-run per hop beside the
 * trust header.
 */
const applyInternalOnlyCredentials = async (
  headers: Headers,
  target: ValidatedMcpTarget,
  request: GuardedHopRequest,
  credentials: InternalOnlyCredentials | undefined,
): Promise<void> => {
  if (!credentials) return;
  for (const name of credentials.headerNames) headers.delete(name);
  if (!isAddressProvenInternal(target)) {
    credentials.onWithheld?.(
      request,
      target.addresses.length === 0 ? "not_pinned" : "not_internal",
    );
    return;
  }
  const values = await credentials.forInternalHop(request);
  if (!values) return;
  for (const [name, value] of Object.entries(values)) headers.set(name, value);
};

/**
 * Build a refusal Error and log the real reason beside it.
 *
 * `message` defaults to the oracle-free destination refusal; only the
 * URL-text refusals (see MCP_URL_NOT_PARSABLE and its siblings) pass their own.
 *
 * CALLER CONTRACT: `reason` is interpolated raw, so anything caller-supplied
 * inside it — a hostname above all — must already be `JSON.stringify`'d by the
 * caller. A refused URL is by definition attacker-chosen, and an unescaped
 * newline in one forges whole log lines.
 */
const refuse = (
  reason: string,
  message: string = NOT_A_PERMITTED_TARGET,
): Error => {
  logger.warn(`MCP proxy remote URL refused: ${reason}`);
  return new Error(message);
};

/**
 * Validate that a remote MCP URL names a public destination, or throw.
 *
 * Returns the parsed URL together with the addresses it resolved to, so the
 * caller connects to the value that was checked rather than re-parsing the
 * string or re-resolving the name.
 */
export const assertPublicMcpUrl = async (
  rawUrl: string | URL,
  options: McpUrlGuardOptions = {},
): Promise<ValidatedMcpTarget> => {
  let url: URL;
  try {
    url = rawUrl instanceof URL ? rawUrl : new URL(rawUrl);
  } catch {
    throw refuse("not a parsable absolute URL", MCP_URL_NOT_PARSABLE);
  }

  // `file:`, `gopher:` and friends are how an SSRF turns into a file read or a
  // protocol-smuggling primitive. Both transports here only ever speak HTTP.
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw refuse(
      `scheme ${JSON.stringify(url.protocol)} is not http(s)`,
      MCP_URL_SCHEME_NOT_HTTP,
    );
  }

  const hostname = normalizeHostname(url.hostname);
  if (!hostname) throw refuse("no host", MCP_URL_HAS_NO_HOST);

  const allowedHosts = options.allowedHosts
    ? new Set([...options.allowedHosts].map(normalizeHostname))
    : allowedHostsFromEnv();
  // No addresses: an allowlisted host is trusted by NAME, so there is nothing
  // to pin it to and the connection resolves normally.
  if (allowedHosts.has(hostname)) return { url, addresses: [] };

  // An IP literal needs no resolver. WHATWG URL parsing has already normalised
  // every alternate IPv4 spelling for us — `http://2130706433/`,
  // `http://0x7f000001/` and `http://127.1/` all arrive here as "127.0.0.1" —
  // so there is no second encoding to strip.
  let addresses: string[];
  if (isIP(hostname)) {
    addresses = [hostname];
  } else {
    try {
      addresses = await (options.lookup ?? resolveHost)(hostname);
    } catch {
      throw refuse(`${JSON.stringify(hostname)} did not resolve`);
    }
  }

  if (addresses.length === 0) {
    throw refuse(`${JSON.stringify(hostname)} resolved to nothing`);
  }

  // EVERY answer has to be public (or, under allowPrivate, an internal-service
  // range). A host that returns one allowed and one refused address is a
  // rebinding attempt that got greedy, and connecting is a coin flip over
  // which record the client picks.
  const allowPrivate = options.allowPrivateAddresses ?? false;
  for (const address of addresses) {
    const blockedBy = isBlockedSsrfAddress(address, allowPrivate);
    if (blockedBy) {
      throw refuse(`${JSON.stringify(hostname)} resolves into ${blockedBy}`);
    }
  }

  return { url, addresses };
};

/**
 * A `connect.lookup` that answers ONLY with addresses already validated.
 *
 * This is the pin. undici calls it in place of getaddrinfo when opening the
 * socket, so the hostname it is handed is ignored entirely and the connection
 * cannot land anywhere the check above did not clear. Everything else about
 * the request still derives from the URL, `Host` and the TLS SNI included.
 *
 * The callback MUST be asynchronous, like the real `dns.lookup`. Answered
 * synchronously, a connect() that fails inside the syscall (ENETUNREACH to an
 * AAAA answer in a container without IPv6) destroys the socket before
 * `tls.connect` returns: `setServername` then throws on the null handle,
 * undici never receives the socket to attach its 'error' listener, and the
 * socket's queued error crashes the process.
 */
const pinnedLookup =
  (addresses: string[]) =>
  (
    _hostname: string,
    options: { all?: boolean },
    callback: (
      err: NodeJS.ErrnoException | null,
      address: string | { address: string; family: number }[],
      family?: number,
    ) => void,
  ): void => {
    const entries = addresses.map((address) => ({
      address,
      family: address.includes(":") ? 6 : 4,
    }));
    process.nextTick(() => {
      if (options?.all) {
        callback(null, entries);
        return;
      }
      callback(null, entries[0].address, entries[0].family);
    });
  };

/** Undici dispatcher timeouts, applied to the pinned Agent. */
interface DispatcherTimeouts {
  /** Max ms to receive the response headers. */
  readonly headersTimeout?: number;
  /** Max ms of inactivity between body chunks (idle, reset per chunk). */
  readonly bodyTimeout?: number;
}

/**
 * An undici dispatcher whose connections can only land on `addresses`.
 *
 * Exported for the test that proves the pin at socket level: given a hostname
 * that cannot resolve at all, a request through this agent still connects.
 *
 * `timeouts` bounds a hung or stalled upstream. `bodyTimeout` is undici's idle
 * timeout (reset on every received chunk), not a total-duration cap, so it
 * does not sever a legitimately long-lived-but-active SSE stream.
 */
export const createPinnedAgent = (
  addresses: string[],
  timeouts: DispatcherTimeouts = {},
): Agent =>
  new Agent({
    connect: { lookup: pinnedLookup(addresses) },
    ...(timeouts.headersTimeout !== undefined
      ? { headersTimeout: timeouts.headersTimeout }
      : {}),
    ...(timeouts.bodyTimeout !== undefined
      ? { bodyTimeout: timeouts.bodyTimeout }
      : {}),
  });

/**
 * What `createGuardedFetch` calls, and the reason it is undici's `fetch` rather
 * than the global one: `dispatcher` is the only way to reach `connect.lookup`,
 * and the global fetch on this runtime takes its dispatcher from a different
 * copy of undici than the `Agent` above comes from.
 *
 * The undici response is re-wrapped in a NATIVE `Response` streaming from the
 * same body, so every consumer downstream — the MCP SDK, the `eventsource`
 * package — sees the global class it type-checks and `instanceof`-checks
 * against. `url` and `redirected` are restored by hand because a constructed
 * `Response` reports an empty url, and `eventsource` resolves a relative SSE
 * endpoint against exactly that.
 *
 * The dispatcher travels as its OWN argument rather than on the init object.
 * `@types/node` declares `RequestInit.dispatcher` against the undici copy
 * bundled with Node, which is a different major from the `Agent` here, so
 * putting it on the init makes the two type worlds collide for no benefit.
 */
type PinnedFetch = (
  url: URL,
  init: RequestInit,
  dispatcher?: Agent,
) => Promise<Response>;

const pinnedFetch: PinnedFetch = async (url, init, dispatcher) => {
  const response = await undiciFetch(url, {
    ...(init as unknown as Parameters<typeof undiciFetch>[1]),
    dispatcher,
  });

  const wrapped = new Response(
    // 204/205/304 must be constructed with a null body; undici gives null.
    response.body as unknown as ConstructorParameters<typeof Response>[0],
    {
      status: response.status,
      statusText: response.statusText,
      headers: [...response.headers] as [string, string][],
    },
  );
  Object.defineProperty(wrapped, "url", { value: response.url });
  Object.defineProperty(wrapped, "redirected", { value: response.redirected });
  return wrapped;
};

/** The origin of a fetch input, or undefined when it does not parse. */
const originOf = (input: string | URL): string | undefined => {
  try {
    return (input instanceof URL ? input : new URL(input)).origin;
  } catch {
    return undefined;
  }
};

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const MAX_REDIRECT_HOPS = 5;

/** Headers that describe a body, and so must go when the body does. */
const BODY_HEADERS = [
  "content-type",
  "content-length",
  "content-encoding",
  "content-language",
  "content-location",
];

/**
 * The only headers that survive a redirect to a different origin.
 *
 * An allowlist, not a denylist of `authorization`/`cookie`. The headers on
 * these requests are the server row's stored `headers` jsonb merged with the
 * request's passthrough `Authorization` — vendor API keys and a caller bearer
 * token — and `x-custom-auth-header` means a credential can arrive under any
 * name the operator chose. Naming the safe ones is the only version of this
 * that stays correct as that set grows.
 */
const FORWARDABLE_ON_ORIGIN_CHANGE = new Set([
  "accept",
  "content-type",
  "user-agent",
]);

/**
 * A `fetch` that validates its destination before every connection, PINS the
 * socket to the address it validated, and re-validates every redirect hop.
 *
 * Handed to both remote transports as their `fetch` implementation, so it
 * covers the requests the route handler never sees: SSE's POST back-channel
 * goes to the endpoint the REMOTE SERVER advertises, and the streamable-HTTP
 * transport reconnects on its own schedule.
 *
 * DNS REBINDING IS CLOSED BY PINNING, not narrowed by timing. Validating a
 * NAME and handing the URL onward means the HTTP client resolves it a second
 * time, and nothing makes the second answer agree with the first: glibc and
 * musl getaddrinfo hold no cache of their own without nscd, which none of
 * these containers run, so a TTL-0 record just answers again — and the second
 * answer is the one the socket uses. Instead the validated addresses go into
 * an undici `Agent` whose `connect.lookup` returns ONLY those, so the socket
 * lands on the address that was checked and the name is never resolved twice.
 * `Host` and the TLS SNI still come from the URL, so virtual hosting and
 * certificate validation are unaffected.
 *
 * REDIRECTS ARE FOLLOWED HERE, NOT BY THE HTTP CLIENT. Left at the default
 * `redirect: "follow"`, undici resolves and connects to a `Location` target
 * itself, with none of these checks applied to it — so a URL that validates as
 * public could answer `302 Location: http://169.254.169.254/` and win. Manual
 * following puts every hop back through `assertPublicMcpUrl` AND gives every
 * hop its own pin.
 *
 * THE ALLOWLIST APPLIES TO HOP 0 ONLY, and only at the origin the operator
 * actually typed (`allowlistOrigin`). Everything else — redirect targets, the
 * back-channel endpoint the remote server chooses — is judged with an empty
 * allowlist. Otherwise the entry that unblocks the operator's own internal
 * host also unblocks an attacker's `302` into it.
 *
 * THE POOLED DATA PLANE uses a different posture, set through options: its
 * targets are DB-configured internal services, so `allowPrivateAddresses`
 * permits the RFC-1918/loopback ranges where they live (the socket is still
 * pinned and the metadata address is still refused), and
 * `refuseCrossOriginRedirect` rejects any redirect to another origin outright
 * rather than following it, because a trusted backend never redirects the
 * gateway elsewhere and one that tries is answering with a hostile hop.
 *
 * EVERY RESPONSE IS BOUNDED. The final body is capped at `maxResponseBytes`
 * (aborting the request when exceeded) so a hostile or misbehaving upstream
 * cannot exhaust gateway memory, and the pinned dispatcher carries a
 * headers/body idle timeout (`requestTimeoutMs`) so a hung upstream cannot
 * stall a pool slot forever.
 */
/**
 * Wrap a response so reading its body aborts the request once `maxBytes` is
 * exceeded.
 *
 * The count is cumulative over the stream, so on a long-lived SSE connection
 * this is a memory-exhaustion backstop rather than a per-message limit.
 * `onExceed` tears down the underlying connection (via the request's
 * AbortController) so undici stops pulling bytes, then the stream errors so the
 * consumer sees the refusal rather than a silently-truncated body. A body-less
 * response (204/304 and friends) is returned untouched.
 */
const capResponseBody = (
  response: Response,
  maxBytes: number,
  onExceed: () => void,
): Response => {
  if (!response.body) return response;
  const source = response.body.getReader();
  let seen = 0;
  const capped = new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const { done, value } = await source.read();
        if (done) {
          controller.close();
          return;
        }
        seen += value.byteLength;
        if (seen > maxBytes) {
          onExceed();
          await source.cancel().catch(() => {});
          logger.warn(
            "MCP proxy remote URL refused: response exceeded the byte ceiling",
          );
          controller.error(new Error(RESPONSE_TOO_LARGE));
          return;
        }
        controller.enqueue(value);
      } catch (error) {
        controller.error(error);
      }
    },
    cancel(reason) {
      void source.cancel(reason).catch(() => {});
    },
  });
  const wrapped = new Response(capped, {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers,
  });
  // A constructed Response reports an empty url and redirected=false; restore
  // both because `eventsource` resolves a relative SSE endpoint against `url`.
  Object.defineProperty(wrapped, "url", { value: response.url });
  Object.defineProperty(wrapped, "redirected", {
    value: response.redirected,
  });
  return wrapped;
};

export const createGuardedFetch = (
  options: McpUrlGuardOptions = {},
): FetchLike => {
  const baseFetch = options.baseFetch ?? pinnedFetch;
  const maxBytes = options.maxResponseBytes ?? maxResponseBytesFromEnv();
  const timeoutMs = options.requestTimeoutMs ?? requestTimeoutMsFromEnv();
  const timeouts: DispatcherTimeouts = {
    headersTimeout: timeoutMs,
    bodyTimeout: timeoutMs,
  };
  const agentLimit = options.maxPinnedAgents;
  if (
    agentLimit !== undefined &&
    (!Number.isInteger(agentLimit) || agentLimit < 1)
  ) {
    throw new Error("maxPinnedAgents must be a positive integer");
  }

  /**
   * One dispatcher per cached validated address set, for the life of this
   * transport unless `maxPinnedAgents` evicts it.
   * Rebuilding an Agent per request would throw away connection reuse, which
   * on the streamable-HTTP transport is a TLS handshake for every JSON-RPC
   * message. Keyed by the addresses, so a host that legitimately moves gets a
   * new pool rather than a stale one. An allowlisted host (no addresses) is
   * trusted by name and not pinned, so it rides the runtime default dispatcher.
   */
  const agents = new Map<string, Agent>();
  const agentFor = (addresses: string[]): Agent | undefined => {
    if (addresses.length === 0) return undefined;
    const key = [...addresses].sort().join(",");
    let agent = agents.get(key);
    if (!agent) {
      agent = createPinnedAgent(addresses, timeouts);
    }
    // A hit becomes most recent too: a DNS answer that alternates between
    // common pins should retain their pools instead of evicting a hot one.
    agents.delete(key);
    agents.set(key, agent);
    if (agentLimit !== undefined && agents.size > agentLimit) {
      const oldest = agents.entries().next().value;
      if (oldest) {
        agents.delete(oldest[0]);
        void oldest[1].close().catch((error: unknown) => {
          logger.warn("MCP proxy pinned agent could not be closed:", error);
        });
      }
    }
    return agent;
  };

  return async (input, init) => {
    // Byte-ceiling teardown: an oversized final body aborts THIS request so
    // undici stops pulling bytes. Chained with any caller-supplied signal so
    // request cancellation still propagates through the guard.
    const controller = new AbortController();
    const signal =
      init?.signal != null
        ? AbortSignal.any([init.signal, controller.signal])
        : controller.signal;

    // Hop 0 is the only destination an allowlist entry can speak for, and only
    // when it is the origin the route already validated.
    const firstHopOptions =
      options.allowlistOrigin !== undefined &&
      originOf(input) !== options.allowlistOrigin
        ? { ...options, allowedHosts: [] }
        : options;
    const laterHopOptions: McpUrlGuardOptions = {
      ...options,
      allowedHosts: [],
    };

    let target = await assertPublicMcpUrl(input, firstHopOptions);
    let method = init?.method ?? "GET";
    let body = init?.body ?? undefined;
    let headers = new Headers(init?.headers);
    // Stamp (or strip) the gateway trust header for hop 0's destination before
    // it is dialled; re-evaluated per hop below because a redirect can change
    // the destination's internal/external status.
    applyGatewayTrustHeader(headers, target);
    dropInternalOnlyHeaders(headers, target, options.internalOnlyHeaders);
    // Minted only now, after hop 0's destination is validated and its pin
    // chosen, and only when that destination is internal by address.
    await applyInternalOnlyCredentials(
      headers,
      target,
      { method, body },
      options.internalOnlyCredentials,
    );

    for (let hop = 0; ; hop += 1) {
      const response = await baseFetch(
        target.url,
        {
          ...init,
          method,
          body,
          headers,
          redirect: "manual",
          signal,
        },
        agentFor(target.addresses),
      );

      const location = REDIRECT_STATUSES.has(response.status)
        ? response.headers.get("location")
        : null;
      // Only the final (non-redirect) body is capped; redirect bodies are
      // drained below. With `followRedirects: false` the 3xx itself is the
      // final answer, so it is returned (and capped) like any other response
      // and the caller sees the status.
      if (!location || options.followRedirects === false) {
        return capResponseBody(response, maxBytes, () => controller.abort());
      }

      // Drain the redirect body so the connection is released rather than held
      // open for the life of the chain.
      await response.body?.cancel().catch(() => {});

      if (hop >= MAX_REDIRECT_HOPS) {
        logger.warn("MCP proxy remote URL refused: redirect chain too long");
        throw new Error(TOO_MANY_REDIRECTS);
      }

      let nextUrl: URL;
      try {
        nextUrl = new URL(location, target.url);
      } catch {
        throw refuse(
          "redirect target is not a parsable URL",
          REDIRECT_TARGET_NOT_PARSABLE,
        );
      }

      // Pooled posture: a redirect to another origin is refused outright, not
      // followed with credentials stripped. A trusted internal backend never
      // redirects the gateway elsewhere, so one that tries is the SSRF hop this
      // closes; same-origin redirects still fall through and are re-validated.
      // A request carrying a person's credential never follows a redirect to
      // another origin, whatever the posture says (InternalOnlyCredentials).
      if (
        (options.refuseCrossOriginRedirect ||
          options.internalOnlyCredentials !== undefined) &&
        nextUrl.origin !== target.url.origin
      ) {
        logger.warn(
          "MCP proxy remote URL refused: cross-origin redirect on the pooled path",
        );
        throw new Error(CROSS_ORIGIN_REDIRECT_REFUSED);
      }

      const rewritesToGet =
        response.status === 303 ||
        ((response.status === 301 || response.status === 302) &&
          method !== "GET" &&
          method !== "HEAD");

      // A redirect that would resend the request body to another origin is
      // refused before that origin is resolved or dialled. Same-origin hops
      // replay it as before, and a hop that becomes a bodyless GET carries no
      // body. This is the by-url Inspector path's posture: it follows
      // cross-origin redirects (credentials dropped) but never forwards a
      // JSON-RPC body with them. It costs the http-to-https upgrade of a POST
      // on that path; the admin types the https URL instead.
      if (
        !rewritesToGet &&
        body !== undefined &&
        body !== null &&
        nextUrl.origin !== target.url.origin
      ) {
        logger.warn(
          "MCP proxy remote URL refused: cross-origin redirect would resend the request body",
        );
        throw new Error(CROSS_ORIGIN_BODY_REDIRECT_REFUSED);
      }

      const next = await assertPublicMcpUrl(nextUrl, laterHopOptions);

      if (rewritesToGet) {
        // The rewrite every HTTP client performs: the follow-up is a plain GET
        // carrying no body.
        method = "GET";
        body = undefined;
        for (const name of BODY_HEADERS) headers.delete(name);
        // The GET is not the request the caller's identity was set for.
        for (const name of options.dropOnMethodRewriteHeaders ?? [])
          headers.delete(name);
      } else if (
        body !== undefined &&
        body !== null &&
        typeof body !== "string"
      ) {
        // 307/308 replay the body, and a stream body was consumed by the
        // request above.
        logger.warn(
          "MCP proxy remote URL refused: redirect would resend an unreplayable body",
        );
        throw new Error(UNREPLAYABLE_REDIRECT_BODY);
      }

      if (next.url.origin !== target.url.origin) {
        // Only a bodyless request reaches here across an origin change (a body
        // is refused above, or was dropped by a method rewrite), so this strips
        // the credentials from a GET such as the SSE stream.
        headers = new Headers(
          [...headers.entries()].filter(([name]) =>
            FORWARDABLE_ON_ORIGIN_CHANGE.has(name),
          ),
        );
      }

      // Re-stamp for the next hop: a same-origin redirect keeps the header
      // (idempotent), and a cross-origin redirect just dropped it above, so it
      // is re-added only if the new destination is itself internal.
      applyGatewayTrustHeader(headers, next);
      dropInternalOnlyHeaders(headers, next, options.internalOnlyHeaders);
      // Re-decided for the new hop with its own (re-resolved, re-pinned)
      // destination and the method and body it will actually send: a GET
      // produced by a method rewrite carries none, a 307/308 replay of the
      // POST carries it again only if this hop is internal.
      await applyInternalOnlyCredentials(
        headers,
        next,
        { method, body },
        options.internalOnlyCredentials,
      );
      target = next;
    }
  };
};
