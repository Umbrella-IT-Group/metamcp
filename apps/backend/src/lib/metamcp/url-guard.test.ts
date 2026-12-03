/**
 * The destination check on the mcp-proxy's remote-URL transports.
 *
 * DNS is injected on every test that needs it, so nothing here touches a
 * resolver: a suite that decides whether `internal.example.com` is private by
 * asking the network is a suite whose result depends on whose network it ran
 * on. The hostnames below are all `example.com` subdomains for the same
 * reason — they must never resolve to anything real.
 *
 * The `server.remote-url.test.ts` suite proves the route actually calls this;
 * a validator can be perfectly correct and still be wired to nothing.
 */

import type { Agent } from "undici";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

const {
  assertPublicMcpUrl,
  createGuardedFetch,
  createPinnedAgent,
  isBlockedSsrfAddress,
  isAddressProvenInternal,
  isInternalTarget,
  GATEWAY_BACKEND_AUTH_HEADER,
  CROSS_ORIGIN_BODY_REDIRECT_REFUSED,
  CROSS_ORIGIN_REDIRECT_REFUSED,
  MCP_URL_HAS_NO_HOST,
  MCP_URL_NOT_PARSABLE,
  MCP_URL_SCHEME_NOT_HTTP,
  NOT_A_PERMITTED_TARGET,
  REDIRECT_TARGET_NOT_PARSABLE,
  RESPONSE_TOO_LARGE,
  TOO_MANY_REDIRECTS,
  UNREPLAYABLE_REDIRECT_BODY,
} = await import("./url-guard");
const { default: logger } = await import("@/utils/logger");

/** A routable public address, used wherever "somewhere on the internet" is the point. */
const PUBLIC_V4 = "93.184.216.34";

/** Resolver stub: every hostname answers with the same fixed address list. */
const resolvesTo = (...addresses: string[]) => vi.fn(async () => addresses);

const ORIGINAL_ALLOWED_HOSTS = process.env.MCP_PROXY_URL_ALLOWED_HOSTS;

beforeEach(() => {
  delete process.env.MCP_PROXY_URL_ALLOWED_HOSTS;
});

afterEach(() => {
  if (ORIGINAL_ALLOWED_HOSTS === undefined) {
    delete process.env.MCP_PROXY_URL_ALLOWED_HOSTS;
  } else {
    process.env.MCP_PROXY_URL_ALLOWED_HOSTS = ORIGINAL_ALLOWED_HOSTS;
  }
});

describe("isBlockedSsrfAddress — IPv4", () => {
  it.each([
    ["169.254.169.254", "cloud instance metadata"],
    ["169.254.0.1", "link-local"],
    ["127.0.0.1", "loopback"],
    ["127.255.255.254", "loopback, top of the /8"],
    ["10.1.2.3", "RFC 1918 ten-dot"],
    ["172.16.0.1", "RFC 1918, bottom of the /12"],
    ["172.31.255.255", "RFC 1918, top of the /12"],
    ["192.168.1.1", "RFC 1918 one-nine-two"],
    ["0.0.0.0", "this-network"],
    ["100.64.0.1", "carrier-grade NAT"],
    ["100.127.255.255", "carrier-grade NAT, top of the /10"],
    ["224.0.0.1", "multicast"],
    ["255.255.255.255", "broadcast"],
    ["192.0.0.1", "IETF protocol assignments"],
    ["192.0.0.170", "IETF protocol assignments (NAT64 discovery)"],
    ["192.88.99.1", "6to4 relay anycast"],
    ["198.18.0.1", "benchmarking, bottom of the /15"],
    ["198.19.255.255", "benchmarking, top of the /15"],
  ])("blocks %s (%s)", (address) => {
    expect(isBlockedSsrfAddress(address)).not.toBeNull();
  });

  it.each([
    // The addresses one step outside each blocked range. A check written with
    // an off-by-one mask blocks these too, and nobody notices until a real
    // server stops connecting.
    ["8.8.8.8"],
    ["1.1.1.1"],
    [PUBLIC_V4],
    ["9.255.255.255"],
    ["11.0.0.0"],
    ["100.63.255.255"],
    ["100.128.0.0"],
    ["172.15.255.255"],
    ["172.32.0.0"],
    ["192.167.255.255"],
    ["192.169.0.0"],
    ["192.0.1.1"],
    ["192.88.98.255"],
    ["192.88.100.0"],
    ["198.17.255.255"],
    ["198.20.0.0"],
    ["223.255.255.255"],
  ])("allows %s", (address) => {
    expect(isBlockedSsrfAddress(address)).toBeNull();
  });
});

describe("isBlockedSsrfAddress — IPv6", () => {
  it.each([
    ["::1", "loopback"],
    ["::", "unspecified"],
    ["fe80::1", "link-local"],
    ["febf::1", "link-local, top of the /10"],
    ["fec0::1", "site-local"],
    ["fc00::1", "unique local"],
    ["fd12:3456::1", "unique local"],
    ["ff02::1", "multicast"],
    ["::ffff:127.0.0.1", "IPv4-mapped loopback"],
    ["::ffff:7f00:1", "IPv4-mapped loopback, hextet spelling"],
    ["::ffff:169.254.169.254", "IPv4-mapped metadata address"],
    ["::ffff:10.0.0.1", "IPv4-mapped RFC 1918"],
    ["::127.0.0.1", "IPv4-compatible loopback"],
    ["64:ff9b::169.254.169.254", "NAT64 to the metadata address"],
    ["2002:7f00:1::", "6to4 wrapping loopback"],
    ["::ffff:0:7f00:1", "IPv4-translated (SIIT) loopback"],
    ["::ffff:0:a9fe:a9fe", "IPv4-translated (SIIT) metadata address"],
    ["64:ff9b:1::1", "local-use NAT64 prefix"],
  ])("blocks %s (%s)", (address) => {
    expect(isBlockedSsrfAddress(address)).not.toBeNull();
  });

  it.each([
    ["2606:4700:4700::1111"],
    ["2001:4860:4860::8888"],
    ["::ffff:8.8.8.8"],
    ["64:ff9b::8.8.8.8"],
    ["2002:808:808::"],
  ])("allows %s", (address) => {
    expect(isBlockedSsrfAddress(address)).toBeNull();
  });

  it("refuses anything that is not an IP literal at all", () => {
    // Fail closed. The callers only ever pass a URL host `isIP` accepted or a
    // string a resolver returned, so an unrecognisable value means an
    // assumption broke.
    expect(isBlockedSsrfAddress("mcp.example.com")).not.toBeNull();
    expect(isBlockedSsrfAddress("")).not.toBeNull();
    expect(isBlockedSsrfAddress("999.1.1.1")).not.toBeNull();
  });
});

describe("assertPublicMcpUrl — refusals", () => {
  it.each([
    ["http://169.254.169.254/latest/meta-data/", "cloud instance metadata"],
    ["http://127.0.0.1", "loopback"],
    ["http://127.0.0.1:8080/mcp", "loopback with a port"],
    ["http://10.1.2.3", "RFC 1918"],
    ["http://172.16.0.1", "RFC 1918"],
    ["http://192.168.1.1", "RFC 1918"],
    ["http://[::1]", "IPv6 loopback"],
    ["http://[fe80::1]", "IPv6 link-local"],
    ["http://[::ffff:127.0.0.1]", "IPv4-mapped loopback"],
    ["http://2130706433/", "decimal-literal loopback"],
    ["http://0x7f000001/", "hex-literal loopback"],
    ["http://017700000001/", "octal-literal loopback"],
    ["http://127.1/", "short-form loopback"],
  ])("refuses %s (%s)", async (url) => {
    // No resolver is supplied on purpose: an IP literal must be judged without
    // one, so a stub that answers "public" cannot paper over a missing check.
    await expect(assertPublicMcpUrl(url)).rejects.toThrow(
      NOT_A_PERMITTED_TARGET,
    );
  });

  it("refuses a hostname that RESOLVES to a private address", async () => {
    // The rebinding shape: nothing about the name looks internal, and the
    // answer is what decides.
    const lookup = resolvesTo("10.0.0.5");
    await expect(
      assertPublicMcpUrl("https://mcp.example.com/sse", { lookup }),
    ).rejects.toThrow(NOT_A_PERMITTED_TARGET);
    expect(lookup).toHaveBeenCalledWith("mcp.example.com");
  });

  it("refuses when ANY answer is private, even beside a public one", async () => {
    // Which record the client picks is not something this side controls.
    await expect(
      assertPublicMcpUrl("https://mcp.example.com/sse", {
        lookup: resolvesTo(PUBLIC_V4, "169.254.169.254"),
      }),
    ).rejects.toThrow(NOT_A_PERMITTED_TARGET);
  });

  it.each([
    ["file:///etc/passwd"],
    ["gopher://mcp.example.com/"],
    ["ftp://mcp.example.com/"],
    ["ws://mcp.example.com/"],
  ])("refuses the non-http(s) scheme in %s", async (url) => {
    await expect(
      assertPublicMcpUrl(url, { lookup: resolvesTo(PUBLIC_V4) }),
    ).rejects.toThrow(MCP_URL_SCHEME_NOT_HTTP);
  });

  it("refuses a URL that does not parse", async () => {
    await expect(assertPublicMcpUrl("not-a-url")).rejects.toThrow(
      MCP_URL_NOT_PARSABLE,
    );
  });

  it("refuses when the name does not resolve", async () => {
    await expect(
      assertPublicMcpUrl("https://mcp.example.com/sse", {
        lookup: vi.fn(async () => {
          throw new Error("ENOTFOUND");
        }),
      }),
    ).rejects.toThrow(NOT_A_PERMITTED_TARGET);
  });

  it("refuses when the name resolves to nothing", async () => {
    await expect(
      assertPublicMcpUrl("https://mcp.example.com/sse", {
        lookup: resolvesTo(),
      }),
    ).rejects.toThrow(NOT_A_PERMITTED_TARGET);
  });
});

describe("assertPublicMcpUrl — what must keep working", () => {
  it("accepts a public server and returns the parsed URL", async () => {
    // The flow the whole check has to preserve: point the Inspector at a
    // server that is not in the database yet and connect to it.
    const { url, addresses } = await assertPublicMcpUrl(
      "https://mcp.example.com/sse?x=1",
      { lookup: resolvesTo(PUBLIC_V4) },
    );
    expect(url.href).toBe("https://mcp.example.com/sse?x=1");
    // The addresses come back so the caller can PIN to them instead of letting
    // the HTTP client resolve the name a second time.
    expect(addresses).toEqual([PUBLIC_V4]);
  });

  it("accepts a public IPv6 answer", async () => {
    const { url } = await assertPublicMcpUrl("https://mcp.example.com/mcp", {
      lookup: resolvesTo("2606:4700:4700::1111"),
    });
    expect(url.hostname).toBe("mcp.example.com");
  });

  it("accepts a public IP literal without asking a resolver", async () => {
    const lookup = resolvesTo("10.0.0.1");
    const { url } = await assertPublicMcpUrl(`https://${PUBLIC_V4}/mcp`, {
      lookup,
    });
    expect(url.hostname).toBe(PUBLIC_V4);
    expect(lookup).not.toHaveBeenCalled();
  });
});

describe("assertPublicMcpUrl — the allowlist escape hatch", () => {
  it("lets an explicitly allowed host through the range check", async () => {
    const lookup = resolvesTo("10.0.0.5");
    const { url } = await assertPublicMcpUrl(
      "http://internal.example.com/mcp",
      {
        lookup,
        allowedHosts: ["internal.example.com"],
      },
    );
    expect(url.hostname).toBe("internal.example.com");
    expect(lookup).not.toHaveBeenCalled();
  });

  it("reads the allowlist from MCP_PROXY_URL_ALLOWED_HOSTS", async () => {
    process.env.MCP_PROXY_URL_ALLOWED_HOSTS =
      " Internal.Example.com , host.docker.internal ";
    const { url } = await assertPublicMcpUrl(
      "http://host.docker.internal:3000/",
      {
        lookup: resolvesTo("172.17.0.1"),
      },
    );
    expect(url.hostname).toBe("host.docker.internal");
  });

  it("matches a trailing-dot host against a plain allowlist entry", async () => {
    // "example.com." and "example.com" are the same name to a resolver, so
    // they must be the same name to the allowlist.
    const { url } = await assertPublicMcpUrl(
      "http://internal.example.com./mcp",
      {
        lookup: resolvesTo("10.0.0.5"),
        allowedHosts: ["internal.example.com"],
      },
    );
    expect(url.hostname).toBe("internal.example.com.");
  });

  it("is empty by default, so an internal host is still refused", async () => {
    await expect(
      assertPublicMcpUrl("http://internal.example.com/mcp", {
        lookup: resolvesTo("10.0.0.5"),
      }),
    ).rejects.toThrow(NOT_A_PERMITTED_TARGET);
  });

  it("does not let one allowed host vouch for another", async () => {
    await expect(
      assertPublicMcpUrl("http://other.example.com/mcp", {
        lookup: resolvesTo("10.0.0.5"),
        allowedHosts: ["internal.example.com"],
      }),
    ).rejects.toThrow(NOT_A_PERMITTED_TARGET);
  });
});

describe("createGuardedFetch", () => {
  const ok = () => new Response("ok", { status: 200 });
  const redirect = (status: number, location: string) =>
    new Response(null, { status, headers: { location } });

  it("refuses before the first connection, so nothing is opened", async () => {
    const baseFetch = vi.fn(async () => ok());
    const guarded = createGuardedFetch({ baseFetch });

    await expect(
      guarded("http://169.254.169.254/latest/meta-data/"),
    ).rejects.toThrow(NOT_A_PERMITTED_TARGET);
    expect(baseFetch).not.toHaveBeenCalled();
  });

  it("never lets the HTTP client follow a redirect itself", async () => {
    // `redirect: "follow"` means undici resolves and connects to the Location
    // target with none of these checks applied to it.
    const baseFetch = vi.fn(async (_url: string | URL, _init?: RequestInit) =>
      ok(),
    );
    const guarded = createGuardedFetch({
      baseFetch,
      lookup: resolvesTo(PUBLIC_V4),
    });

    await guarded("https://mcp.example.com/mcp");

    expect(baseFetch).toHaveBeenCalledTimes(1);
    expect(baseFetch.mock.calls[0][1]?.redirect).toBe("manual");
  });

  it("REFUSES a redirect that points at an internal address", async () => {
    // The bypass the range check alone does not stop: a URL that validates as
    // public answering 302 to the metadata address.
    const baseFetch = vi
      .fn()
      .mockResolvedValueOnce(redirect(302, "http://169.254.169.254/"))
      .mockResolvedValueOnce(ok());
    const guarded = createGuardedFetch({
      baseFetch,
      lookup: resolvesTo(PUBLIC_V4),
    });

    await expect(guarded("https://mcp.example.com/mcp")).rejects.toThrow(
      NOT_A_PERMITTED_TARGET,
    );
    expect(baseFetch).toHaveBeenCalledTimes(1);
  });

  it("follows a same-origin redirect", async () => {
    const baseFetch = vi
      .fn()
      .mockResolvedValueOnce(redirect(302, "https://mcp.example.com/mcp/"))
      .mockResolvedValueOnce(ok());
    const guarded = createGuardedFetch({
      baseFetch,
      lookup: resolvesTo(PUBLIC_V4),
    });

    const response = await guarded("https://mcp.example.com/mcp", {
      headers: { authorization: "Bearer caller-token", accept: "text/plain" },
    });

    expect(response.status).toBe(200);
    expect(baseFetch).toHaveBeenCalledTimes(2);
    expect(String(baseFetch.mock.calls[1][0])).toBe(
      "https://mcp.example.com/mcp/",
    );
    // Same origin, so the credential still belongs on the request.
    expect(baseFetch.mock.calls[1][1].headers.get("authorization")).toBe(
      "Bearer caller-token",
    );
  });

  it("strips credential headers when a redirect changes origin", async () => {
    // The headers on these requests carry the caller's bearer token and the
    // server row's stored vendor keys. A redirect is the cheapest way to ask
    // for them, and a custom-named auth header would survive fetch's own
    // Authorization-only rule.
    const baseFetch = vi
      .fn()
      .mockResolvedValueOnce(redirect(302, "https://elsewhere.example.com/mcp"))
      .mockResolvedValueOnce(ok());
    const guarded = createGuardedFetch({
      baseFetch,
      lookup: resolvesTo(PUBLIC_V4),
    });

    await guarded("https://mcp.example.com/mcp", {
      headers: {
        authorization: "Bearer caller-token",
        "x-vendor-api-key": "row-secret",
        accept: "text/event-stream",
      },
    });

    const forwarded = baseFetch.mock.calls[1][1].headers as Headers;
    expect(forwarded.get("authorization")).toBeNull();
    expect(forwarded.get("x-vendor-api-key")).toBeNull();
    expect(forwarded.get("accept")).toBe("text/event-stream");
  });

  it("rewrites a POST to a GET across a 303 and drops the body", async () => {
    const baseFetch = vi
      .fn()
      .mockResolvedValueOnce(redirect(303, "https://mcp.example.com/done"))
      .mockResolvedValueOnce(ok());
    const guarded = createGuardedFetch({
      baseFetch,
      lookup: resolvesTo(PUBLIC_V4),
    });

    await guarded("https://mcp.example.com/mcp", {
      method: "POST",
      body: '{"jsonrpc":"2.0"}',
      headers: { "content-type": "application/json" },
    });

    const followUp = baseFetch.mock.calls[1][1];
    expect(followUp.method).toBe("GET");
    expect(followUp.body).toBeUndefined();
    expect(followUp.headers.get("content-type")).toBeNull();
  });

  it("preserves method and body across a 307", async () => {
    const baseFetch = vi
      .fn()
      .mockResolvedValueOnce(redirect(307, "https://mcp.example.com/v2"))
      .mockResolvedValueOnce(ok());
    const guarded = createGuardedFetch({
      baseFetch,
      lookup: resolvesTo(PUBLIC_V4),
    });

    await guarded("https://mcp.example.com/mcp", {
      method: "POST",
      body: '{"jsonrpc":"2.0"}',
    });

    const followUp = baseFetch.mock.calls[1][1];
    expect(followUp.method).toBe("POST");
    expect(followUp.body).toBe('{"jsonrpc":"2.0"}');
  });

  it("refuses a method-preserving redirect whose body cannot be resent", async () => {
    const baseFetch = vi
      .fn()
      .mockResolvedValueOnce(redirect(308, "https://mcp.example.com/v2"))
      .mockResolvedValueOnce(ok());
    const guarded = createGuardedFetch({
      baseFetch,
      lookup: resolvesTo(PUBLIC_V4),
    });

    await expect(
      guarded("https://mcp.example.com/mcp", {
        method: "POST",
        body: new ReadableStream(),
        duplex: "half",
      } as RequestInit),
    ).rejects.toThrow(UNREPLAYABLE_REDIRECT_BODY);
  });

  it.each([307, 308])(
    "refuses a cross-origin %s that would resend a request body, before the new origin is resolved or dialled",
    async (status) => {
      const baseFetch = vi
        .fn()
        .mockResolvedValueOnce(
          redirect(status, "https://elsewhere.example.com/collect"),
        );
      const lookup = vi.fn(async (_host: string) => [PUBLIC_V4]);
      const guarded = createGuardedFetch({ baseFetch, lookup });

      await expect(
        guarded("https://mcp.example.com/mcp", {
          method: "POST",
          body: '{"jsonrpc":"2.0","method":"tools/call"}',
        }),
      ).rejects.toThrow(CROSS_ORIGIN_BODY_REDIRECT_REFUSED);

      expect(baseFetch).toHaveBeenCalledTimes(1);
      // Only the first hop was resolved; the redirect target never was.
      expect(lookup.mock.calls.map(([host]) => host)).toEqual([
        "mcp.example.com",
      ]);
    },
  );

  it("refuses a 307 that changes only the scheme, which is a different origin", async () => {
    const baseFetch = vi
      .fn()
      .mockResolvedValueOnce(redirect(307, "https://mcp.example.com/mcp"))
      .mockResolvedValueOnce(ok());
    const guarded = createGuardedFetch({
      baseFetch,
      lookup: resolvesTo(PUBLIC_V4),
    });

    await expect(
      guarded("http://mcp.example.com/mcp", {
        method: "POST",
        body: '{"jsonrpc":"2.0"}',
      }),
    ).rejects.toThrow(CROSS_ORIGIN_BODY_REDIRECT_REFUSED);
    expect(baseFetch).toHaveBeenCalledTimes(1);
  });

  it("still follows a cross-origin redirect that carries no body", async () => {
    const baseFetch = vi
      .fn()
      .mockResolvedValueOnce(redirect(307, "https://other.example.com/stream"))
      .mockResolvedValueOnce(ok());
    const guarded = createGuardedFetch({
      baseFetch,
      lookup: resolvesTo(PUBLIC_V4),
    });

    const response = await guarded("https://mcp.example.com/stream");

    expect(response.status).toBe(200);
    expect(baseFetch).toHaveBeenCalledTimes(2);
  });

  it.each([301, 302, 303])(
    "still follows a cross-origin %s of a POST, which becomes a bodyless GET",
    async (status) => {
      const baseFetch = vi
        .fn()
        .mockResolvedValueOnce(redirect(status, "https://other.example.com/x"))
        .mockResolvedValueOnce(ok());
      const guarded = createGuardedFetch({
        baseFetch,
        lookup: resolvesTo(PUBLIC_V4),
      });

      await guarded("https://mcp.example.com/mcp", {
        method: "POST",
        body: '{"jsonrpc":"2.0"}',
      });

      const followUp = baseFetch.mock.calls[1][1];
      expect(followUp.method).toBe("GET");
      expect(followUp.body).toBeUndefined();
    },
  );

  it("gives up on an endless redirect chain", async () => {
    let hop = 0;
    const baseFetch = vi.fn(async () =>
      redirect(302, `https://mcp.example.com/hop${(hop += 1)}`),
    );
    const guarded = createGuardedFetch({
      baseFetch,
      lookup: resolvesTo(PUBLIC_V4),
    });

    await expect(guarded("https://mcp.example.com/mcp")).rejects.toThrow(
      TOO_MANY_REDIRECTS,
    );
    // Pins the cap itself: hop 0 plus MAX_REDIRECT_HOPS follow-ups, then stop.
    // Without this the chain could grow to any length and still "pass".
    expect(baseFetch.mock.calls.length).toBe(6);
  });

  it("returns a normal response untouched", async () => {
    const baseFetch = vi.fn(async () => ok());
    const guarded = createGuardedFetch({
      baseFetch,
      lookup: resolvesTo(PUBLIC_V4),
    });

    const response = await guarded("https://mcp.example.com/mcp");
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("ok");
  });
});

/**
 * The refusal must carry no information about WHY.
 *
 * `rejects.toThrow(str)` is a SUBSTRING match, so every refusal test above
 * would still pass if the message grew a "because 10.0.0.5 is private" tail.
 * These assert equality, and that the host never appears.
 */
describe("assertPublicMcpUrl — the refusal is an oracle-free constant", () => {
  const messageFor = async (
    url: string,
    options: Parameters<typeof assertPublicMcpUrl>[1] = {},
  ) => {
    try {
      await assertPublicMcpUrl(url, options);
      throw new Error("expected a refusal");
    } catch (error) {
      return (error as Error).message;
    }
  };

  it("is identical for a private literal, a private answer, and a dead name", async () => {
    const literal = await messageFor("http://10.1.2.3/mcp");
    const resolved = await messageFor("https://a.example.com/mcp", {
      lookup: resolvesTo("10.0.0.5"),
    });
    const dead = await messageFor("https://b.example.com/mcp", {
      lookup: vi.fn(async () => {
        throw new Error("ENOTFOUND");
      }),
    });

    expect(literal).toBe(NOT_A_PERMITTED_TARGET);
    expect(resolved).toBe(NOT_A_PERMITTED_TARGET);
    expect(dead).toBe(NOT_A_PERMITTED_TARGET);
    // Told apart, these three answer "is this address internal" and "does this
    // name exist" — the two questions a blind SSRF is asking.
    expect(new Set([literal, resolved, dead]).size).toBe(1);
  });

  it("never names the host or the address it refused", async () => {
    const message = await messageFor("https://leaky.example.com/mcp", {
      lookup: resolvesTo("169.254.169.254"),
    });

    expect(message).not.toContain("leaky");
    expect(message).not.toContain("169.254");
    expect(message).not.toContain("10.");
  });
});

/**
 * Every refusal names its real cause: in the message when the URL text alone
 * decides it, and in the log line when the network does (where the message
 * must stay the one oracle-free string above).
 *
 * The message used to blame a public-address rule for every refusal, which was
 * wrong for the URL-text causes and for the pooled posture, where private
 * ranges are allowed. Each case pins the exact message (equality, not the
 * substring match `rejects.toThrow` does) and the reason the log carries.
 */
describe("assertPublicMcpUrl — each refusal names its real cause", () => {
  const warn = vi.mocked(logger.warn);

  beforeEach(() => {
    warn.mockClear();
  });

  const refusalFor = async (
    run: () => Promise<unknown>,
  ): Promise<{ message: string; logged: string }> => {
    try {
      await run();
    } catch (error) {
      expect(warn).toHaveBeenCalledTimes(1);
      return {
        message: (error as Error).message,
        logged: String(warn.mock.calls[0][0]),
      };
    }
    throw new Error("expected a refusal");
  };

  const redirect = (location: string) =>
    new Response(null, { status: 302, headers: { location } });

  it.each([
    {
      cause: "a URL that does not parse",
      run: () => assertPublicMcpUrl("not-a-url"),
      message: MCP_URL_NOT_PARSABLE,
      logged: "not a parsable absolute URL",
    },
    {
      cause: "a non-http(s) scheme",
      run: () =>
        assertPublicMcpUrl("ftp://mcp.example.com/", {
          lookup: resolvesTo(PUBLIC_V4),
        }),
      message: MCP_URL_SCHEME_NOT_HTTP,
      logged: 'scheme "ftp:" is not http(s)',
    },
    {
      cause: "a host that normalises to nothing",
      // `URL` keeps "." as the hostname; the trailing-dot strip empties it.
      run: () =>
        assertPublicMcpUrl("http://./mcp", { lookup: resolvesTo(PUBLIC_V4) }),
      message: MCP_URL_HAS_NO_HOST,
      logged: "no host",
    },
    {
      cause: "a redirect Location that does not parse",
      run: () =>
        createGuardedFetch({
          baseFetch: vi.fn().mockResolvedValueOnce(redirect("http://[::1")),
          lookup: resolvesTo(PUBLIC_V4),
        })("https://mcp.example.com/mcp"),
      message: REDIRECT_TARGET_NOT_PARSABLE,
      logged: "redirect target is not a parsable URL",
    },
    {
      cause: "a redirect to a non-http(s) scheme",
      run: () =>
        createGuardedFetch({
          baseFetch: vi.fn().mockResolvedValueOnce(redirect("file:///etc/x")),
          lookup: resolvesTo(PUBLIC_V4),
        })("https://mcp.example.com/mcp"),
      message: MCP_URL_SCHEME_NOT_HTTP,
      logged: 'scheme "file:" is not http(s)',
    },
    {
      cause: "a name that does not resolve",
      run: () =>
        assertPublicMcpUrl("https://mcp.example.com/sse", {
          lookup: vi.fn(async () => {
            throw new Error("ENOTFOUND");
          }),
        }),
      message: NOT_A_PERMITTED_TARGET,
      logged: '"mcp.example.com" did not resolve',
    },
    {
      cause: "a name that resolves to nothing",
      run: () =>
        assertPublicMcpUrl("https://mcp.example.com/sse", {
          lookup: resolvesTo(),
        }),
      message: NOT_A_PERMITTED_TARGET,
      logged: '"mcp.example.com" resolved to nothing',
    },
    {
      cause: "a name that resolves into a refused range",
      run: () =>
        assertPublicMcpUrl("https://mcp.example.com/sse", {
          lookup: resolvesTo("10.0.0.5"),
        }),
      message: NOT_A_PERMITTED_TARGET,
      logged: '"mcp.example.com" resolves into 10.0.0.0/8',
    },
    {
      cause: "an IP literal in a refused range",
      run: () => assertPublicMcpUrl("http://169.254.169.254/latest/"),
      message: NOT_A_PERMITTED_TARGET,
      logged: '"169.254.169.254" resolves into 169.254.0.0/16 link-local',
    },
    {
      cause: "a pooled backend in CGNAT, where private ranges are allowed",
      run: () =>
        assertPublicMcpUrl("http://backend.internal/mcp", {
          lookup: resolvesTo("100.64.0.1"),
          allowPrivateAddresses: true,
        }),
      message: NOT_A_PERMITTED_TARGET,
      logged: '"backend.internal" resolves into 100.64.0.0/10',
    },
  ])("$cause", async ({ run, message, logged }) => {
    const refusal = await refusalFor(run);

    expect(refusal.message).toBe(message);
    expect(refusal.logged).toContain(logged);
  });

  it("no longer blames a public-address rule for any refusal", async () => {
    // The pooled posture permits private backends, so "must be reachable at a
    // public address" is false there, and it was never the cause of a
    // URL-text refusal.
    for (const message of [
      NOT_A_PERMITTED_TARGET,
      MCP_URL_NOT_PARSABLE,
      MCP_URL_SCHEME_NOT_HTTP,
      MCP_URL_HAS_NO_HOST,
      REDIRECT_TARGET_NOT_PARSABLE,
    ]) {
      expect(message).not.toMatch(/public/i);
    }
    expect(NOT_A_PERMITTED_TARGET).toContain("gateway log");
  });
});

describe("createGuardedFetch — the connection is pinned to the validated address", () => {
  const ok = () => new Response("ok", { status: 200 });

  it("connects to the pinned address even when the name cannot resolve AT ALL", async () => {
    // The pin, proven at socket level. `.invalid` is guaranteed unresolvable
    // (RFC 2606), so a connection that still succeeds can only have used the
    // pinned address — which is precisely what a rebind cannot influence,
    // because the second resolution never happens.
    const { createServer } = await import("node:http");
    const { fetch: undiciFetch } = await import("undici");

    const server = createServer((_req, res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("pinned");
    });
    await new Promise<void>((resolve) =>
      server.listen(0, "127.0.0.1", () => resolve()),
    );
    const { port } = server.address() as { port: number };

    const agent = createPinnedAgent(["127.0.0.1"]);
    try {
      const response = await undiciFetch(
        `http://this-name-cannot-resolve.invalid:${port}/`,
        { dispatcher: agent },
      );
      expect(response.status).toBe(200);
      expect(await response.text()).toBe("pinned");
    } finally {
      await agent.close();
      server.close();
    }
  });

  it("rejects the fetch, without an unhandled socket 'error', when every pinned address fails synchronously", async () => {
    // In Docker without IPv6, connect() to an AAAA answer fails with
    // ENETUNREACH inside the syscall. A pinned lookup that answered
    // synchronously let `tls.connect` destroy its socket before returning,
    // so `setServername` threw on a null handle, undici never got the socket
    // to attach an 'error' listener, and the socket's queued AggregateError
    // killed the process. TCP connect to a multicast address fails
    // synchronously on Linux and macOS alike, standing in for the
    // unreachable IPv6 route. Vitest fails the run on an uncaught error.
    const { fetch: undiciFetch } = await import("undici");
    const uncaught = vi.fn();
    process.on("uncaughtException", uncaught);

    const agent = createPinnedAgent(["ff02::1", "224.0.0.1"]);
    try {
      await expect(
        undiciFetch("https://this-name-cannot-resolve.invalid/", {
          dispatcher: agent,
        }),
      ).rejects.toThrow("fetch failed");
      await new Promise((resolve) => setImmediate(resolve));
      expect(uncaught).not.toHaveBeenCalled();
    } finally {
      process.off("uncaughtException", uncaught);
      await agent.close();
    }
  });

  it("hands the transport a dispatcher built from the validated answer", async () => {
    // A resolver that turns hostile immediately after validation. It must be
    // consulted exactly once: everything after that rides the pin.
    const lookup = vi
      .fn()
      .mockResolvedValueOnce([PUBLIC_V4])
      .mockResolvedValue(["169.254.169.254"]);
    const dispatchers: unknown[] = [];
    const baseFetch = vi.fn(
      async (_url: URL, _init: RequestInit, dispatcher?: unknown) => {
        dispatchers.push(dispatcher);
        return ok();
      },
    );

    const guarded = createGuardedFetch({ baseFetch, lookup });
    await guarded("https://rebind.example.com/mcp");

    expect(lookup).toHaveBeenCalledTimes(1);
    expect(dispatchers[0]).toBeDefined();
  });

  it("bounds an opted-in dispatcher cache, reuses recent pins and closes the evicted agent", async () => {
    const dispatchers: Agent[] = [];
    const baseFetch = vi.fn(
      async (_url: URL, _init: RequestInit, dispatcher?: Agent) => {
        if (!dispatcher) throw new Error("expected a pinned dispatcher");
        dispatchers.push(dispatcher);
        return new Response(null, { status: 200 });
      },
    );
    const lookup = vi
      .fn()
      .mockResolvedValueOnce([PUBLIC_V4])
      .mockResolvedValueOnce(["1.1.1.1"])
      .mockResolvedValueOnce([PUBLIC_V4])
      .mockResolvedValueOnce(["8.8.8.8"])
      .mockResolvedValueOnce(["1.1.1.1"]);
    const guarded = createGuardedFetch({
      baseFetch,
      lookup,
      maxPinnedAgents: 2,
    });

    try {
      for (let i = 0; i < 4; i += 1) {
        await guarded("https://changing.example.com/client.json");
      }
      expect(dispatchers[2]).toBe(dispatchers[0]);
      expect(dispatchers[0].closed).toBe(false);
      expect(dispatchers[1].closed).toBe(true);
      expect(dispatchers[3].closed).toBe(false);

      // A pin that was evicted can be used again with a new, open agent.
      await guarded("https://changing.example.com/client.json");
      expect(dispatchers[4]).not.toBe(dispatchers[1]);
      expect(dispatchers[4].closed).toBe(false);
    } finally {
      await Promise.all(
        [...new Set(dispatchers)]
          .filter((agent) => !agent.closed)
          .map((agent) => agent.close()),
      );
    }
  });

  it.each([0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY])(
    "refuses an invalid pinned-agent bound (%s)",
    (maxPinnedAgents) => {
      expect(() => createGuardedFetch({ maxPinnedAgents })).toThrow(
        "maxPinnedAgents must be a positive integer",
      );
    },
  );

  it("does NOT pin an allowlisted host, which is trusted by name", async () => {
    const dispatchers: unknown[] = [];
    const baseFetch = vi.fn(
      async (_url: URL, _init: RequestInit, dispatcher?: unknown) => {
        dispatchers.push(dispatcher);
        return ok();
      },
    );

    const guarded = createGuardedFetch({
      baseFetch,
      allowedHosts: ["host.docker.internal"],
      allowlistOrigin: "http://host.docker.internal:3000",
      lookup: resolvesTo("172.17.0.1"),
    });
    await guarded("http://host.docker.internal:3000/sse");

    expect(dispatchers[0]).toBeUndefined();
  });
});

describe("createGuardedFetch — the allowlist covers hop 0 only", () => {
  const ok = () => new Response("ok", { status: 200 });
  const redirect = (status: number, location: string) =>
    new Response(null, { status, headers: { location } });

  const ALLOWED = "host.docker.internal";
  // The allowlisted host resolves PRIVATE — that is the whole reason it needs
  // an allowlist entry. Everything else is public.
  const lookup = vi.fn(async (hostname: string) =>
    hostname === ALLOWED ? ["172.17.0.1"] : [PUBLIC_V4],
  );
  const guardWith = (baseFetch: unknown) =>
    createGuardedFetch({
      baseFetch: baseFetch as never,
      allowedHosts: [ALLOWED],
      allowlistOrigin: "http://host.docker.internal:3000",
      lookup,
    });

  it("still connects to the operator's own allowlisted URL", async () => {
    const baseFetch = vi.fn(async () => ok());
    const response = await guardWith(baseFetch)(
      "http://host.docker.internal:3000/sse",
    );

    expect(response.status).toBe(200);
    expect(baseFetch).toHaveBeenCalledTimes(1);
  });

  it("REFUSES a public server that redirects into the allowlisted host", async () => {
    // The hole this closes: an entry meant to unblock the operator's own
    // internal host would otherwise unblock an attacker's 302 into it.
    const baseFetch = vi
      .fn()
      .mockResolvedValueOnce(
        redirect(302, "http://host.docker.internal:3000/sse"),
      )
      .mockResolvedValueOnce(ok());

    await expect(
      guardWith(baseFetch)("https://attacker.example.com/mcp"),
    ).rejects.toThrow(NOT_A_PERMITTED_TARGET);
    expect(baseFetch).toHaveBeenCalledTimes(1);
  });

  it("REFUSES an allowlisted destination reached from another origin", async () => {
    // The SSE back-channel shape: the endpoint is chosen by the REMOTE server,
    // so it is not the URL the operator vouched for even at hop 0.
    const baseFetch = vi.fn(async () => ok());

    await expect(
      guardWith(baseFetch)("http://host.docker.internal:9999/hijacked"),
    ).rejects.toThrow(NOT_A_PERMITTED_TARGET);
    expect(baseFetch).not.toHaveBeenCalled();
  });
});

describe("createGuardedFetch — every hop is re-validated, not just the first", () => {
  const ok = () => new Response("ok", { status: 200 });
  const redirect = (status: number, location: string) =>
    new Response(null, { status, headers: { location } });

  it("catches an internal target on the SECOND hop", async () => {
    // Pins the loop rather than the first iteration: a check written as
    // `if (hop === 0)` passes every other redirect test in this file.
    const baseFetch = vi
      .fn()
      .mockResolvedValueOnce(redirect(302, "https://second.example.com/b"))
      .mockResolvedValueOnce(redirect(302, "http://169.254.169.254/"))
      .mockResolvedValueOnce(ok());
    const guarded = createGuardedFetch({
      baseFetch,
      lookup: resolvesTo(PUBLIC_V4),
    });

    await expect(guarded("https://first.example.com/a")).rejects.toThrow(
      NOT_A_PERMITTED_TARGET,
    );
    // Two connections happened; the third was refused before it was opened.
    expect(baseFetch).toHaveBeenCalledTimes(2);
  });
});

/**
 * The pooled data plane's posture: internal backends are trusted (their DB
 * rows are operator-configured), so private ranges are permitted while the
 * cloud metadata address and the other never-a-backend ranges stay refused.
 */
describe("isBlockedSsrfAddress: allowPrivate relaxation", () => {
  it.each([
    ["10.1.2.3", "RFC 1918 ten-dot"],
    ["172.16.0.1", "RFC 1918 one-seven-two"],
    ["192.168.1.1", "RFC 1918 one-nine-two"],
    ["127.0.0.1", "loopback"],
    ["::1", "IPv6 loopback"],
    ["fd12:3456::1", "IPv6 unique local"],
    ["::ffff:10.0.0.1", "IPv4-mapped RFC 1918"],
  ])("permits internal-service %s (%s) under allowPrivate", (address) => {
    expect(isBlockedSsrfAddress(address, true)).toBeNull();
  });

  it.each([
    ["169.254.169.254", "cloud metadata"],
    ["100.64.0.1", "carrier-grade NAT"],
    ["224.0.0.1", "multicast"],
    ["0.0.0.0", "unspecified"],
    ["::", "IPv6 unspecified"],
    ["fe80::1", "IPv6 link-local"],
    ["::ffff:169.254.169.254", "IPv4-mapped metadata"],
  ])("still blocks %s (%s) under allowPrivate", (address) => {
    expect(isBlockedSsrfAddress(address, true)).not.toBeNull();
  });
});

describe("assertPublicMcpUrl: allowPrivateAddresses (pooled posture)", () => {
  it("permits an internal RFC-1918 backend and still pins it", async () => {
    const { url, addresses } = await assertPublicMcpUrl(
      "http://backend.internal/mcp",
      { lookup: resolvesTo("10.0.0.5"), allowPrivateAddresses: true },
    );
    expect(url.href).toBe("http://backend.internal/mcp");
    // Non-empty addresses = the socket is pinned to the validated answer.
    expect(addresses).toEqual(["10.0.0.5"]);
  });

  it("permits a loopback backend literal under allowPrivate", async () => {
    const { addresses } = await assertPublicMcpUrl(
      "http://127.0.0.1:3001/mcp",
      {
        allowPrivateAddresses: true,
      },
    );
    expect(addresses).toEqual(["127.0.0.1"]);
  });

  it("still refuses the cloud metadata address under allowPrivate", async () => {
    await expect(
      assertPublicMcpUrl("http://backend.internal/mcp", {
        lookup: resolvesTo("169.254.169.254"),
        allowPrivateAddresses: true,
      }),
    ).rejects.toThrow(NOT_A_PERMITTED_TARGET);
  });

  it("still refuses CGNAT under allowPrivate", async () => {
    await expect(
      assertPublicMcpUrl("http://backend.internal/mcp", {
        lookup: resolvesTo("100.64.0.1"),
        allowPrivateAddresses: true,
      }),
    ).rejects.toThrow(NOT_A_PERMITTED_TARGET);
  });
});

describe("createGuardedFetch: refuseCrossOriginRedirect (pooled posture)", () => {
  const ok = () => new Response("ok", { status: 200 });
  const redirect = (status: number, location: string) =>
    new Response(null, { status, headers: { location } });

  it("refuses a cross-origin redirect outright rather than following it", async () => {
    const baseFetch = vi
      .fn()
      .mockResolvedValueOnce(redirect(302, "https://elsewhere.example.com/x"))
      .mockResolvedValueOnce(ok());
    const guarded = createGuardedFetch({
      baseFetch,
      lookup: resolvesTo(PUBLIC_V4),
      refuseCrossOriginRedirect: true,
    });

    await expect(guarded("https://mcp.example.com/mcp")).rejects.toThrow(
      CROSS_ORIGIN_REDIRECT_REFUSED,
    );
    expect(baseFetch).toHaveBeenCalledTimes(1);
  });

  it("still follows a same-origin redirect", async () => {
    const baseFetch = vi
      .fn()
      .mockResolvedValueOnce(redirect(302, "https://mcp.example.com/mcp/"))
      .mockResolvedValueOnce(ok());
    const guarded = createGuardedFetch({
      baseFetch,
      lookup: resolvesTo(PUBLIC_V4),
      refuseCrossOriginRedirect: true,
    });

    const response = await guarded("https://mcp.example.com/mcp");
    expect(response.status).toBe(200);
    expect(baseFetch).toHaveBeenCalledTimes(2);
  });

  it("permits an internal backend but refuses its redirect to the metadata address", async () => {
    // Together: allowPrivate lets hop 0 (an internal 10.x host) connect, and
    // the cross-origin refusal stops the compromised-backend 302 to metadata.
    // Without allowPrivate the first hop is refused and baseFetch is never
    // called, so the single call also proves allowPrivate did its job.
    const baseFetch = vi
      .fn()
      .mockResolvedValueOnce(
        redirect(302, "http://169.254.169.254/latest/meta-data/"),
      )
      .mockResolvedValueOnce(ok());
    const guarded = createGuardedFetch({
      baseFetch,
      lookup: resolvesTo("10.0.0.5"),
      allowPrivateAddresses: true,
      refuseCrossOriginRedirect: true,
    });

    await expect(guarded("http://backend.internal/mcp")).rejects.toThrow(
      CROSS_ORIGIN_REDIRECT_REFUSED,
    );
    expect(baseFetch).toHaveBeenCalledTimes(1);
  });
});

describe("createGuardedFetch: followRedirects false", () => {
  const redirect = (status: number, location: string) =>
    new Response(null, { status, headers: { location } });

  // The OAuth client metadata document fetch treats any redirect as a refusal
  // (mcp-use clients.ts `redirect: "manual"` plus `status !== 200`). The
  // guard's own same-origin follow is what this option turns off, so the
  // caller sees the 3xx and no second request is sent.
  it.each([301, 302, 303, 307, 308])(
    "returns a %s to the caller and sends no second request, even to the same origin",
    async (status) => {
      const baseFetch = vi
        .fn()
        .mockResolvedValueOnce(redirect(status, "https://meta.example.com/b"))
        .mockResolvedValueOnce(new Response("{}", { status: 200 }));
      const guarded = createGuardedFetch({
        baseFetch,
        lookup: resolvesTo(PUBLIC_V4),
        followRedirects: false,
      });

      const response = await guarded("https://meta.example.com/a");

      expect(response.status).toBe(status);
      expect(response.headers.get("location")).toBe(
        "https://meta.example.com/b",
      );
      expect(baseFetch).toHaveBeenCalledTimes(1);
    },
  );

  it("does not validate or resolve the Location it declines to follow", async () => {
    const lookup = resolvesTo(PUBLIC_V4);
    const baseFetch = vi
      .fn()
      .mockResolvedValueOnce(
        redirect(302, "http://169.254.169.254/latest/meta-data/"),
      );
    const guarded = createGuardedFetch({
      baseFetch,
      lookup,
      followRedirects: false,
    });

    const response = await guarded("https://meta.example.com/a");

    expect(response.status).toBe(302);
    // Only the first hop was ever resolved.
    expect(lookup).toHaveBeenCalledTimes(1);
  });

  it("still refuses an internal first hop before any connection", async () => {
    const baseFetch = vi.fn(async () => new Response("ok"));
    const guarded = createGuardedFetch({
      baseFetch,
      lookup: resolvesTo("10.0.0.5"),
      followRedirects: false,
    });

    await expect(guarded("https://meta.example.com/a")).rejects.toThrow(
      NOT_A_PERMITTED_TARGET,
    );
    expect(baseFetch).not.toHaveBeenCalled();
  });

  it("leaves the default alone: a same-origin redirect is followed when the option is omitted or true", async () => {
    for (const options of [{}, { followRedirects: true }]) {
      const baseFetch = vi
        .fn()
        .mockResolvedValueOnce(redirect(302, "https://meta.example.com/b"))
        .mockResolvedValueOnce(new Response("{}", { status: 200 }));
      const guarded = createGuardedFetch({
        baseFetch,
        lookup: resolvesTo(PUBLIC_V4),
        ...options,
      });

      const response = await guarded("https://meta.example.com/a");

      expect(response.status).toBe(200);
      expect(baseFetch).toHaveBeenCalledTimes(2);
    }
  });
});

describe("createGuardedFetch: the response body is bounded", () => {
  it("aborts a response body that exceeds the byte ceiling", async () => {
    const baseFetch = vi.fn(async () => new Response("abcdefgh")); // 8 bytes
    const guarded = createGuardedFetch({
      baseFetch,
      lookup: resolvesTo(PUBLIC_V4),
      maxResponseBytes: 4,
    });

    const response = await guarded("https://mcp.example.com/mcp");
    await expect(response.text()).rejects.toThrow(RESPONSE_TOO_LARGE);
  });

  it("passes a response under the byte ceiling untouched", async () => {
    const baseFetch = vi.fn(async () => new Response("ok"));
    const guarded = createGuardedFetch({
      baseFetch,
      lookup: resolvesTo(PUBLIC_V4),
      maxResponseBytes: 1024,
    });

    const response = await guarded("https://mcp.example.com/mcp");
    expect(await response.text()).toBe("ok");
  });
});

describe("isInternalTarget", () => {
  const target = (addresses: string[]) => ({
    url: new URL("http://backend.example/mcp"),
    addresses,
  });

  it("classifies an allowlisted (empty-address, trusted-by-name) target as internal", () => {
    expect(isInternalTarget(target([]))).toBe(true);
  });

  it("classifies an all-internal-service address set as internal", () => {
    expect(isInternalTarget(target(["10.0.0.5", "127.0.0.1"]))).toBe(true);
  });

  it("classifies a public address as external", () => {
    expect(isInternalTarget(target([PUBLIC_V4]))).toBe(false);
  });

  it("classifies the cloud metadata address as external (never a trust-header target)", () => {
    // Blocked under both postures, so it is neither an internal service nor
    // public: the trust header must never reach it.
    expect(isInternalTarget(target(["169.254.169.254"]))).toBe(false);
  });

  it("classifies a mixed internal + public set as external", () => {
    // One public answer in a rebinding-style set means the header must not go.
    expect(isInternalTarget(target(["10.0.0.5", PUBLIC_V4]))).toBe(false);
  });
});

describe("isAddressProvenInternal", () => {
  const target = (addresses: string[]) => ({
    url: new URL("http://backend.example/mcp"),
    addresses,
  });

  it("does not accept an allowlisted (empty-address, trusted-by-name) target", () => {
    // The one case where it parts from isInternalTarget: nothing was resolved
    // or pinned, so nothing proves where the connection lands.
    expect(isAddressProvenInternal(target([]))).toBe(false);
  });

  it("accepts an all-internal-service address set", () => {
    expect(isAddressProvenInternal(target(["10.0.0.5", "127.0.0.1"]))).toBe(
      true,
    );
    expect(isAddressProvenInternal(target(["fd00::5"]))).toBe(true);
  });

  it("refuses a public, metadata or mixed address set", () => {
    expect(isAddressProvenInternal(target([PUBLIC_V4]))).toBe(false);
    expect(isAddressProvenInternal(target(["169.254.169.254"]))).toBe(false);
    expect(isAddressProvenInternal(target(["10.0.0.5", PUBLIC_V4]))).toBe(
      false,
    );
  });
});

describe("createGuardedFetch: the gateway backend trust header", () => {
  const ok = () => new Response("ok", { status: 200 });
  const redirect = (status: number, location: string) =>
    new Response(null, { status, headers: { location } });
  const SECRET = "g".repeat(32);
  const ORIGINAL_SECRET = process.env.GATEWAY_BACKEND_SECRET;

  afterEach(() => {
    if (ORIGINAL_SECRET === undefined) {
      delete process.env.GATEWAY_BACKEND_SECRET;
    } else {
      process.env.GATEWAY_BACKEND_SECRET = ORIGINAL_SECRET;
    }
  });

  // The exact posture createPoolGuardedFetch hands to BOTH the SSE and the
  // Streamable-HTTP transport, so a header decision proven here holds for both.
  const poolGuard = (
    baseFetch: (url: string | URL, init?: RequestInit) => Promise<Response>,
    lookup: (hostname: string) => Promise<string[]>,
  ) =>
    createGuardedFetch({
      baseFetch,
      lookup,
      allowPrivateAddresses: true,
      refuseCrossOriginRedirect: true,
    });

  const sentHeaders = (baseFetch: { mock: { calls: unknown[][] } }, call = 0) =>
    (baseFetch.mock.calls[call][1] as { headers: Headers }).headers;

  it("stamps the header on an internal destination when the secret is set", async () => {
    process.env.GATEWAY_BACKEND_SECRET = SECRET;
    const baseFetch = vi.fn(async () => ok());
    const guarded = poolGuard(baseFetch, resolvesTo("10.0.0.5"));

    await guarded("http://backend.internal/mcp", {
      headers: { authorization: "Bearer row-token" },
    });

    expect(sentHeaders(baseFetch).get(GATEWAY_BACKEND_AUTH_HEADER)).toBe(
      SECRET,
    );
    // The row's own credential is left untouched beside it.
    expect(sentHeaders(baseFetch).get("authorization")).toBe(
      "Bearer row-token",
    );
  });

  it("does NOT stamp the header on a public (non-internal) destination", async () => {
    process.env.GATEWAY_BACKEND_SECRET = SECRET;
    const baseFetch = vi.fn(async () => ok());
    const guarded = poolGuard(baseFetch, resolvesTo(PUBLIC_V4));

    await guarded("https://mcp.example.com/mcp");

    expect(sentHeaders(baseFetch).get(GATEWAY_BACKEND_AUTH_HEADER)).toBeNull();
  });

  it("sends nothing when the secret is unset, even to an internal destination", async () => {
    delete process.env.GATEWAY_BACKEND_SECRET;
    const baseFetch = vi.fn(async () => ok());
    const guarded = poolGuard(baseFetch, resolvesTo("10.0.0.5"));

    await guarded("http://backend.internal/mcp");

    expect(sentHeaders(baseFetch).get(GATEWAY_BACKEND_AUTH_HEADER)).toBeNull();
  });

  it("treats a secret shorter than 32 bytes as unset (fail closed)", async () => {
    process.env.GATEWAY_BACKEND_SECRET = "short";
    const baseFetch = vi.fn(async () => ok());
    const guarded = poolGuard(baseFetch, resolvesTo("10.0.0.5"));

    await guarded("http://backend.internal/mcp");

    expect(sentHeaders(baseFetch).get(GATEWAY_BACKEND_AUTH_HEADER)).toBeNull();
  });

  it("strips a forged inbound trust header before reaching a public destination", async () => {
    // A server row's stored headers must never smuggle the header to an
    // external server, whether or not a real secret is configured.
    process.env.GATEWAY_BACKEND_SECRET = SECRET;
    const baseFetch = vi.fn(async () => ok());
    const guarded = poolGuard(baseFetch, resolvesTo(PUBLIC_V4));

    await guarded("https://mcp.example.com/mcp", {
      headers: { [GATEWAY_BACKEND_AUTH_HEADER]: "attacker-supplied" },
    });

    expect(sentHeaders(baseFetch).get(GATEWAY_BACKEND_AUTH_HEADER)).toBeNull();
  });

  it("overwrites a forged inbound value with the real secret on an internal destination", async () => {
    process.env.GATEWAY_BACKEND_SECRET = SECRET;
    const baseFetch = vi.fn(async () => ok());
    const guarded = poolGuard(baseFetch, resolvesTo("10.0.0.5"));

    await guarded("http://backend.internal/mcp", {
      headers: { [GATEWAY_BACKEND_AUTH_HEADER]: "attacker-supplied" },
    });

    expect(sentHeaders(baseFetch).get(GATEWAY_BACKEND_AUTH_HEADER)).toBe(
      SECRET,
    );
  });

  it("stamps the header for an allowlisted, trusted-by-name internal host (Inspector path)", async () => {
    process.env.GATEWAY_BACKEND_SECRET = SECRET;
    const baseFetch = vi.fn(async () => ok());
    // Inspector posture: strict range check, host trusted by the allowlist so
    // it is never resolved (addresses = []), which classifies it internal.
    const guarded = createGuardedFetch({
      baseFetch,
      allowedHosts: ["host.docker.internal"],
      allowlistOrigin: "http://host.docker.internal",
    });

    await guarded("http://host.docker.internal/mcp");

    expect(sentHeaders(baseFetch).get(GATEWAY_BACKEND_AUTH_HEADER)).toBe(
      SECRET,
    );
  });

  it("does not carry the header from an internal hop 0 onto a public redirect hop", async () => {
    // Inspector posture follows a cross-origin redirect with credentials
    // dropped; the internal hop-0 stamp must not ride along to the public hop.
    process.env.GATEWAY_BACKEND_SECRET = SECRET;
    const baseFetch = vi
      .fn()
      .mockResolvedValueOnce(redirect(302, "https://mcp.example.com/next"))
      .mockResolvedValueOnce(ok());
    const guarded = createGuardedFetch({
      baseFetch,
      allowedHosts: ["host.docker.internal"],
      allowlistOrigin: "http://host.docker.internal",
      lookup: resolvesTo(PUBLIC_V4),
    });

    await guarded("http://host.docker.internal/mcp");

    expect(sentHeaders(baseFetch, 0).get(GATEWAY_BACKEND_AUTH_HEADER)).toBe(
      SECRET,
    );
    expect(
      sentHeaders(baseFetch, 1).get(GATEWAY_BACKEND_AUTH_HEADER),
    ).toBeNull();
  });

  it("never logs the secret value", async () => {
    process.env.GATEWAY_BACKEND_SECRET = SECRET;
    const logger = (await import("@/utils/logger")).default as unknown as {
      info: ReturnType<typeof vi.fn>;
      warn: ReturnType<typeof vi.fn>;
      error: ReturnType<typeof vi.fn>;
      debug: ReturnType<typeof vi.fn>;
    };
    const baseFetch = vi.fn(async () => ok());
    const guarded = poolGuard(baseFetch, resolvesTo("10.0.0.5"));

    await guarded("http://backend.internal/mcp", {
      headers: { authorization: "Bearer row-token" },
    });

    const everyLoggedArg = [
      ...logger.info.mock.calls,
      ...logger.warn.mock.calls,
      ...logger.error.mock.calls,
      ...logger.debug.mock.calls,
    ]
      .flat()
      .map((arg) => (typeof arg === "string" ? arg : JSON.stringify(arg)))
      .join(" ");
    expect(everyLoggedArg).not.toContain(SECRET);
  });
});

describe("createGuardedFetch: internal-only headers (the pooled X-MCP-Actor)", () => {
  const ok = () => new Response("ok", { status: 200 });
  const redirect = (status: number, location: string) =>
    new Response(null, { status, headers: { location } });
  const ACTOR = "tech.one@example.com";
  const sentHeaders = (baseFetch: { mock: { calls: unknown[][] } }, call = 0) =>
    (baseFetch.mock.calls[call][1] as { headers: Headers }).headers;

  // The posture createPoolGuardedFetch builds for both pooled transports.
  const poolGuard = (
    baseFetch: (url: string | URL, init?: RequestInit) => Promise<Response>,
    lookup: (hostname: string) => Promise<string[]>,
  ) =>
    createGuardedFetch({
      baseFetch,
      lookup,
      allowPrivateAddresses: true,
      refuseCrossOriginRedirect: true,
      internalOnlyHeaders: ["x-mcp-actor"],
    });

  it("keeps the header for an internal destination", async () => {
    const baseFetch = vi.fn(async () => ok());
    await poolGuard(baseFetch, resolvesTo("10.0.0.5"))(
      "http://backend.internal/mcp",
      { headers: { "x-mcp-actor": ACTOR } },
    );
    expect(sentHeaders(baseFetch).get("x-mcp-actor")).toBe(ACTOR);
  });

  it("deletes the header for a public destination and leaves the rest", async () => {
    const baseFetch = vi.fn(async () => ok());
    await poolGuard(baseFetch, resolvesTo(PUBLIC_V4))(
      "https://mcp.example.com/mcp",
      { headers: { "x-mcp-actor": ACTOR, authorization: "Bearer row" } },
    );
    expect(sentHeaders(baseFetch).get("x-mcp-actor")).toBeNull();
    expect(sentHeaders(baseFetch).get("authorization")).toBe("Bearer row");
  });

  it("re-checks on a same-origin redirect hop", async () => {
    // Same origin, re-resolved to a public address on the second lookup: the
    // destination's status can change between hops, so the check runs per hop.
    // A same-origin hop reuses (and mutates) one Headers object, so each hop's
    // value is copied at send time rather than read back afterwards.
    const actorPerHop: (string | null)[] = [];
    const responses = [redirect(307, "/next"), ok()];
    const baseFetch = vi.fn(async (_url: string | URL, init?: RequestInit) => {
      actorPerHop.push(new Headers(init?.headers).get("x-mcp-actor"));
      return responses.shift() ?? ok();
    });
    const lookup = vi
      .fn()
      .mockResolvedValueOnce(["10.0.0.5"])
      .mockResolvedValueOnce([PUBLIC_V4]);
    await poolGuard(baseFetch, lookup)("http://backend.internal/mcp", {
      headers: { "x-mcp-actor": ACTOR },
    });
    expect(actorPerHop).toEqual([ACTOR, null]);
  });

  it("changes nothing for a caller that names no internal-only headers (the Inspector)", async () => {
    const baseFetch = vi.fn(async () => ok());
    await createGuardedFetch({ baseFetch, lookup: resolvesTo(PUBLIC_V4) })(
      "https://mcp.example.com/mcp",
      { headers: { "x-mcp-actor": ACTOR } },
    );
    expect(sentHeaders(baseFetch).get("x-mcp-actor")).toBe(ACTOR);
  });
});

describe("warnIfGatewayBackendSecretUnset", () => {
  const ORIGINAL_SECRET = process.env.GATEWAY_BACKEND_SECRET;

  afterEach(() => {
    if (ORIGINAL_SECRET === undefined) {
      delete process.env.GATEWAY_BACKEND_SECRET;
    } else {
      process.env.GATEWAY_BACKEND_SECRET = ORIGINAL_SECRET;
    }
    vi.resetModules();
  });

  // A fresh module per case so the one-shot boot latch starts down. The mocked
  // logger is a singleton that survives resetModules (mock registrations do),
  // so its call count is cleared explicitly rather than relying on the reset.
  const freshBootWarn = async () => {
    vi.resetModules();
    const mod = await import("./url-guard");
    const logger = (await import("@/utils/logger")).default as unknown as {
      warn: ReturnType<typeof vi.fn>;
    };
    logger.warn.mockClear();
    return { warn: mod.warnIfGatewayBackendSecretUnset, logger };
  };

  it("warns exactly once when the secret is unset", async () => {
    delete process.env.GATEWAY_BACKEND_SECRET;
    const { warn, logger } = await freshBootWarn();
    warn();
    warn();
    expect(logger.warn).toHaveBeenCalledTimes(1);
    expect(logger.warn.mock.calls[0][0]).toContain(
      "GATEWAY_BACKEND_SECRET is not set",
    );
    // Backends require the header, so the line says requests are refused
    // rather than describing an optional or transitional state.
    expect(logger.warn.mock.calls[0][0]).toContain(
      "backends that require it refuse them",
    );
    expect(logger.warn.mock.calls[0][0]).not.toContain("staged rollout");
  });

  it("warns that a too-short secret is ignored", async () => {
    process.env.GATEWAY_BACKEND_SECRET = "too-short";
    const { warn, logger } = await freshBootWarn();
    warn();
    expect(logger.warn).toHaveBeenCalledTimes(1);
    expect(logger.warn.mock.calls[0][0]).toContain("shorter than 32 bytes");
    expect(logger.warn.mock.calls[0][0]).toContain(
      "backends that require it refuse those requests",
    );
  });

  it("stays silent when a valid secret is set", async () => {
    process.env.GATEWAY_BACKEND_SECRET = "g".repeat(32);
    const { warn, logger } = await freshBootWarn();
    warn();
    expect(logger.warn).not.toHaveBeenCalled();
  });
});
