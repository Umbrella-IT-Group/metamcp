import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { FetchLike } from "@modelcontextprotocol/sdk/shared/transport.js";
import { ToolListChangedNotificationSchema } from "@modelcontextprotocol/sdk/types.js";
import { ServerParameters } from "@repo/zod-types";

import { describeDbError } from "@/lib/db-error-summary";
import logger from "@/utils/logger";

import { configService } from "../config.service";
import {
  isM365BrokerError,
  isPerUserBrokerError,
  M365BrokerError,
  M365BrokerErrorCode,
} from "../m365/errors";
import { getInjectedFetchForServer } from "../m365/injected-fetch";
import { recordConnectBrokerFailure } from "../m365/request-context";
import { ASSERTED_ACTOR_HEADER, withAssertedActor } from "./asserted-actor";
import {
  classifyBackendAuthRejection,
  describeBackendAuthRejection,
} from "./backend-auth-rejection";
import { describeConnectError, formatConnectionAge } from "./connect-error";
import { connectFailureReasonOf } from "./connect-failure-reason";
import { metamcpLogStore } from "./log-store";
import { releaseRefusedRequests } from "./release-refused-requests";
import { RunningRequests } from "./running-requests";
import { resolveServerBearerToken } from "./server-bearer-crypto";
import { refusedPostStatus } from "./session-error";
import { createGuardedFetch, type McpUrlGuardOptions } from "./url-guard";
import {
  getVerifiedCallerFetchForServer,
  VERIFIED_CALLER_HEADER,
  VERIFIED_CALLER_IDENTITY_HEADER,
  withoutVerifiedCallerHeader,
} from "./verified-caller";

const sleep = (time: number) =>
  new Promise<void>((resolve) => setTimeout(() => resolve(), time));

/**
 * Reason that a remote transport drop fired the `onTransportDrop`
 * callback. `close` means the SDK's `Transport.onclose` fired (the
 * remote dropped us cleanly or the socket EOF'd); `error` means the
 * SDK's `Transport.onerror` fired (network-layer failure surfaced
 * out-of-band, not necessarily fatal but treated as a drop signal).
 */
export type TransportDropReason = "close" | "error";

/**
 * Callback fired when a transport drops asynchronously. The pool wires
 * this to its `invalidateServerConnection` cascade so a watchtower
 * restart on a backend MCP container can be detected and recovered
 * BEFORE the next request hits the dead pool entry.
 *
 * Will NOT fire during a normal `cleanup()` shutdown — `cleanup()`
 * sets a `closing` flag that suppresses the callback so caller-driven
 * teardown is distinguishable from remote drops.
 */
export type TransportDropCallback = (
  reason: TransportDropReason,
  error?: Error,
) => void;

/**
 * Exponential-backoff schedule for reconnect attempts in
 * `connectMetaMcpClient`. Replaces the pre-PR #20 fixed `waitFor = 5000`
 * sleep which was too slow for fast watchtower bounces (3-8s) and
 * unnecessarily fast for cold-start cycles (the backend container
 * takes 20-30s to be ready). The schedule starts at
 * 1s, doubles each attempt, and caps at 30s.
 *
 * Default schedule (attempts 0..6): 1s, 2s, 4s, 8s, 16s, 30s, 30s ...
 * Plus a small ±250ms uniform jitter to avoid synchronized retry
 * thundering when multiple servers bounce at once (watchtower
 * batches updates across a docker-compose project).
 *
 * Tunable via env: `MCP_RECONNECT_BACKOFF_INITIAL_MS`,
 * `MCP_RECONNECT_BACKOFF_MAX_MS`, `MCP_RECONNECT_BACKOFF_MULTIPLIER`.
 */
const RECONNECT_BACKOFF_INITIAL_MS = parseInt(
  process.env.MCP_RECONNECT_BACKOFF_INITIAL_MS || "1000",
  10,
);
const RECONNECT_BACKOFF_MAX_MS = parseInt(
  process.env.MCP_RECONNECT_BACKOFF_MAX_MS || "30000",
  10,
);
const RECONNECT_BACKOFF_MULTIPLIER = parseFloat(
  process.env.MCP_RECONNECT_BACKOFF_MULTIPLIER || "2",
);

/**
 * Compute the backoff delay (ms) for a given zero-indexed attempt
 * number using the configured exponential schedule + uniform jitter.
 * Exported for unit tests; not part of the public API.
 */
export const computeReconnectBackoffMs = (attempt: number): number => {
  const base = Math.min(
    RECONNECT_BACKOFF_MAX_MS,
    RECONNECT_BACKOFF_INITIAL_MS *
      Math.pow(RECONNECT_BACKOFF_MULTIPLIER, attempt),
  );
  return base + Math.random() * 250;
};

/**
 * Upper bound on how long teardown waits for the spec session-termination
 * DELETE before it gives up and closes the transport anyway.
 *
 * Teardown runs on latency-sensitive paths (idle sweep, pool-cap
 * eviction, the `invalidateServerConnection` cascade), so an unbounded
 * DELETE against a backend that is hung, mid-restart or gone would stall
 * pool eviction behind one dead server — the exact failure this fix must
 * not introduce. 2s is generous for the container-to-container round trip
 * every one of our backends actually makes, and short enough that a dead
 * backend costs one blink instead of a wedged pool.
 */
const SESSION_TERMINATE_TIMEOUT_MS = 2000;

/**
 * Send the MCP spec's session-termination `DELETE` (with `Mcp-Session-Id`)
 * to a Streamable-HTTP backend, then let the caller close the transport.
 *
 * WHY THIS EXISTS: the SDK's `Protocol.close()` only closes the LOCAL
 * transport — it never emits the spec DELETE, so every pool teardown left
 * the backend holding a live session object forever. Measured against a
 * live deployment: sessions were created and never terminated against a
 * single backend, roughly a megabyte retained each, walking that backend
 * into a slow OOM cycle.
 * The SDK ships `terminateSession()` for exactly this, but its only call
 * site was the admin-only Inspector DELETE route — never the production
 * pool.
 *
 * THE DELETE CARRIES NO USER TOKEN. For an injected server (`m365`) the
 * DELETE goes through the same per-user fetch as every request, and that
 * fetch mints a token only for a request that can execute a tool
 * (`m365/injected-fetch.ts`, invariant 5). So a user with no usable grant
 * cannot make this DELETE throw: it used to, which left the backend session
 * behind (the leak above) once per failed connect. Any OTHER failure here
 * (a hung or gone backend, an error status) is still the one WARN below.
 *
 * FAIL-OPEN BY DESIGN: a backend that is unreachable, hung, or answers
 * the DELETE with an error must never block or abort pool eviction, so
 * the call is bounded by `SESSION_TERMINATE_TIMEOUT_MS` and every failure
 * becomes exactly one WARN naming the server — surfaced, never swallowed
 * silently, never rethrown into the teardown path.
 *
 * SAFE TO CALL TWICE: the SDK clears its `_sessionId` after a successful
 * DELETE, and `terminateSession()` returns immediately when there is no
 * session id.
 * A double teardown (the same `ConnectedClient` reachable as both an idle
 * and an active slot during an invalidation cascade) therefore sends one
 * DELETE, not two. A FAILED DELETE deliberately leaves the session id in
 * place, so a later teardown retries it rather than orphaning the session.
 */
const terminateBackendSession = async (
  transport: StreamableHTTPClientTransport,
  serverParams: ServerParameters,
): Promise<void> => {
  let timeoutHandle: ReturnType<typeof setTimeout> | undefined;
  try {
    const termination = transport.terminateSession();
    // Attach a sink handler so a rejection arriving AFTER the timeout has
    // already won the race can't surface as an unhandled rejection and
    // take the process down. The race below still observes the original
    // rejection through `termination` itself.
    termination.catch(() => {});

    await Promise.race([
      termination,
      new Promise<never>((_resolve, reject) => {
        timeoutHandle = setTimeout(
          () =>
            reject(
              new Error(
                `Session termination exceeded ${SESSION_TERMINATE_TIMEOUT_MS}ms`,
              ),
            ),
          SESSION_TERMINATE_TIMEOUT_MS,
        );
      }),
    ]);
  } catch (error) {
    logger.warn(
      `Failed to terminate backend session for server ${serverParams.name} (${serverParams.uuid}); closing transport anyway:`,
      error,
    );
  } finally {
    if (timeoutHandle !== undefined) {
      clearTimeout(timeoutHandle);
    }
  }
};

/**
 * A subscriber invoked when the backend MCP server emits
 * `notifications/tools/list_changed`. The proxy layer (and the pool
 * invalidation path) attach subscribers here to fan that signal out to
 * upstream MetaMCP `Server` instances.
 *
 * Subscribers MUST be tolerant of being called multiple times (Set
 * semantics on the field already dedupe identical references; idempotent
 * subscriber bodies handle the over-fire case from pool invalidation).
 */
export type ListChangedSubscriber = () => Promise<void> | void;

export interface ConnectedClient {
  client: Client;
  cleanup: () => Promise<void>;
  /**
   * Fired when the SDK transport reports an async drop (`onclose` or
   * `onerror`) that we did NOT initiate via `cleanup()`. The pool layer
   * wires this to `invalidateServerConnection` to detect watchtower-driven
   * container restarts BEFORE the next request hits the dead pool entry.
   */
  onTransportDrop?: TransportDropCallback;
  /**
   * Take no new request on this connection, and resolve when the last call
   * running on it has ended. Undefined when none is running. The pool calls
   * it once, when it gives the connection up; `cleanup` is still what closes.
   */
  finishCalls?: () => Promise<void> | undefined;
  /**
   * Set of fan-out subscribers for upstream `tools/list_changed` propagation.
   * Populated by the proxy layer (one per upstream `Server` that this
   * backend client is feeding). Cleared by `cleanup`. The pool's
   * `invalidateServerConnection` fires every subscriber here once before
   * dropping the client, so that consumers see a `list_changed` signal
   * on the watchtower-restart cycle even when the backend doesn't emit
   * one itself.
   */
  listChangedSubscribers: Set<ListChangedSubscriber>;
}

/**
 * Transforms localhost URLs to use host.docker.internal when running inside Docker
 */
export const transformDockerUrl = (url: string): string => {
  if (process.env.TRANSFORM_LOCALHOST_TO_DOCKER_INTERNAL === "true") {
    const transformed = url.replace(
      /localhost|127\.0\.0\.1/g,
      "host.docker.internal",
    );
    return transformed;
  }
  return url;
};

/**
 * The guarded outbound fetch for the pooled data plane.
 *
 * Before this, the pool dialed remote backends with the raw global fetch: no
 * address-range refusal, no redirect re-validation, no DNS pinning, no
 * response-size or time cap, while the admin Inspector path already went
 * through the shared url-guard. This closes that asymmetry for the pool.
 *
 * The pool's targets are DB-configured internal services, not caller-supplied
 * URLs like the Inspector's, so `allowPrivateAddresses` permits the
 * RFC-1918/loopback ranges where they live (the socket is still pinned to the
 * resolved address and the cloud metadata address is still refused), and
 * `refuseCrossOriginRedirect` rejects any redirect to another origin outright:
 * a trusted backend never redirects the gateway elsewhere, and following one
 * would carry the row's stored bearer to the redirect target, which is the
 * SSRF vector this closes. The response byte ceiling and idle timeout come
 * from the guard defaults (MCP_PROXY_MAX_RESPONSE_BYTES,
 * MCP_PROXY_REQUEST_TIMEOUT_MS).
 *
 * `internalOnlyHeaders` keeps the caller-asserted `x-mcp-actor`, which
 * `withAssertedActor` puts on each pooled request, off any destination that is
 * not internal (see `asserted-actor.ts`). The same holds for
 * `x-umbrella-user-id`, the verified caller's user id that
 * `withVerifiedCaller` sets for the backends named in
 * VERIFIED_CALLER_SERVER_NAMES and the m365 injection sets for its own
 * backends (see `verified-caller.ts`): a person's account id never reaches a
 * third-party server. `x-umbrella-caller`, the structured verified caller
 * (user id, credential, account email) that `withVerifiedCaller` sets beside
 * it, is listed with it everywhere it is listed. `dropOnMethodRewriteHeaders`
 * removes both when a same-origin 301, 302 or 303 turns a tool POST into a
 * GET, because the GET executes nothing on the caller's behalf.
 *
 * The m365 injection adds one stricter rule on top of this posture
 * (`getInjectedFetchForServer`): its per-user `Authorization` and user id are
 * minted inside the guard and set only on a hop that is internal by resolved,
 * pinned address, never on a host trusted by allowlist name
 * (`InternalOnlyCredentials` in `url-guard.ts`).
 *
 * Exported for the admin Inspector proxy (`routers/mcp-proxy/server.ts`),
 * which opens a registered server by uuid under this same posture, so the two
 * paths cannot drift apart.
 */
export const POOL_GUARD_OPTIONS: McpUrlGuardOptions = Object.freeze({
  allowPrivateAddresses: true,
  refuseCrossOriginRedirect: true,
  internalOnlyHeaders: [
    ASSERTED_ACTOR_HEADER,
    VERIFIED_CALLER_HEADER,
    VERIFIED_CALLER_IDENTITY_HEADER,
  ],
  dropOnMethodRewriteHeaders: [
    VERIFIED_CALLER_HEADER,
    VERIFIED_CALLER_IDENTITY_HEADER,
  ],
});

const createPoolGuardedFetch = (): FetchLike =>
  createGuardedFetch(POOL_GUARD_OPTIONS);

/**
 * A remote row's stored headers as a pooled transport sends them: all of them
 * except `X-Umbrella-User-Id` and `X-Umbrella-Caller` (any casing, surrounding
 * whitespace ignored), whatever the row's name.
 *
 * Identity headers are gateway-set only. A backend that trusts them beside the
 * gateway trust header must only ever see values the gateway derived from the
 * authenticated caller, never a value someone typed into a server row, and the
 * trust header rides every internal hop whichever row the request came from.
 *
 * Why the stored copy rather than the fetch: the row's headers are the only
 * place these names enter a pooled request, and every request reads them from
 * the object built here (the transport's `requestInit`). Dropping them here
 * leaves both legitimate writers exactly as they were, later in the chain:
 * `withVerifiedCaller` for a server named in VERIFIED_CALLER_SERVER_NAMES (it
 * strips again at send time and sets both from the authenticated caller), and
 * the m365 injection, which deletes and mints its user id per hop inside the
 * guard (`InternalOnlyCredentials`).
 *
 * Rows that already store either header are not rewritten; this drop covers
 * them on every connection, and `mcpServers.create` and `.update` refuse the
 * names, so a new value cannot be saved.
 */
const storedHeadersForPool = (
  serverParams: ServerParameters,
): Record<string, string> =>
  withoutVerifiedCallerHeader(serverParams.headers || {});

export const createMetaMcpClient = (
  serverParams: ServerParameters,
): {
  client: Client | undefined;
  transport: StreamableHTTPClientTransport | undefined;
  requests?: RunningRequests;
} => {
  if (!serverParams.url) {
    metamcpLogStore.addLog(serverParams.name, "error", "The server has no URL");
    return { client: undefined, transport: undefined };
  }

  // Transform the URL if TRANSFORM_LOCALHOST_TO_DOCKER_INTERNAL is set to
  // "true"
  const transformedUrl = transformDockerUrl(serverParams.url);

  // Build headers: start with the stored headers (minus the gateway-set
  // identity headers, see storedHeadersForPool), then add auth header
  const headers: Record<string, string> = {
    ...storedHeadersForPool(serverParams),
  };

  // Check for authentication - prioritize OAuth tokens, fallback to
  // bearerToken. The stored bearer is an `enc:v1:` envelope at rest, so it is
  // decrypted here at the point of use; the plaintext exists only transiently
  // while the header is built. A row that cannot be resolved yields no header
  // (fail-closed) rather than a broken credential.
  const authToken =
    serverParams.oauth_tokens?.access_token ||
    resolveServerBearerToken(serverParams.bearerToken);
  if (authToken) {
    headers["Authorization"] = `Bearer ${authToken}`;
  }

  // M365 delegated broker: servers configured for per-user Graph token
  // injection get the same guarded, pinned fetch with the per-user
  // credential inside it. The guard strips any connection-level
  // credential, validates and pins each hop's destination, and only then
  // mints a token for the request's user, for a request that can execute
  // backend code, when that destination is internal by address. The
  // handshake, listings, stream and teardown stay token-free, and the
  // token never reaches a public, mixed or name-trusted host. Request-
  // scoped, so it survives pool idle-handoff/cap-reuse without cross-user
  // token leakage. See `lib/m365/injected-fetch.ts` for the invariant.
  const injectedFetch = getInjectedFetchForServer(
    serverParams.name,
    POOL_GUARD_OPTIONS,
  );
  // Every other server: the guarded, pinned outbound fetch (see
  // createPoolGuardedFetch), covering the transport's own reconnects and
  // every redirect hop the one-shot connect check cannot reach. Its
  // stored bearer (above) is the operator's configured credential for
  // that server and is sent wherever the row points, as before.
  const guardedFetch = injectedFetch ?? createPoolGuardedFetch();

  // Verified caller: for a server named in VERIFIED_CALLER_SERVER_NAMES,
  // strip any X-Umbrella-User-Id and X-Umbrella-Caller (a stored row header
  // included) and set both from the authenticated caller on requests that
  // can execute a tool.
  // Every other server gets its fetch back untouched; the row's stored
  // copies of both were already dropped above. For a named server
  // `injectedFetch` is always undefined, because a server in both lists is
  // refused at boot and again here. See `verified-caller.ts`.
  //
  // Around that: the caller-asserted X-MCP-Actor of the inbound request this
  // request serves, read at send time from the request-scoped binding so a
  // pooled connection never carries one caller's label on another's call.
  // See `asserted-actor.ts`.
  //
  // Outermost, and changing nothing on the wire: which calls are still running
  // on this connection. See `running-requests.ts`.
  const requests = new RunningRequests();
  const transport = new StreamableHTTPClientTransport(new URL(transformedUrl), {
    requestInit: {
      headers,
    },
    fetch: requests.watch(
      withAssertedActor(
        getVerifiedCallerFetchForServer(serverParams.name, guardedFetch),
      ),
    ),
  });

  const client = new Client(
    {
      name: "metamcp-client",
      version: "2.0.0",
    },
    {
      // prompts/resources/tools are SERVER capabilities; they were never
      // valid on a client. SDK <=1.16 tolerated them, but SDK 1.29's
      // ClientCapabilities schema strips unknown keys, so advertising them
      // was always inert. An empty object is the exact wire-equivalent and
      // keeps metamcp's downstream client advertising no client-side
      // capabilities, as before.
      capabilities: {},
    },
  );
  releaseRefusedRequests(client);
  requests.track(client);
  return { client, transport, requests };
};

/**
 * Test-only injection seam. Production callers (the pool) omit `deps` and
 * get the real transport factory; unit tests supply a fake `createClient`
 * so the retry loop, the `closing` guard and the M365 broker
 * short-circuit are exercisable without live network I/O or a real SDK
 * transport. Mirrors the injectable-deps convention already used by
 * `makeM365InjectedFetch` and `buildM365BrokerErrorResult`.
 */
export interface ConnectMetaMcpClientDeps {
  createClient?: typeof createMetaMcpClient;
  /**
   * Called when a CONNECT attempt is rejected with HTTP 401 or 403, before the
   * connect gives up. Connect-phase only: the handshake carries no caller
   * identity, so a refusal there is about the credentials the gateway itself
   * sends. A refusal of a later request is not reported here (it can be about
   * one caller). A deps hook rather than a positional parameter, so the tests
   * that mock this function keep their signature.
   */
  onBackendAuthRejected?: (info: { status: 401 | 403 }) => void;
  /**
   * Called after EVERY failed connect attempt (a retried connect reports each
   * one, so the last call is the reason the connect gave up), with a short
   * reason for the servers page's "last connect failed" indicator. The reason
   * is fixed text, a code, or the unwrapped network leaf
   * (`describeConnectError`): never a response body, header or request. The
   * pool scrubs it again before keeping it. A deps hook for the same reason as
   * `onBackendAuthRejected`: the tests that mock this function keep their
   * signature.
   */
  onConnectAttemptFailed?: (info: { reason: string }) => void;
}

/**
 * Whether a connect whose connect-time mint failed with each M365 broker
 * code is retried. BACKSTOP for `m365`: its `initialize` no longer mints
 * (`m365/injected-fetch.ts`, invariant 5), so a connect to it cannot fail on
 * a broker error today. This stays for any other injected server, and so
 * that a mint on the handshake can never come back as a retry storm.
 * `false` marks a DETERMINISTIC per-user identity
 * rejection — retrying can never change this user's outcome, so a connect
 * that hits one short-circuits to a single attempt (see the catch block
 * below). Deliberately every code EXCEPT `mint_failed`: mint-service throws
 * `mint_failed` for TRANSIENT operational failures — the token-endpoint
 * being unreachable (mint-service.ts's network-error catch) or answering
 * 5xx / a non-grant error (mint-service.ts's `classifyRefreshFailure`, the
 * ">=500 || !body.error" and "invalid_client/invalid_request" branches).
 * Pre-Track-A5 those retried with the normal backoff schedule — free
 * resilience against a brief Entra blip — and that must be preserved, not
 * collapsed into the same one-attempt short-circuit as the deterministic
 * codes.
 *
 * A Record over the whole `M365BrokerErrorCode` union rather than a Set of
 * the non-retryable codes, so a code added to the union fails the type
 * check here until its retry class is decided. A Set gave a new code no
 * entry, which silently made it retryable: the safe direction, but a
 * deterministic refusal would then cost every connect three attempts and a
 * retry storm in the log.
 */
const M365_BROKER_CODE_RETRYABLE: Readonly<
  Record<M365BrokerErrorCode, boolean>
> = {
  credential_missing: false,
  credential_expired: false,
  credential_revoked: false,
  mfa_required: false,
  not_configured: false,
  mint_failed: true,
};

const NON_RETRYABLE_M365_BROKER_CODES: ReadonlySet<M365BrokerErrorCode> =
  new Set(
    (Object.keys(M365_BROKER_CODE_RETRYABLE) as M365BrokerErrorCode[]).filter(
      (code) => !M365_BROKER_CODE_RETRYABLE[code],
    ),
  );

/** The connect attempts allowed when the setting cannot be read. */
const FALLBACK_MAX_ATTEMPTS = 3;

const connectMaxAttempts = async (): Promise<number> => {
  try {
    return await configService.getMcpMaxAttempts();
  } catch (error) {
    logger.warn(
      "Failed to get MCP max attempts from config, using fallback:",
      describeDbError(error),
    );
    return FALLBACK_MAX_ATTEMPTS;
  }
};

export const connectMetaMcpClient = async (
  serverParams: ServerParameters,
  onTransportDrop?: TransportDropCallback,
  deps: ConnectMetaMcpClientDeps = {},
): Promise<ConnectedClient | undefined> => {
  const createClient = deps.createClient ?? createMetaMcpClient;
  const maxAttempts = await connectMaxAttempts();
  let count = 0;
  let retry = true;

  logger.info(
    `Connecting to server ${serverParams.name} (${serverParams.uuid}) with max attempts: ${maxAttempts}`,
  );

  while (retry) {
    let transport: StreamableHTTPClientTransport | undefined;
    let client: Client | undefined;
    // Hoisted to loop scope (was declared inside the try) so the catch
    // block can set it before its cleanup `transport.close()` — that
    // intentional teardown must not masquerade as an unexpected backend
    // drop (see the catch below). Reset each attempt: a fresh transport
    // starts un-closing.
    let closing = false;
    // When the `initialize` handshake completed. `undefined` = never
    // established, which lets the drop handlers tell an established-then-
    // dropped socket (container replace) from a connect-time failure
    // (backend down) that the connect-attempt log already covers.
    let connectedAt: number | undefined;
    // Whether this connection already announced an HTTP error answer to a
    // POST (see transport.onerror): the first is one event, later ones debug.
    let announcedPostRefusal = false;

    try {
      // Create fresh client and transport for each attempt
      const result = createClient(serverParams);
      client = result.client;
      transport = result.transport;
      const requests = result.requests;

      if (!client || !transport) {
        return undefined;
      }

      // Wire `onclose` + `onerror` on the SDK transport so we detect
      // watchtower-driven backend restarts BEFORE the next request trips PR
      // #13/#16's recovery cascade. Idle pool entries that sit dead because
      // no request hit them are the failure mode this closes.
      //
      // Two guards keep these handlers from firing spurious "backend
      // drop" noise:
      //   - `closing`: the SDK may invoke `onclose` after WE tore the
      //     transport down (normal `cleanup()`, or the connect-failure
      //     cleanup in the catch below). An intentional close is not a
      //     drop, so suppress it.
      //   - `connectedAt === undefined`: a transport that never finished
      //     `initialize` isn't an established connection that "dropped" —
      //     it's a connect-time failure, already surfaced by the
      //     connect-attempt log in the catch (with the unwrapped cause).
      //     Firing the drop path here would double-log it and invalidate
      //     a pool entry that doesn't exist yet.
      const previousOnClose = transport.onclose;
      transport.onclose = () => {
        // Chain to any SDK-internal handler first so the SDK can do
        // its own bookkeeping (Client.connect() may register one).
        try {
          previousOnClose?.();
        } catch (chainError) {
          logger.warn(
            `Chained onclose handler threw for server ${serverParams.name} (${serverParams.uuid}):`,
            chainError,
          );
        }
        if (closing || connectedAt === undefined) {
          return;
        }
        const age = formatConnectionAge(connectedAt);
        logger.info(
          `Transport closed unexpectedly for server ${serverParams.name} (${serverParams.uuid}) — ${age}`,
        );
        metamcpLogStore.record({
          category: "connection",
          serverName: serverParams.name,
          serverUuid: serverParams.uuid,
          level: "warn",
          message: `Transport closed unexpectedly (backend drop, ${age})`,
        });
        if (onTransportDrop) {
          try {
            onTransportDrop("close");
          } catch (cbError) {
            logger.warn(
              `onTransportDrop(close) threw for server ${serverParams.name} (${serverParams.uuid}):`,
              cbError,
            );
          }
        }
      };

      const previousOnError = transport.onerror;
      transport.onerror = (transportError: Error) => {
        try {
          previousOnError?.(transportError);
        } catch (chainError) {
          logger.warn(
            `Chained onerror handler threw for server ${serverParams.name} (${serverParams.uuid}):`,
            chainError,
          );
        }
        if (closing || connectedAt === undefined) {
          return;
        }
        // A typed M365 broker refusal is the answer to ONE request (the
        // injected fetch throws it before any byte leaves, for a tools/call
        // whose user has no usable grant), not a fault of the backend. The
        // SDK still reports every failed send here (`send()`,
        // `terminateSession()` and the GET stream all call `onerror` and
        // then rethrow), so without this return a refusal ran the whole
        // drop path below: a WARN, `onTransportDrop`, invalidation of every
        // session's pooled connection for the server and a list_changed
        // fan-out, all because one user had not enrolled. The caller still
        // gets the typed error, so the proxy answers the consumer with the
        // enrollment prompt and logs the one refusal line. A genuine drop
        // (a plain "terminated", ECONNREFUSED, "Connection closed") is not a
        // broker error and falls through unchanged.
        if (isM365BrokerError(transportError)) {
          if (isPerUserBrokerError(transportError)) {
            // The user's own enrollment state; the proxy's refusal line is
            // the single INFO signal for it.
            logger.debug(
              `M365 broker refused a request for server ${serverParams.name} (${serverParams.uuid}) (${transportError.code}); the user's own enrollment state, not a backend drop`,
            );
          } else {
            // not_configured / mint_failed: an operator-actionable fault.
            logger.warn(
              `M365 broker refused a request (${transportError.code}); not a backend drop. Server ${serverParams.name} (${serverParams.uuid}):`,
              transportError,
            );
          }
          return;
        }
        // The backend answered one POST with an HTTP error over a connection
        // that is alive. Like the broker refusal above, that is the answer to
        // one request, not a drop: the backend can refuse one caller per call
        // (it sees the verified caller on each request) or fail on one call,
        // and running the drop path took every session's pooled connection
        // for the server away because of it. The caller still gets the error.
        // Only the POST shapes qualify: a refused stream ("Failed to open SSE
        // stream") means the channel is dead and keeps the drop path, and so
        // does an answer that says our session is gone (refusedPostStatus),
        // because a replaced server has forgotten all of them. A sustained
        // refusal still converges: the active health ping gets the same
        // answer, counts failures and closes the connection, and the next
        // connect then names a credentials rejection.
        const authRejection = classifyBackendAuthRejection(transportError);
        const refusedStatus =
          authRejection?.via === "post"
            ? authRejection.status
            : refusedPostStatus(transportError);
        if (refusedStatus !== undefined) {
          // Fixed text and status only; the body is the backend's text.
          const refusalText = `A request to the backend was answered with HTTP ${refusedStatus}; the connection is alive, so it stays pooled`;
          if (!announcedPostRefusal) {
            announcedPostRefusal = true;
            metamcpLogStore.record({
              category: "connection",
              serverName: serverParams.name,
              serverUuid: serverParams.uuid,
              level: "warn",
              message: refusalText,
            });
          } else {
            logger.debug(
              `${refusalText}. Server ${serverParams.name} (${serverParams.uuid})`,
            );
          }
          return;
        }
        const age = formatConnectionAge(connectedAt);
        const detail = authRejection
          ? describeBackendAuthRejection(authRejection.status, "request")
          : describeConnectError(transportError);
        // A refused stream still drops, but its backend response body must
        // reach neither the event nor the pool callback, which logs it too.
        const dropError = authRejection ? new Error(detail) : transportError;
        // A connection the pool has given up fails to reopen its stream until
        // its last call ends. That is no news, and the pool ignores the drop.
        if (!requests?.finishing) {
          logger.warn(
            `Transport error for server ${serverParams.name} (${serverParams.uuid}): ${detail} (${age})`,
            ...(authRejection ? [] : [transportError]),
          );
          metamcpLogStore.record({
            category: "connection",
            serverName: serverParams.name,
            serverUuid: serverParams.uuid,
            level: "warn",
            message: `Transport error (backend drop, ${detail}, ${age})`,
            ...(authRejection ? {} : { error: transportError }),
          });
        }
        if (onTransportDrop) {
          try {
            onTransportDrop("error", dropError);
          } catch (cbError) {
            logger.warn(
              `onTransportDrop(error) threw for server ${serverParams.name} (${serverParams.uuid}):`,
              cbError,
            );
          }
        }
      };

      await client.connect(transport);
      // Handshake complete — from here a transport close/error is a real
      // drop of an established connection, not a connect-time failure.
      connectedAt = Date.now();

      metamcpLogStore.record({
        category: "connection",
        serverName: serverParams.name,
        serverUuid: serverParams.uuid,
        level: "info",
        message:
          count > 0 ? `Connected after ${count + 1} attempts` : "Connected",
      });

      // Subscriber set for upstream `tools/list_changed` fan-out. Created
      // BEFORE the notification handler is registered so the handler can
      // close over a stable reference without TDZ risk.
      const listChangedSubscribers = new Set<ListChangedSubscriber>();

      // Register a notification handler that fans `notifications/tools/list_changed`
      // out to every subscriber attached by the proxy/pool layer. Subscribers
      // that throw must NOT prevent siblings from running — they're independent
      // upstream `Server` instances and one rejection shouldn't strand the others.
      client.setNotificationHandler(
        ToolListChangedNotificationSchema,
        async () => {
          for (const subscriber of listChangedSubscribers) {
            try {
              await subscriber();
            } catch (subscriberError) {
              logger.warn(
                `list_changed subscriber threw for server ${serverParams.name} (${serverParams.uuid}):`,
                subscriberError,
              );
            }
          }
        },
      );

      const capturedTransport = transport;
      const capturedClient = client;
      return {
        client,
        finishCalls: requests && (() => requests.finish()),
        cleanup: async () => {
          // Mark closing BEFORE we tear the transport down so any
          // `onclose` the SDK fires synchronously during `transport.close()`
          // sees the flag and suppresses the drop callback. Without this,
          // every normal session shutdown would spuriously trigger the
          // recovery cascade.
          closing = true;
          // Clear subscribers first so any late `list_changed` arrival
          // during transport teardown can't trigger fan-out against a
          // half-closed proxy server.
          listChangedSubscribers.clear();
          // Spec session termination MUST precede `close()`: the DELETE
          // needs the still-live transport (its abort signal and headers),
          // and `close()` aborts that controller. Every pool teardown site
          // funnels through this one `cleanup()`, which is why the fix
          // lives here rather than at the 14 `client.cleanup()` callers in
          // `mcp-server-pool.ts`.
          // `closing` is already set above, so the WARN this may emit can
          // never be mistaken for a backend drop by the transport handlers.
          await terminateBackendSession(capturedTransport, serverParams);
          await capturedTransport.close();
          await capturedClient.close();
        },
        onTransportDrop: (reason, dropError) => {
          logger.warn(
            `Transport drop detected for server ${serverParams.name} (${serverParams.uuid}): reason=${reason}`,
            dropError,
          );
          if (onTransportDrop) {
            onTransportDrop(reason, dropError);
          }
        },
        listChangedSubscribers,
      };
    } catch (error) {
      // Set the closing guard BEFORE the cleanup close below so an
      // intentional teardown of a transport that DID establish (a throw
      // after `connectedAt` was set) isn't logged as an unexpected drop.
      // The connectedAt guard on the handlers covers the more common
      // never-established case. Fixes the connect-failure cleanup that
      // used to close without any guard and logged its own close as a
      // "backend drop" twice per attempt.
      closing = true;

      const brokerError = isM365BrokerError(error) ? error : undefined;
      const nonRetryableBroker =
        brokerError !== undefined &&
        NON_RETRYABLE_M365_BROKER_CODES.has(brokerError.code);
      const authRejection = brokerError
        ? undefined
        : classifyBackendAuthRejection(error);
      // The short reason handed to onConnectAttemptFailed below; every branch
      // of the chain that follows sets it.
      let failureReason = "Connect failed";

      if (nonRetryableBroker) {
        // brokerError is narrowed non-undefined by nonRetryableBroker.
        const deterministicError = brokerError as M365BrokerError;
        // BACKSTOP: for `m365` the handshake mints nothing, so a connect
        // cannot reach this branch for it any more (the refusal now arrives
        // on the tools/call itself). It is kept for any other injected
        // server and for a future handshake that mints.
        // A DETERMINISTIC per-user identity state, not a backend fault.
        // Retrying can never resolve it and only produces the
        // "Connect attempt N/N failed" storm the operator saw, so
        // short-circuit after one attempt. Latch the error into the
        // request-scoped sink: the outer tools/call handler drains it and
        // answers the consumer with the enrollment prompt — the same
        // surface the warm tool-call path already presents. See
        // recordConnectBrokerFailure + m365/broker-error-result.ts.
        recordConnectBrokerFailure({
          serverName: serverParams.name,
          error: deterministicError,
        });
        failureReason = `M365 enrollment required (${deterministicError.code})`;
        metamcpLogStore.record({
          category: "connection",
          serverName: serverParams.name,
          serverUuid: serverParams.uuid,
          level: "info",
          message: `M365 enrollment required for the connecting user (${deterministicError.code}) — non-retryable; delivering enrollment prompt to caller`,
        });
      } else if (brokerError) {
        // mint_failed: a TRANSIENT operational failure inside mint-service
        // (network error reaching the token endpoint, or a 5xx / non-grant
        // response). Falls through to the normal retry-with-backoff below
        // like any other connect failure — see
        // NON_RETRYABLE_M365_BROKER_CODES's doc comment for why this code
        // is excluded from the short-circuit. Logged with the typed
        // message (not describeConnectError, which is for untyped
        // network/undici throws) so an operator sees the actionable
        // "try again shortly" text, not a bare stack.
        failureReason = "M365 token mint failed (mint_failed)";
        metamcpLogStore.record({
          category: "connection",
          serverName: serverParams.name,
          serverUuid: serverParams.uuid,
          level: "error",
          message: `Connect attempt ${count + 1}/${maxAttempts} failed — M365 token mint failed (mint_failed): ${brokerError.message}`,
          error: brokerError,
        });
      } else if (authRejection) {
        // The backend answered the handshake with HTTP 401 or 403. The
        // handshake carries no caller identity, so this is the credentials
        // the gateway itself sends (static headers, bearer). Retrying the same
        // credentials cannot change the answer and only produces a retry and
        // backoff storm, so the connect stops after this attempt (below).
        // Fixed text and the status only: the response body is the backend's
        // text and stays out of the event, so no `error` is attached.
        failureReason = describeBackendAuthRejection(
          authRejection.status,
          "connect",
        );
        metamcpLogStore.record({
          category: "connection",
          serverName: serverParams.name,
          serverUuid: serverParams.uuid,
          level: "error",
          message: `Connect attempt ${count + 1}/${maxAttempts} failed — ${describeBackendAuthRejection(authRejection.status, "connect")}; retrying cannot help, so this connect stops here`,
        });
        try {
          deps.onBackendAuthRejected?.({ status: authRejection.status });
        } catch (hookError) {
          logger.warn(
            `onBackendAuthRejected threw for server ${serverParams.name} (${serverParams.uuid}):`,
            hookError,
          );
        }
      } else {
        const detail = describeConnectError(error);
        failureReason = connectFailureReasonOf(error, detail);
        metamcpLogStore.record({
          category: "connection",
          serverName: serverParams.name,
          serverUuid: serverParams.uuid,
          level: "error",
          message: `Connect attempt ${count + 1}/${maxAttempts} failed — ${detail}`,
          error,
        });
      }

      try {
        deps.onConnectAttemptFailed?.({ reason: failureReason });
      } catch (hookError) {
        logger.warn(
          `onConnectAttemptFailed threw for server ${serverParams.name} (${serverParams.uuid}):`,
          hookError,
        );
      }

      // Close the failed attempt's transport and client
      if (transport) {
        try {
          await transport.close();
          console.log(
            `Cleaned up transport for failed connection to ${serverParams.name} (${serverParams.uuid})`,
          );
        } catch (cleanupError) {
          console.error(
            `Error cleaning up transport for ${serverParams.name} (${serverParams.uuid}):`,
            cleanupError,
          );
        }
      }
      if (client) {
        try {
          await client.close();
        } catch {
          // Client may not be fully initialized, ignore.
        }
      }

      // Non-retryable: one attempt only. The pool sees `undefined`
      // exactly as it does for any failed connect (unchanged contract);
      // the latched enrollment prompt is what reaches the consumer. A
      // credentials rejection stops here too, before the attempt counter and
      // the backoff sleep.
      if (nonRetryableBroker || authRejection) {
        return undefined;
      }

      count++;
      retry = count < maxAttempts;

      if (brokerError && !retry) {
        // mint_failed exhausted every retry. Latch it (same sink the
        // non-retryable branch uses) so the consumer still gets the typed
        // "try again shortly" enrollment-adjacent message via
        // buildM365BrokerErrorResult instead of a generic connect
        // failure / "Unknown tool" — the informative payload shouldn't be
        // thrown away just because this code happened to be retryable.
        recordConnectBrokerFailure({
          serverName: serverParams.name,
          error: brokerError,
        });
      }

      if (retry) {
        // Exponential backoff with jitter. See
        // `computeReconnectBackoffMs` doc comment for the schedule.
        // `count - 1` because `count` was just incremented past the
        // failed attempt — the next sleep should reflect the NEXT
        // attempt's index (0-based: first retry waits 1s, not 2s).
        const delay = computeReconnectBackoffMs(count - 1);
        logger.info(
          `Reconnect attempt ${count + 1}/${maxAttempts} for server ${serverParams.name} (${serverParams.uuid}) in ${Math.round(delay)}ms`,
        );
        await sleep(delay);
      }
    }
  }

  return undefined;
};
