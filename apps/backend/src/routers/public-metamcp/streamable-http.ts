import { randomUUID } from "node:crypto";

import { MAX_BATCH_SIZE } from "@modelcontextprotocol/sdk/server/requestBody.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { isJsonContentType } from "@modelcontextprotocol/sdk/shared/mediaType.js";
import {
  ErrorCode,
  isInitializeRequest,
  isJSONRPCRequest,
  JSONRPCMessageSchema,
  type RequestId,
  SUPPORTED_PROTOCOL_VERSIONS,
} from "@modelcontextprotocol/sdk/types.js";
import express from "express";

import {
  mcpSessionsRepository,
  type PersistedMcpSession,
} from "@/db/repositories/mcp-sessions.repo";
import { describeDbError } from "@/lib/db-error-summary";
import {
  ApiKeyAuthenticatedRequest,
  authenticateApiKey,
} from "@/middleware/api-key-oauth.middleware";
import { lookupEndpoint } from "@/middleware/lookup-endpoint-middleware";
import { rateLimitMiddleware } from "@/middleware/rate-limit.middleware";
import logger from "@/utils/logger";

import { isAdminHealthRequest } from "../../lib/health-upstream";
import { runWithM365UserContext } from "../../lib/m365/request-context";
import {
  callerBinding,
  type ConsumerIdentity,
  stampCallerContext,
} from "../../lib/metamcp/caller-context";
import { runWithCallerContext } from "../../lib/metamcp/caller-context-store";
import { resolveClientIdentity } from "../../lib/metamcp/consumer-identity-resolver";
import {
  type CeilingEviction,
  checkConcurrentSessionCeiling,
  checkConcurrentSessionCeilingForRecovery,
  registerSessionActivityProbe,
  registerSessionCounter,
  waitForEvictionTeardown,
} from "../../lib/metamcp/credential-session-quota";
import {
  presentationFromInitParams,
  presentationToInitParams,
} from "../../lib/metamcp/endpoint-presentation";
import { resolveSessionPresentation } from "../../lib/metamcp/endpoint-presentation-resolver";
import {
  GATEWAY_BOOT_ID,
  GATEWAY_CAPABILITY_HASH,
  shouldRefuseRecovery,
} from "../../lib/metamcp/gateway-boot-id";
import { metamcpLogStore } from "../../lib/metamcp/log-store";
import {
  MCP_REQUEST_BODY_LIMIT_BYTES,
  refuseDeclaredOversize,
} from "../../lib/metamcp/mcp-request-body-limit";
import {
  type MetaMcpServerInstance,
  metaMcpServerPool,
} from "../../lib/metamcp/metamcp-server-pool";
import {
  AuthMethod,
  hashAuthPrincipal,
  principalMatches,
  resolveSessionIdentity,
} from "../../lib/metamcp/session-auth";
import {
  emitSessionBindingDenial,
  extractPresentedCredential,
  type SessionDenialReason,
} from "../../lib/metamcp/session-binding-denial";
import { recordSessionCeilingEvent } from "../../lib/metamcp/session-ceiling-events";
import {
  assertRecoveryHydrationContract,
  hydrateRecoveredTransport,
} from "../../lib/metamcp/transport-recovery-hydration";
import {
  bindingMatches,
  boundSessionMatches,
  classifyBindingDenial,
  SessionBinding,
  SessionLifetimeManagerImpl,
} from "../../lib/session-lifetime-manager";
import { PublicSessionSweeper } from "./public-session-sweeper";

/**
 * The full binding a request presents: the endpoint it is targeting plus the
 * identity of the credential `authenticateApiKey` resolved for it. Built once
 * per guard so the endpoint pair and the identity can never be read from two
 * different requests.
 */
function requestBinding(authReq: ApiKeyAuthenticatedRequest): SessionBinding {
  return {
    namespaceUuid: authReq.namespaceUuid,
    endpointName: authReq.endpointName,
    identity: resolveSessionIdentity(authReq),
  };
}

/**
 * Resolve a session's transport ONLY for the endpoint the session belongs to
 * AND the credential that created it. The in-memory `sessionManager` is keyed
 * by `Mcp-Session-Id` alone, so a bare `getSession(sessionId)` will happily
 * hand one caller's transport to another — endpoint A's transport to a key
 * authenticated for endpoint B, or, on any endpoint reachable by more than one
 * credential, consumer A's live session to consumer B. `/health/sessions` used
 * to publish every live session id, making the id trivially guessable.
 *
 * This is the request-path twin of the defenses `recoverPersistedSession` has
 * always applied to the DB row: namespace_uuid + endpoint_name must match, and
 * the credential must be the one the session was opened with. The in-memory
 * fast path — which serves every request after the first — checked only the
 * first half.
 *
 * THREE outcomes, and the split between the last two is the load-bearing part:
 *
 *  - `ok` — serve it.
 *  - `absent` — nothing resident under this id. The caller falls through to
 *    lazy recovery, which may legitimately rebuild the session from
 *    `mcp_sessions`.
 *  - `refused` — a session IS resident but is not this caller's. The caller
 *    answers 404 DIRECTLY and never attempts recovery. Falling through would
 *    reach `recoverPersistedSession`, whose principal check fails and returns
 *    `auth_failed` -> 401, which both breaks the spec's re-initialize contract
 *    (a client is told to fix its credential, not to start a new session) and
 *    tells the caller that the id it presented is real and belongs to someone
 *    else. The route funnels `refused` into the same 404 statement as a
 *    genuine miss, so the response CONTENT cannot distinguish them.
 *
 * Content, not timing: `refused` returns from memory while a genuine miss
 * spends a `mcpSessionsRepository.findById` round trip, so the two remain
 * separable by latency. That is left open on purpose — closing it would mean
 * burning a pointless query on every refusal, and the oracle it leaves is
 * worth nothing against `randomUUID` session ids, which an attacker has to
 * hold before the timing difference tells them anything.
 */
export type BoundSessionResolution =
  | { outcome: "ok"; transport: StreamableHTTPServerTransport }
  | { outcome: "absent" }
  | { outcome: "refused" };

export function resolveBoundSession(
  sessionId: string,
  authReq: ApiKeyAuthenticatedRequest,
): BoundSessionResolution {
  const transport = sessionManager.getSession(sessionId);
  if (!transport) {
    return { outcome: "absent" };
  }
  const binding = sessionManager.getSessionBinding(sessionId);
  const target = requestBinding(authReq);
  if (!boundSessionMatches(binding, target)) {
    refuseBoundSession(
      sessionId,
      authReq,
      classifyBindingDenial(binding, target),
    );
    return { outcome: "refused" };
  }
  return { outcome: "ok", transport };
}

/**
 * Record a refused session reuse — one durable audit row and one warn line,
 * both under the SAME throttle decision.
 *
 * The log line is throttled alongside the row rather than written per attempt
 * for the reason the row is: this is output a REFUSED caller paces, and a warn
 * per attempt turns an id-enumeration sweep into a log flood that buries the
 * first line, which is the one worth reading. The suppressed count rides along
 * so volume survives.
 *
 * Every refusal leg funnels through here so the reason recorded and the reason
 * logged cannot disagree.
 */
function refuseBoundSession(
  sessionId: string,
  authReq: ApiKeyAuthenticatedRequest,
  reason: SessionDenialReason,
): void {
  const { emitted, suppressed } = emitSessionBindingDenial(authReq, {
    sessionId,
    reason,
  });
  if (emitted) {
    logger.warn(
      `Session ${sessionId} presented on endpoint ${authReq.endpointName} ` +
        `refused (${reason}) — treating as not found. ` +
        `${suppressed} similar refusal(s) suppressed since the last line.`,
    );
  }
}

/**
 * Ownership guard for the DELETE leg, extracted as a pure resolver (the
 * teardown twin of `resolveBoundSession`): only the endpoint AND the
 * credential that own a session may tear it down. Without it a key scoped to
 * endpoint A could DELETE endpoint B's live session AND its persisted recovery
 * row (`cleanupSession` deletes the row), and any second credential on the
 * SAME endpoint could do the same to a sibling consumer — a denial of service
 * that needs nothing but a session id.
 *
 * Checks the in-memory binding first through `boundSessionMatches` (endpoint +
 * creating identity). If the session isn't resident, the persisted row is the
 * only evidence, so the check is the one that row can support: the endpoint
 * pair via `bindingMatches`, plus the same `auth_method` + `auth_principal`
 * comparison `recoverPersistedSession` makes. Verifying the endpoint alone
 * there would leave the hole open for exactly the sessions the idle sweeper
 * has already reaped, whose rows survive by design.
 *
 * A lookup failure is treated as absent — fail-closed, never delete on unknown
 * state. Every non-deletable case collapses into the ONE `not_found` outcome,
 * so the route's single 404 response cannot reveal that the id is live and
 * owned by someone else.
 *
 * THE TWO BRANCHES DEFINE "SAME PRINCIPAL" DIFFERENTLY, and that asymmetry is
 * accepted rather than accidental. In memory an OAuth session is bound to the
 * USER id, so a connector that refreshed its 24h access token still owns its
 * session. The persisted row cannot offer that: `mcp_sessions` stores only
 * `auth_principal` (a one-way hash of the token) and `auth_method` — there is
 * no user column to compare, and a user id is not recoverable from a SHA-256
 * digest. So a rotated OAuth token cannot tear down its own session once the
 * idle sweeper has reaped it: the DELETE answers 404 and the row survives to
 * the `MCP_SESSION_TTL_DAYS` pruner. That is the same rule
 * `recoverPersistedSession` has always applied — token rotation invalidates
 * the recovery path, by design, so a revoked token cannot survive a restart —
 * and the cost here is a lingering row plus a 404 on a teardown, never a live
 * session left reachable by the wrong caller. Widening it would mean storing
 * the user id alongside the hash, which is a schema change and a new thing to
 * keep in sync, for a case whose worst outcome is one row aging out.
 */
export async function resolveDeletableSession(
  sessionId: string,
  authReq: ApiKeyAuthenticatedRequest,
): Promise<{ outcome: "deletable" } | { outcome: "not_found" }> {
  const target = requestBinding(authReq);
  const inMemoryTransport = sessionManager.getSession(sessionId);
  if (inMemoryTransport) {
    const binding = sessionManager.getSessionBinding(sessionId);
    if (!boundSessionMatches(binding, target)) {
      refuseBoundSession(
        sessionId,
        authReq,
        classifyBindingDenial(binding, target),
      );
      return { outcome: "not_found" };
    }
    return { outcome: "deletable" };
  }

  let stored;
  try {
    stored = await mcpSessionsRepository.findById(sessionId);
  } catch (lookupError) {
    logger.warn(
      `mcp_sessions lookup failed during DELETE for session ${sessionId}; treating as not found.`,
      describeDbError(lookupError),
    );
    stored = null;
  }
  if (
    !stored ||
    !bindingMatches(
      {
        namespaceUuid: stored.namespace_uuid,
        endpointName: stored.endpoint_name,
      },
      target,
    )
  ) {
    return { outcome: "not_found" };
  }
  const rawToken = extractPresentedCredential(authReq, authReq.endpoint);
  if (
    !rawToken ||
    stored.auth_method !== authMethodFromRequest(authReq) ||
    !principalMatches(
      hashAuthPrincipal(rawToken, authMethodFromRequest(authReq)),
      stored.auth_principal,
    )
  ) {
    refuseBoundSession(
      sessionId,
      authReq,
      "session_persisted_credential_mismatch",
    );
    return { outcome: "not_found" };
  }
  return { outcome: "deletable" };
}

const streamableHttpRouter = express.Router();

// Session lifetime manager for StreamableHTTP sessions
const sessionManager =
  new SessionLifetimeManagerImpl<StreamableHTTPServerTransport>(
    "StreamableHTTP",
  );

// Register as a source of live-session counts for the per-credential
// concurrent-session ceiling. The ceiling sums across every registered manager
// (this one plus the SSE manager), so a credential's session budget spans both
// transports rather than being per-transport.
//
// Registered through a small adapter rather than the manager itself so it can
// carry the eviction hook: at the ceiling, the quota module may ask THIS
// counter to evict one of its idle sessions (see
// `evictIdleSessionForAdmission`). Counting and listing still read the
// manager's binding map directly, so the count stays derived.
registerSessionCounter({
  countSessionsForIdentity: (identity) =>
    sessionManager.countSessionsForIdentity(identity),
  listSessionsForIdentity: (identity) =>
    sessionManager.listSessionsForIdentity(identity),
  evictSessionForAdmission: (sessionId) =>
    evictIdleSessionForAdmission(sessionId),
});

/**
 * Teardowns of sessions evicted at the ceiling that have not finished yet,
 * keyed by session id. `recoverPersistedSession` waits on an entry here (for
 * at most `EVICTION_ADMISSION_WAIT_MS`) before rebuilding a transport under
 * the same id; see `evictIdleSessionForAdmission` for why. An entry removes
 * itself when its teardown settles.
 */
const evictionTeardowns = new Map<string, Promise<void>>();

/** Sessions evicted at the ceiling since boot, for `/health/sessions`. */
let ceilingEvictionsTotal = 0;

/**
 * Evict one idle session so a new or lazily recovered one can be admitted at
 * the per-credential ceiling. Called only through the counter hook above, by
 * the quota module's admission or recovery decision
 * (`checkConcurrentSessionCeiling`, `checkConcurrentSessionCeilingForRecovery`),
 * which has already chosen this session as the credential's longest-idle one
 * with nothing in flight.
 *
 * Two phases, and the split is the point:
 *
 *  1. Synchronously, before returning: drop the session from the manager (so
 *     it leaves the credential's count and can never be chosen again by a
 *     concurrent admission) and from the idle sweeper.
 *  2. Then the sweeper's row-PRESERVING teardown (`cleanupSessionInternal`
 *     with `deleteRow: false`): close the transport and release its pool
 *     state, keeping the `mcp_sessions` row. A client that is still alive and
 *     comes back with this id lazily recovers it, exactly as after a sweep;
 *     the row-deleting variant would answer it 404 instead.
 *
 * The window between the phases is guarded. A request that arrives for the
 * id once phase 1 has run finds no resident session and goes to lazy
 * recovery, which waits for this teardown before rebuilding, for at most
 * `EVICTION_ADMISSION_WAIT_MS`, and past that answers the reinitialize 404
 * instead of rebuilding (see the `evictionTeardowns` check in
 * `recoverPersistedSession`). Without that wait the rebuild could pick up the
 * victim's still-registered pool instance, or have the teardown's later steps
 * remove and release the session it just rebuilt, since both the server pool
 * and the backend pool are keyed by session id. `cleanupSessionInternal` also
 * refuses to tear down a transport that replaced the victim under the same
 * id, as a second line.
 *
 * Returns undefined, evicting nothing, when the session is no longer resident
 * or has a request in flight (re-checked here so this hook can never tear
 * down a busy session whoever calls it). The returned promise never rejects:
 * a teardown failure is logged, and the in-memory state is already gone.
 *
 * Exported for tests; production reaches it only through the counter hook.
 */
export function evictIdleSessionForAdmission(
  sessionId: string,
): Promise<void> | undefined {
  const transport = sessionManager.getSession(sessionId);
  if (!transport) {
    return undefined;
  }
  if (publicSessionSweeper.getActivity(sessionId)?.inFlight) {
    return undefined;
  }

  sessionManager.removeSession(sessionId);
  publicSessionSweeper.forget(sessionId);
  ceilingEvictionsTotal += 1;

  const teardown: Promise<void> = cleanupSessionInternal(sessionId, transport, {
    deleteRow: false,
    eviction: true,
  })
    .catch(() => {
      logger.warn(
        "Session ceiling eviction teardown failed; its in-memory state is already released.",
      );
    })
    .finally(() => {
      if (evictionTeardowns.get(sessionId) === teardown) {
        evictionTeardowns.delete(sessionId);
      }
    });
  evictionTeardowns.set(sessionId, teardown);
  return teardown;
}

// Idle-TTL sweeper for public-endpoint sessions. This reaps on a DIFFERENT
// axis than the age-based `sessionManager.startCleanupTimer` below: last
// request IDLE time, not session CREATION age. The age-based timer keys off
// `configService.getSessionLifetime()`, which is null in prod (persistent
// sessions never expire) so it never fires — that is exactly why public
// sessions accumulated to backend-pool exhaustion (the 2026-07-14 pool-cap
// outage). The sweeper reuses `reapIdleSession` (defined below) — a
// ROW-PRESERVING cleanup variant, NOT the same variant a client DELETE uses
// (`cleanupSession`, which also drops the `mcp_sessions` row). See
// `reapIdleSession`'s own doc comment for why that distinction is load-
// bearing. `measureActiveConnections` samples the backend pool's active
// count so a sweep can report how many connections it released.
// Exported for testing — `streamable-http.test.ts` uses this to seed/
// inspect tracking state directly (e.g. asserting `dispatchTracked` holds
// a session in-flight for the duration of a simulated open GET stream).
// The router itself never imports this from outside the module.
export const publicSessionSweeper = PublicSessionSweeper.fromEnv(
  "StreamableHTTP",
  {
    reapSession: (sessionId: string) => reapIdleSession(sessionId),
    measureActiveConnections: () =>
      metaMcpServerPool.getMcpServerPoolStatus().active,
  },
);

// Let the per-credential ceiling ask this sweeper whether a session is in flight
// or how long it has been idle. Read-only; used only when a credential is
// approaching or at its ceiling, to say what is filling it and, at the ceiling,
// to choose which idle session to evict. SSE sessions are not tracked here: they
// are reported as untracked and are never eviction candidates.
registerSessionActivityProbe((sessionId) =>
  publicSessionSweeper.getActivity(sessionId),
);

/**
 * Run the transport dispatch while marking the session in-flight so the
 * idle-TTL sweeper never reaps it mid-request (a long tool call that
 * outlives the idle TTL is live use, not idleness). markInFlight /
 * markSettled also stamp last-activity at request arrival + completion,
 * which is how "any request updates the stamp" is satisfied.
 *
 * Known blind spot (NARROWED by the SDK 1.30.0 bump, not proven closed):
 * the GET handler below uses this same wrapper to serve a standalone SSE
 * stream (a client opens a long-lived GET with no body to receive
 * server-initiated notifications per the MCP Streamable HTTP spec).
 * `handleRequestWithUserContext`'s promise doesn't resolve until that
 * stream closes, so `markInFlight` is called once at stream-open and
 * `markSettled` only fires when the stream ends — for as long as the
 * promise is pending, the sweeper's in-flight guard correctly treats the
 * session as live. If the CLIENT dies without a clean TCP close (process
 * killed, network path silently drops packets — no FIN/RST reaches this
 * process), Node cannot know the peer is gone without OS-level keepalive
 * probing or an app-level heartbeat.
 *
 * SDK 1.30.0 ships the app-level half: `WebStandardStreamableHTTPServerTransport`
 * arms an unref'd interval per SSE stream that writes a `: keepalive`
 * comment frame every `keepAliveMs` (public transport option, DEFAULT
 * 15000; values < 1 disable it). We inherit that default at every
 * construction site — see `sdk-sse-keepalive.test.ts` for the tripwire
 * that fails if a later SDK bump changes or drops it. Because those writes
 * push bytes at a peer that is gone, the kernel's retransmit timer
 * eventually errors the socket, which cancels the stream, settles the
 * pending dispatch, and lets the sweeper reap.
 *
 * Why "narrowed" and not "fixed": that chain is inferred from the SDK
 * source, NOT runtime-verified against a real half-open connection, and it
 * only fires on the kernel retransmit timescale (`tcp_retries2`, order of
 * 15 minutes) rather than on a heartbeat-miss threshold. A write that
 * merely buffers in the stream's internal queue without reaching the
 * socket would still surface nothing. Residual follow-up (not this PR):
 * `SO_KEEPALIVE` on the underlying socket, or a fork-side missed-heartbeat
 * threshold that force-settles the dispatch on our own clock instead of
 * the kernel's.
 */
export async function dispatchTracked(
  authReq: ApiKeyAuthenticatedRequest,
  transport: StreamableHTTPServerTransport,
  req: express.Request,
  res: express.Response,
  sessionId: string,
  // The consumer `resolveClientIdentity` resolved for THIS request: its label
  // for the audit row and its account email for the verified caller header.
  // Always this request's own lookup, never one recovered from a pooled
  // instance or an earlier request.
  consumer?: ConsumerIdentity,
  // The request body, when the route has already read it (a session-less
  // POST, see `prereadSessionlessPost`). Undefined means the transport reads
  // the body itself, as it does on every other leg.
  parsedBody?: unknown,
): Promise<void> {
  publicSessionSweeper.markInFlight(sessionId);
  try {
    // Enter the request-scoped caller binding for the whole dispatch, so the
    // auditing middleware attributes this call to THIS request rather than to
    // whichever request last stamped the pooled handler context. Every
    // Streamable-HTTP tool call reaches the transport through here, which is
    // what makes the store the authoritative source rather than a best-effort
    // one. See `lib/metamcp/caller-context-store`.
    await runWithCallerContext(callerBinding(authReq, consumer), () =>
      handleRequestWithUserContext(authReq, transport, req, res, parsedBody),
    );
  } finally {
    publicSessionSweeper.markSettled(sessionId);
  }
}

const NORMALIZED_ACCEPT_HEADER = "application/json, text/event-stream";

/**
 * Opt-in compatibility switch for clients (such as Codex) that send a missing
 * or partial `Accept` header. Off by default so the strict SDK 406 response
 * stays intact unless an operator sets `MCP_NORMALIZE_ACCEPT_HEADER=true`.
 */
function isAcceptHeaderNormalizationEnabled(): boolean {
  return process.env.MCP_NORMALIZE_ACCEPT_HEADER === "true";
}

/**
 * Rewrite a missing or partial `Accept` header to include both
 * `application/json` and `text/event-stream` when opt-in normalization is
 * enabled. Updates both `req.headers.accept` and `req.rawHeaders` because
 * `transportHeaderView` and `@hono/node-server` read `rawHeaders`.
 */
export function normalizeStreamableHttpAcceptHeader(
  req: express.Request,
): void {
  if (!isAcceptHeaderNormalizationEnabled() || !req.headers) return;
  const acceptHeader = req.headers.accept;
  const acceptsJson =
    typeof acceptHeader === "string" &&
    acceptHeader.includes("application/json");
  const acceptsEventStream =
    typeof acceptHeader === "string" &&
    acceptHeader.includes("text/event-stream");

  if (!acceptsJson || !acceptsEventStream) {
    req.headers.accept = NORMALIZED_ACCEPT_HEADER;
    if (Array.isArray(req.rawHeaders)) {
      const nextRawHeaders: string[] = [];
      for (let i = 0; i < req.rawHeaders.length; i += 2) {
        const name = req.rawHeaders[i];
        const value = req.rawHeaders[i + 1];
        if (
          name !== undefined &&
          value !== undefined &&
          name.toLowerCase() !== "accept"
        ) {
          nextRawHeaders.push(name, value);
        }
      }
      nextRawHeaders.push("Accept", NORMALIZED_ACCEPT_HEADER);
      req.rawHeaders = nextRawHeaders;
    }
  }
}

/**
 * Dispatch a transport request inside the M365 request-scoped user
 * context (AsyncLocalStorage). The context carries a better-auth user id
 * down through the proxy and pooled backend client into the M365
 * injected fetch, which mints and stamps that user's Graph access token
 * onto the backend request. No-op for servers without delegated
 * injection. See `lib/m365/request-context.ts`.
 *
 * Identity sources, in precedence order:
 *  1. OAuth — the authenticated human's own id (unchanged behavior; a
 *     token is user-bound, so the gateway knows exactly who is calling).
 *  2. API key with an admin-bound acts-as identity
 *     (`api_keys.acts_as_user_id`, migration 0024) — the request runs as
 *     that user. This is an EXPLICIT, admin-set, creation-time binding,
 *     and the create path enforces its pairing with PR #84's endpoint
 *     scoping (an identity-bound key must be scoped to exactly one
 *     endpoint), which is what contains the acted-as identity.
 *  3. Anything else — including every API key WITHOUT a binding — runs
 *     with NO context, so the injected fetch fail-closes (no
 *     Authorization header) rather than ever acting as someone.
 *
 * DELIBERATE non-goal: this gate exists ONLY on the streamable-http
 * transport. `sse.ts` and the OpenAPI bridge never populate an m365 user
 * context — delegated identity over SSE/OpenAPI stays fail-closed BY
 * DESIGN (pinned by test); do not add an acts-as branch there without a
 * new security review.
 */
function handleRequestWithUserContext(
  authReq: ApiKeyAuthenticatedRequest,
  transport: StreamableHTTPServerTransport,
  req: express.Request,
  res: express.Response,
  parsedBody?: unknown,
): Promise<void> {
  normalizeStreamableHttpAcceptHeader(req);
  const context =
    authReq.authMethod === "oauth" && authReq.oauthUserId
      ? { userId: authReq.oauthUserId }
      : authReq.authMethod === "api_key" && authReq.apiKeyActsAsUserId
        ? { userId: authReq.apiKeyActsAsUserId }
        : undefined;
  // The SDK reads the body itself only when `parsedBody` is undefined.
  return runWithM365UserContext(context, () =>
    transport.handleRequest(req, res, parsedBody),
  );
}

/**
 * Map the auth method recorded by the middleware (`api_key` | `oauth`)
 * back to the lazy-session-recovery AuthMethod enum. Keeps the call
 * sites tight and lets the hashing layer stay independent of express
 * request shape.
 */
function authMethodFromRequest(req: ApiKeyAuthenticatedRequest): AuthMethod {
  return req.authMethod === "oauth" ? "oauth" : "api_key";
}

// Fail-loud at boot if the SDK internals the recovery hydration depends
// on changed shape across an upgrade. See transport-recovery-hydration.ts.
assertRecoveryHydrationContract();

/**
 * Lazy-recover an in-memory transport for a sessionId that's missing
 * from `sessionManager` but persisted in `mcp_sessions`. Used by the
 * POST + GET handlers below before returning the existing 404 / 401
 * envelopes.
 *
 * Returns:
 *   - `{ status: "recovered", transport }` — caller forwards the
 *     request to the rebuilt transport. The DB row's last_seen_at has
 *     already been touched.
 *   - `{ status: "auth_failed" }` — the stored auth principal doesn't
 *     match the incoming credential. Caller returns 401.
 *   - `{ status: "not_found" }` — no DB row OR the row's namespace
 *     doesn't match the requested endpoint (cross-namespace replay
 *     attempt). Caller returns the existing 404.
 *
 * The recovered transport is added to `sessionManager` so subsequent
 * requests in the same metamcp lifetime skip the DB hop entirely.
 *
 * PER-CREDENTIAL CEILING: "evict, never refuse" (Alex's ruling, 2026-10-06).
 * A recovery that passes every check on the row takes part in the ceiling
 * through `checkConcurrentSessionCeilingForRecovery`: at the ceiling it
 * first evicts an idle session of the same credential, exactly as an
 * admission would, and when nothing qualifies it recovers anyway, over the
 * ceiling. It is never refused or failed because of the ceiling. Below the
 * ceiling it evicts nothing, and with `MCP_SESSION_CEILING_EVICT_IDLE` off it
 * has no ceiling interaction at all.
 *
 * SINGLE-FLIGHT PER SESSION ID. Two requests on the same non-resident id
 * (a client with no standalone GET stream firing calls in parallel after an
 * eviction, a sweep reap or a restart) used to run two recoveries at once.
 * Both pools are keyed by session id, so the second was handed the instance
 * the first had just connected, and `server.connect` threw: the second
 * request got a 500. Now the first request leads and later ones wait for it.
 *
 * A waiter never takes the leader's RESULT. It re-resolves the id through
 * `resolveBoundSession`, the same endpoint-and-credential check every
 * resident request passes, because the leader may have been a different
 * caller: handing its transport over would cross one consumer's session into
 * another's. So a waiter with another credential gets the same reinitialize
 * 404 it would get a moment later, and a waiter whose leader failed (a wrong
 * credential, a lookup fault) finds nothing resident and recovers on its own.
 */
export async function recoverPersistedSession(
  sessionId: string,
  authReq: ApiKeyAuthenticatedRequest,
): Promise<SessionRecoveryResult> {
  // A session evicted at the ceiling is out of `sessionManager` before its
  // teardown has finished, so its next request lands here mid-teardown. Wait
  // for the teardown first: the pools are keyed by session id, and a rebuild
  // that overlapped it could be handed the victim's half-released server
  // instance, or have the teardown's remaining steps release the transport
  // this call is about to register. Afterwards it is an ordinary recovery
  // from the row the eviction kept.
  //
  // Bounded by `EVICTION_ADMISSION_WAIT_MS` (Alex's ruling, 2026-10-06), the
  // same bound as the admission side's wait, but the timeout ends the other
  // way: this rebuild reuses the victim's id, so going ahead would be exactly
  // the crossing this wait prevents. Past the bound the request gets the
  // reinitialize 404 and the client opens a fresh session, so a slow or hung
  // backend teardown cannot stall a returning client. The WARN carries no
  // session id.
  const pendingEviction = evictionTeardowns.get(sessionId);
  if (pendingEviction) {
    logger.info(
      "Lazy recovery is waiting for a ceiling eviction teardown to finish.",
    );
    const finished = await waitForEvictionTeardown(
      pendingEviction,
      (waitMs) => {
        logger.warn(
          `Lazy recovery: a ceiling eviction teardown has not finished after ${waitMs} ms; ` +
            "answering 404 so the client re-initializes. The teardown continues in the background.",
        );
      },
    );
    if (!finished) {
      return { status: "not_found" };
    }
  }

  // Bounded: each pass either leads or waits for a leader that started
  // before it, and a recovery that settles removes its own entry.
  for (;;) {
    const leader = recoveriesInFlight.get(sessionId);
    if (!leader) {
      break;
    }
    logger.info(
      "Lazy recovery is waiting for a concurrent recovery to finish.",
    );
    // Only its settling matters here. A rejection is the leader's own
    // failure, reported by the leader's request; this one goes on to
    // re-resolve and, finding nothing resident, recovers for itself.
    await leader.then(
      () => undefined,
      () => undefined,
    );
    const resolved = resolveBoundSession(sessionId, authReq);
    if (resolved.outcome === "ok") {
      return { status: "recovered", transport: resolved.transport };
    }
    if (resolved.outcome === "refused") {
      // Resident, but not this caller's (`resolveBoundSession` has recorded
      // the denial). The route answers the same 404 as a miss.
      return { status: "not_found" };
    }
    // Absent: the leader did not register a transport. Recover on our own,
    // unless another request has meanwhile started to lead.
  }

  const attempt: Promise<SessionRecoveryResult> = recoverPersistedSessionOnce(
    sessionId,
    authReq,
  ).finally(() => {
    if (recoveriesInFlight.get(sessionId) === attempt) {
      recoveriesInFlight.delete(sessionId);
    }
  });
  // Registered in the same synchronous step that started the attempt, so a
  // request that arrives during the attempt's first await already sees it.
  recoveriesInFlight.set(sessionId, attempt);
  return attempt;
}

type SessionRecoveryResult =
  | { status: "recovered"; transport: StreamableHTTPServerTransport }
  | { status: "auth_failed" }
  | { status: "not_found" };

/**
 * Lazy recoveries in progress, keyed by session id; see the single-flight
 * note on `recoverPersistedSession`. An entry removes itself when its
 * recovery settles, whatever the outcome. Waiters only ever await an entry
 * (never read its result), so a rejected recovery fails its own request and
 * no other.
 */
const recoveriesInFlight = new Map<string, Promise<SessionRecoveryResult>>();

/** One recovery attempt; only `recoverPersistedSession` calls this. */
async function recoverPersistedSessionOnce(
  sessionId: string,
  authReq: ApiKeyAuthenticatedRequest,
): Promise<SessionRecoveryResult> {
  let stored;
  try {
    stored = await mcpSessionsRepository.findById(sessionId);
  } catch (error) {
    // DB error during recovery is a hard miss — fall through to the
    // existing 404 path. Logged so post-mortem can correlate with
    // postgres availability events; this is operational noise, not
    // a security event.
    logger.error(
      `mcp_sessions lookup failed for session ${sessionId}; treating as not-found.`,
      describeDbError(error),
    );
    return { status: "not_found" };
  }
  if (!stored) {
    return { status: "not_found" };
  }
  // Cross-namespace replay defense: the session must belong to the
  // namespace + endpoint the request is targeting. The DB row could
  // be stale-but-not-yet-pruned, and a different consumer with a
  // valid credential for endpoint B should not be able to reclaim
  // a session that was created against endpoint A. Routed through
  // `bindingMatches` — the SAME endpoint predicate `boundSessionMatches`
  // is built on and `resolveDeletableSession`'s persisted branch uses —
  // so the endpoint check exists exactly once file-wide and cannot drift
  // between the legs. The credential half of this path's guard is the
  // `auth_method` + `auth_principal` comparison further down.
  if (
    !bindingMatches(
      {
        namespaceUuid: stored.namespace_uuid,
        endpointName: stored.endpoint_name,
      },
      {
        namespaceUuid: authReq.namespaceUuid,
        endpointName: authReq.endpointName,
      },
    )
  ) {
    return { status: "not_found" };
  }

  // PR #22 + PR #23: capability-cache mismatch defense across gateway
  // restarts. MCP `initialize` negotiates server capabilities once per
  // session. When metamcp is upgraded with new capabilities (e.g., PR
  // #19's `tools: { listChanged: true }`), pre-upgrade rows in
  // `mcp_sessions` carry stamps from the prior process. Recovering
  // them hands the client a transport whose negotiated capability set
  // doesn't match what the current process advertises — clients with
  // cached `listChanged: false` silently ignore the new
  // `notifications/tools/list_changed` we now emit, leaving stale tool
  // surfaces.
  //
  // PR #22 used `gateway_boot_id` alone as the refusal trigger. That
  // forced a client re-initialize on every metamcp restart, including
  // capability-neutral restarts (OAuth fixes, dep bumps, transport
  // tweaks). The Anthropic MCP connector doesn't honor the spec's
  // HTTP-404 → start-new-session contract (already documented in
  // UMBRELLA_FORK.md for PR #18); it wraps the 404 +
  // `Mcp-Session-Reinitialize-Required` response as
  // `-32600 "Anthropic Proxy: Invalid content from server"` and breaks
  // claude.ai sessions until manual `/mcp reconnect`.
  //
  // PR #23 narrows the refusal: refuse only when the stored boot_id
  // differs AND the stored capability_hash also differs. Two metamcp
  // processes built from the same source declare identical capabilities
  // (baked into `new Server({...})`) and therefore produce identical
  // hashes — recovery is safe across same-image restarts.
  // `shouldRefuseRecovery` encodes the full truth table (see
  // `gateway-boot-id.ts` for the decision matrix and null-branch
  // handling for pre-PR-22 / PR #22-only rows).
  if (
    shouldRefuseRecovery(
      {
        gateway_boot_id: stored.gateway_boot_id,
        capability_hash: stored.capability_hash,
      },
      { bootId: GATEWAY_BOOT_ID, capabilityHash: GATEWAY_CAPABILITY_HASH },
    )
  ) {
    logger.info(
      `Lazy recovery: refusing recovery for session ${sessionId} — ` +
        `stored boot_id=${stored.gateway_boot_id} (current ${GATEWAY_BOOT_ID}), ` +
        `stored capability_hash=${stored.capability_hash} (current ${GATEWAY_CAPABILITY_HASH}). ` +
        `Capability set changed across restart; client must re-initialize.`,
    );
    return { status: "not_found" };
  }

  const rawToken = extractPresentedCredential(authReq, authReq.endpoint);
  if (!rawToken) {
    return { status: "auth_failed" };
  }
  const currentMethod = authMethodFromRequest(authReq);
  // The auth method must also match — a session created with an API
  // key can't be reclaimed with a Bearer token (and vice versa).
  if (stored.auth_method !== currentMethod) {
    return { status: "auth_failed" };
  }
  const candidate = hashAuthPrincipal(rawToken, currentMethod);
  if (!principalMatches(candidate, stored.auth_principal)) {
    return { status: "auth_failed" };
  }

  // Resolved before the ceiling decision so its lines can name the
  // credential, and reused to re-stamp the rebuilt instance.
  const recoveredIdentity = await resolveClientIdentity(authReq);

  // Per-credential ceiling, "evict, never refuse" (see the doc comment on
  // `recoverPersistedSession`). Taken only after the row has passed every
  // check above, so only the credential that owns this session can make its
  // recovery evict anything. `undefined` (kill switch off, ceiling 0) means no
  // ceiling interaction at all. The decision reserves this session's slot,
  // which registration replaces and the `finally` gives back on every other
  // exit.
  //
  // Unlike an admission, a recovery does not give its slot back when its
  // client disconnects, and is not cancelled: it is shared with any requests
  // waiting on the same id (see the single-flight note), and it has always
  // registered its session whoever is still listening. Giving the slot back
  // early would let that late registration take the credential over its
  // ceiling without the eviction a recovery at the ceiling must try first.
  // The hold is short: after the decision a recovery awaits only the bounded
  // eviction wait, `getServer` (whose `createServer` builds the instance
  // without awaiting anything) and `server.connect` (which only starts the
  // transport).
  const identity = resolveSessionIdentity(authReq);
  const ceiling = checkConcurrentSessionCeilingForRecovery(identity, {
    label: recoveredIdentity?.name,
  });
  try {
    if (ceiling?.eviction) {
      // Only evictions are recorded: the History view counts them whichever
      // request caused them, while a recovery that evicted nothing records
      // nothing, as recovery never has.
      recordSessionCeilingEvent({
        identity,
        endpointName: authReq.endpointName,
        label: recoveredIdentity?.name,
        decision: ceiling,
      });
      // The victim releases its pool state first, for at most
      // EVICTION_ADMISSION_WAIT_MS. Its id is not this session's, so going
      // ahead after the bound shares nothing with its teardown. Never rejects.
      await ceiling.eviction.teardownWait;
    }
    return await rebuildRecoveredTransport(
      sessionId,
      stored,
      authReq,
      recoveredIdentity,
      ceiling?.releaseAdmission,
    );
  } finally {
    ceiling?.releaseAdmission?.();
  }
}

/**
 * Rebuild the transport for a row that passed every recovery check, register
 * it under the stored session id, and call `onRegistered` in the same
 * synchronous step as the registration (it hands back the ceiling's
 * reservation, which the registered session now replaces in the count). Only
 * `recoverPersistedSessionOnce` calls this.
 */
async function rebuildRecoveredTransport(
  sessionId: string,
  stored: PersistedMcpSession,
  authReq: ApiKeyAuthenticatedRequest,
  consumer: ConsumerIdentity | undefined,
  onRegistered: (() => void) | undefined,
): Promise<SessionRecoveryResult> {
  // Auth + scope match. Rebuild the transport with the stored sessionId
  // so the consumer's cached id stays valid across the rebuild.
  //
  // A session recovers as it was CREATED: what it pinned in init_params, never
  // the endpoint's current settings (no database read, no resolver call here),
  // so an administrator's edit cannot change a recovered session's shape under
  // its client. A row with no pin (every row written before presentation
  // existed, and every default session) recovers as it always did. The
  // MCP_ENDPOINT_PRESENTATION kill switch still wins over a pin. Title and
  // instructions are not restored: a recovered session skips `initialize`.
  const pinned = presentationFromInitParams(stored.init_params);
  const mcpServerInstance =
    pinned === undefined
      ? await metaMcpServerPool.getServer(sessionId, stored.namespace_uuid)
      : await metaMcpServerPool.getServer(
          sessionId,
          stored.namespace_uuid,
          false,
          pinned,
        );
  if (!mcpServerInstance) {
    logger.error(
      `Lazy recovery: failed to acquire MetaMCP server instance for namespace ${stored.namespace_uuid} (session ${sessionId}).`,
    );
    return { status: "not_found" };
  }
  // From here the pools hold an instance (and its backend connections) under
  // this session id. Every exit that does not register the session must give
  // it back, or it stays allocated with nothing to release it: no transport
  // is resident to be DELETEd, swept or evicted, and the next recovery of the
  // same id is handed the same instance by `getServer` (keyed by session id),
  // whose `server.connect` then throws because it is still connected.
  let registered = false;
  try {
    // Re-stamp the consumer identity onto the rebuilt instance's context so
    // post-restart tool calls stay attributed (the registry/in-memory state is
    // gone after a restart; authReq is the re-validated current caller).
    stampCallerContext(mcpServerInstance.handlerContext, authReq, consumer);
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => sessionId,
      // The same body ceiling as a fresh session: a recovered session carries
      // the same tool calls. See lib/metamcp/mcp-request-body-limit.
      maxRequestBodySize: MCP_REQUEST_BODY_LIMIT_BYTES,
      onsessioninitialized: async (sid) => {
        logger.info(
          `Lazy-recovered session re-initialized for sessionId: ${sid}`,
        );
      },
    });
    await mcpServerInstance.server.connect(transport);

    // Restore the SDK session state the (skipped) `initialize` handshake
    // would have set. Without this the rebuilt transport stays
    // `_initialized=false` and rejects the client's first request with
    // 400 {-32000 "Server not initialized"} → relayed as -32600. See
    // `hydrateRecoveredTransport` for the full rationale.
    if (!hydrateRecoveredTransport(transport, sessionId)) {
      // SDK internal shape changed — don't cache a transport we can't
      // prove is serviceable. Fall back to the 404 reinit path.
      await transport
        .close()
        .catch((error: unknown) =>
          logger.warn(
            `Failed to close un-hydratable recovered transport for session ${sessionId}.`,
            error,
          ),
        );
      return { status: "not_found" };
    }
    // Bind the recovered session to its endpoint and to the caller. The row
    // already passed the namespace_uuid + endpoint_name match AND the
    // auth_method + auth_principal comparison above, so this request's endpoint
    // and identity ARE the session's true binding — record them so subsequent
    // in-memory lookups go through the same check as the fresh-session path.
    // Recording the recovering caller's identity is not a rebind: recovery is
    // only reached with the credential whose hash the row already stores.
    sessionManager.addSession(sessionId, transport, requestBinding(authReq));
    registered = true;
    // Registration replaces the ceiling's reservation synchronously.
    onRegistered?.();
    // Resume idle-TTL tracking for the recovered session. Required whether
    // this recovery followed a sweep reap (the reap's forget() dropped
    // tracking; without this the recovered session would never be
    // TTL-swept again if abandoned a second time) or a gateway restart (the
    // sweeper's in-memory map is empty after boot regardless of cause).
    // beginTracking() is the unconditional seed — see its doc comment for
    // why touch()/markInFlight() further down (in dispatchTracked) are
    // deliberately guarded and would no-op here without this call.
    publicSessionSweeper.beginTracking(sessionId);
    // Best-effort touch; failure is non-fatal — pruner only deletes
    // genuinely stale rows.
    mcpSessionsRepository
      .touch(sessionId)
      .catch((error: unknown) =>
        logger.warn(
          `mcp_sessions touch failed for session ${sessionId}; pruner may reap prematurely.`,
          describeDbError(error),
        ),
      );
    logger.info(
      `Lazy-recovered session ${sessionId} for endpoint ${stored.endpoint_name} (namespace ${stored.namespace_uuid}); persisted state restored from DB.`,
    );
    return { status: "recovered", transport };
  } finally {
    if (!registered) {
      await releaseFailedRecoveryInstance(sessionId, mcpServerInstance);
    }
  }
}

/**
 * Give back the pool instance a lazy recovery acquired under `sessionId` when
 * the recovery did not register its session (`server.connect` threw, or the
 * transport could not be hydrated). Close the SDK server first, then release
 * the backend connections through `metaMcpServerPool.cleanupSession`: that
 * pool cleanup only releases backends, it does not close the SDK transport or
 * run the server's onclose hook that detaches list_changed subscribers.
 *
 * Only when the pool still holds THIS instance under the id and no transport
 * is resident under it: both pools are keyed by session id alone, so if
 * another path has meanwhile taken the id over (or released it already),
 * the entries are not this recovery's to release. Never throws, so the
 * recovery's own outcome (its 404, or the connect error the route answers
 * with 500) is what the caller sees.
 */
async function releaseFailedRecoveryInstance(
  sessionId: string,
  instance: MetaMcpServerInstance,
): Promise<void> {
  if (
    metaMcpServerPool.getServerInstance(sessionId) !== instance ||
    sessionManager.getSession(sessionId) !== undefined
  ) {
    return;
  }
  try {
    // SDK connect binds its transport before awaiting start, so a failed
    // start still needs close. Keep releasing backends if this close fails.
    await instance.server.close();
  } catch (error) {
    logger.error(
      `Failed to close SDK server after lazy recovery failed for session ${sessionId}.`,
      error,
    );
  }
  // Closing awaits and invokes onclose hooks. Recheck before releasing the
  // id-keyed pool so a replacement installed during that await survives.
  if (
    metaMcpServerPool.getServerInstance(sessionId) !== instance ||
    sessionManager.getSession(sessionId) !== undefined
  ) {
    return;
  }
  try {
    await metaMcpServerPool.cleanupSession(sessionId);
    logger.info(
      `Lazy recovery for session ${sessionId} failed; released its pool instance.`,
    );
  } catch (error) {
    logger.error(
      `Lazy recovery for session ${sessionId} failed, and releasing its pool instance also failed.`,
      error,
    );
  }
}

/**
 * Shared teardown for a StreamableHTTP session: close the transport, drop
 * it from `sessionManager` + the idle-TTL sweeper's tracking, and release
 * its MetaMCP/backend pool connections. `deleteRow` controls whether the
 * persisted `mcp_sessions` row is ALSO dropped — this is the one axis on
 * which the two public wrappers below (`cleanupSession`, `reapIdleSession`)
 * differ, and the distinction is load-bearing (code review, PR #72
 * fixes round):
 *
 *   - `deleteRow: true` (client DELETE, the age-based `sessionLifetime`
 *     cleanup timer) — the session is explicitly over. A later reuse of
 *     the same sessionId must NOT lazy-recover, so the row goes too.
 *
 *   - `deleteRow: false` (idle-TTL sweep reap) — the ROW MUST SURVIVE.
 *     An earlier version of this sweeper reaped via the row-deleting
 *     variant, which made a reaped session's next request 404 instead of
 *     lazily recovering. Spec-conformant SDK clients handle that cleanly
 *     (they just re-`initialize`), but the Anthropic/claude.ai connector
 *     wraps the 404 as `-32600 "Anthropic Proxy: Invalid content from
 *     server"` and stays broken until a manual `/mcp reconnect` — the
 *     exact failure mode PR #22/#23's capability-hash refusal narrowing
 *     exists to avoid (see `recoverPersistedSession` above). Preserving
 *     the row lets `recoverPersistedSession` rebuild the transport
 *     transparently on the consumer's next request. Accepted tradeoff:
 *     reaped rows linger in `mcp_sessions` until the age-based
 *     `MCP_SESSION_TTL_DAYS` pruner (`runMcpSessionPrune`, default 7
 *     days) catches them — rows are tiny (session_id / namespace /
 *     endpoint / a principal hash, no session state), so that lingering
 *     window is a storage non-issue, not a security concern (the
 *     principal hash still gates recovery). A dedicated shorter purge for
 *     specifically sweep-reaped rows is a named follow-up, not this PR.
 */
const cleanupSessionInternal = async (
  sessionId: string,
  transport: StreamableHTTPServerTransport | undefined,
  { deleteRow, eviction = false }: { deleteRow: boolean; eviction?: boolean },
): Promise<void> => {
  // Eviction adds a new operator signal; neither its victim id nor an
  // upstream exception belongs in that signal. Other cleanup logs stay as before.
  const sessionLabel = eviction ? "evicted session" : `session ${sessionId}`;
  logger.info(`Cleaning up StreamableHTTP ${sessionLabel}`);

  // Use provided transport or get from session manager. Captured before the
  // first await so the supersession checks below compare against the
  // transport THIS call set out to tear down.
  const sessionTransport = transport || sessionManager.getSession(sessionId);

  let closeFailed = false;
  let closeError: unknown;
  try {
    if (sessionTransport) {
      logger.info(`Closing transport for ${sessionLabel}`);
      try {
        await sessionTransport.close();
        logger.info(`Transport cleaned up for ${sessionLabel}`);
      } catch (error) {
        if (!eviction) throw error;
        // A failed close must still release the id-keyed pools. Otherwise the
        // eviction gate opens onto an old, already-connected server instance.
        closeFailed = true;
        closeError = error;
      }
    } else {
      logger.info(`No transport found for ${sessionLabel}`);
    }

    // Everything below is keyed by session id alone: the manager entry, the
    // sweeper's tracking, and both pools. If a DIFFERENT transport became
    // resident under this id while the close was awaited (a lazy recovery
    // that overlapped this teardown), those entries now belong to it, and
    // removing or releasing them would strand a live session. Leave them; the
    // only thing this call owned was the transport it just closed. The row
    // decision still stands, since it reflects what the caller asked for.
    if (isSupersededDuringCleanup(sessionId, sessionTransport)) {
      logger.warn(
        "A session was re-established while its old transport was closing; leaving the new transport and its pool state in place.",
      );
      if (deleteRow) {
        deletePersistedSessionRow(sessionId);
      }
      return;
    }

    // Remove from session manager
    sessionManager.removeSession(sessionId);

    // Drop idle-TTL tracking so a reaped/DELETEd session isn't re-selected
    // by a later sweep.
    publicSessionSweeper.forget(sessionId);

    // Clean up MetaMCP server pool session
    await metaMcpServerPool.cleanupSession(sessionId);

    if (deleteRow) {
      deletePersistedSessionRow(sessionId);
    }

    if (closeFailed) throw closeError;
    logger.info(
      `${sessionLabel} cleanup completed successfully` +
        (deleteRow ? "" : " (mcp_sessions row preserved for lazy recovery)"),
    );
  } catch (error) {
    if (eviction) {
      logger.error("Error during eviction cleanup; releasing in-memory state.");
    } else {
      logger.error(
        `Error during cleanup of session ${sessionId}:`,
        describeDbError(error),
      );
    }
    // Even if cleanup fails, remove the session from manager to prevent memory
    // leaks, unless the id now belongs to a newer transport (see above).
    if (!isSupersededDuringCleanup(sessionId, sessionTransport)) {
      sessionManager.removeSession(sessionId);
      publicSessionSweeper.forget(sessionId);
      logger.info(`Removed orphaned ${sessionLabel} due to cleanup error`);
    }
    throw error;
  }
};

/**
 * True when the manager now holds a DIFFERENT transport under `sessionId` than
 * the one a cleanup set out to tear down. Absent (nothing resident) is not a
 * supersession: that is the normal state once the cleanup itself, or an
 * eviction before it, has removed the entry.
 */
function isSupersededDuringCleanup(
  sessionId: string,
  tornDown: StreamableHTTPServerTransport | undefined,
): boolean {
  const resident = sessionManager.getSession(sessionId);
  return resident !== undefined && resident !== tornDown;
}

/**
 * `mcp_sessions` inserts issued at initialize that have not settled yet, by
 * session id; each entry never rejects and removes itself when it settles.
 *
 * WHY: the insert and the delete below are both issued without waiting, so a
 * delete could overtake a slow insert and leave a row behind for a session
 * that is gone. A refused initialize makes that likely, because its teardown
 * follows the insert within milliseconds (see the POST route).
 */
const pendingSessionPersists = new Map<string, Promise<unknown>>();

/**
 * Drop the persisted row so a future DELETE-then-reuse can't lazy-recover a
 * session the client explicitly tore down. Best-effort: the pruner reaps
 * stragglers. Waits for the session's own insert if that is still in flight
 * (see `pendingSessionPersists`).
 */
function deletePersistedSessionRow(sessionId: string): void {
  const pendingPersist = pendingSessionPersists.get(sessionId);
  const deleted = pendingPersist
    ? pendingPersist.then(() => mcpSessionsRepository.delete(sessionId))
    : mcpSessionsRepository.delete(sessionId);
  deleted.catch((error: unknown) =>
    logger.warn(
      `mcp_sessions delete failed for session ${sessionId}; will be reaped by pruner.`,
      describeDbError(error),
    ),
  );
}

// Explicit client DELETE + the age-based sessionLifetime cleanup timer:
// the session is genuinely over, so the persisted row goes too.
export const cleanupSession = async (
  sessionId: string,
  transport?: StreamableHTTPServerTransport,
): Promise<void> =>
  cleanupSessionInternal(sessionId, transport, { deleteRow: true });

// Idle-TTL sweep reap: row-PRESERVING variant. See
// `cleanupSessionInternal`'s doc comment for why this must not delete the
// `mcp_sessions` row.
export const reapIdleSession = async (sessionId: string): Promise<void> =>
  cleanupSessionInternal(sessionId, undefined, { deleteRow: false });

/**
 * Periodic pruner for the `mcp_sessions` table. Runs on boot + every
 * `MCP_SESSION_PRUNER_INTERVAL_MS` (default 24h). Deletes rows whose
 * `last_seen_at` is older than `MCP_SESSION_TTL_DAYS` days (default 7).
 *
 * Both knobs are env-configurable so operators can dial recovery
 * window vs DB-row volume per their tolerance:
 *
 *   MCP_SESSION_TTL_DAYS=14         # generous: 2 weeks of recovery
 *   MCP_SESSION_PRUNER_INTERVAL_MS=3600000   # check hourly instead of daily
 *
 * Setting `MCP_SESSION_TTL_DAYS=0` disables pruning entirely (rows
 * accumulate forever — only useful for forensic debugging).
 */
function getSessionTtlDays(): number {
  const raw = process.env.MCP_SESSION_TTL_DAYS;
  if (!raw) return 7;
  const parsed = Number.parseInt(raw, 10);
  if (Number.isNaN(parsed) || parsed < 0) {
    logger.warn(
      `MCP_SESSION_TTL_DAYS=${raw} invalid; falling back to default 7 days.`,
    );
    return 7;
  }
  return parsed;
}

function getSessionPrunerIntervalMs(): number {
  const raw = process.env.MCP_SESSION_PRUNER_INTERVAL_MS;
  if (!raw) return 24 * 60 * 60 * 1000;
  const parsed = Number.parseInt(raw, 10);
  if (Number.isNaN(parsed) || parsed < 60_000) {
    // Sub-minute intervals would just hammer postgres for no benefit;
    // floor to 60s and warn.
    logger.warn(
      `MCP_SESSION_PRUNER_INTERVAL_MS=${raw} invalid or <60000; falling back to 24h.`,
    );
    return 24 * 60 * 60 * 1000;
  }
  return parsed;
}

async function runMcpSessionPrune(): Promise<void> {
  const ttlDays = getSessionTtlDays();
  if (ttlDays === 0) {
    logger.info("MCP_SESSION_TTL_DAYS=0; mcp_sessions pruning disabled.");
    return;
  }
  const cutoff = new Date(Date.now() - ttlDays * 24 * 60 * 60 * 1000);
  try {
    const deleted = await mcpSessionsRepository.pruneOlderThan(cutoff);
    if (deleted > 0) {
      logger.info(
        `mcp_sessions pruner: reaped ${deleted} session(s) older than ${ttlDays} day(s) (cutoff ${cutoff.toISOString()}).`,
      );
    }
  } catch (error) {
    logger.error(
      "mcp_sessions pruner: postgres delete failed.",
      describeDbError(error),
    );
  }
}

let mcpSessionPrunerTimer: NodeJS.Timeout | null = null;

export function startMcpSessionPruner(): void {
  if (mcpSessionPrunerTimer) return;
  // Boot run — clear out anything left from previous lifetimes.
  void runMcpSessionPrune();
  const intervalMs = getSessionPrunerIntervalMs();
  mcpSessionPrunerTimer = setInterval(
    () => void runMcpSessionPrune(),
    intervalMs,
  );
  // Don't keep the process alive on shutdown for the sake of pruning.
  if (mcpSessionPrunerTimer.unref) mcpSessionPrunerTimer.unref();
  logger.info(
    `mcp_sessions pruner armed (interval=${intervalMs}ms, ttl_days=${getSessionTtlDays()}).`,
  );
}

export function stopMcpSessionPruner(): void {
  if (mcpSessionPrunerTimer) {
    clearInterval(mcpSessionPrunerTimer);
    mcpSessionPrunerTimer = null;
  }
}

startMcpSessionPruner();

/**
 * Assemble the `GET /health/sessions` body. Pass `false` for `isAdmin` to
 * withhold the operational half.
 *
 * The route stays UNAUTHENTICATED and must — external monitors probe it and a
 * 401 would break them — so what it PUBLISHES is split by role instead. Every
 * caller gets `status: "ok"`, which is all a liveness probe consumes; the
 * detail is admin-only.
 *
 * That detail is live operational intel about this gateway. The session count
 * and the pool's idle/active split are its current scale and load; the
 * `publicSessionSweeper` block publishes the reap TTL, the sweep interval and
 * the running reap counters — i.e. precisely how long an abandoned session
 * survives, how often the gateway looks, and how many it is carrying right
 * now. Together those size a resource-exhaustion attempt against the backend
 * pool cap (the failure mode of the 2026-07-14 pool-cap outage) and
 * time it to land between sweeps. Served to anyone who could reach the host,
 * it was reconnaissance.
 *
 * Built additively rather than by deleting keys from a full body, matching
 * `buildUpstreamHealthBody` in ../../lib/health-upstream: a field added to
 * the block below cannot leak by someone forgetting to add it to a redaction
 * list. The early return also means an anonymous request never reads the
 * session manager, the pool or the sweeper at all.
 *
 * The admin half still never carries live session ids. An earlier version
 * returned `sessionIds: [...]` — every consumer's `Mcp-Session-Id` — and,
 * after that removal, re-published the same ids one level down by spreading
 * `getPoolStatus()` whole (it returns `activeSessionIds` +
 * `idleNamespaceUuids` alongside the counts). Both are projected out field by
 * field here so a field added to MetaMcpServerPoolStatus later cannot land in
 * this payload by default; `getPoolStatus` itself is deliberately left
 * intact.
 */
export function buildSessionsHealthPayload(
  isAdmin: boolean,
): Record<string, unknown> {
  const body: Record<string, unknown> = {
    status: "ok",
  };

  if (!isAdmin) {
    return body;
  }

  const sessionCount = sessionManager.getSessionCount();
  const poolStatus = metaMcpServerPool.getPoolStatus();

  body.timestamp = new Date().toISOString();
  body.streamableHttpSessions = {
    count: sessionCount,
  };
  body.metaMcpPoolStatus = {
    idle: poolStatus.idle,
    active: poolStatus.active,
  };
  body.totalActiveSessions = sessionCount + poolStatus.active;
  body.publicSessionSweeper = publicSessionSweeper.getStats();
  // Idle sessions evicted to admit a new one at the per-credential ceiling
  // (see `evictIdleSessionForAdmission`), and how many of those teardowns are
  // still running. Counts only, like every other field here.
  body.ceilingEvictions = {
    total: ceilingEvictionsTotal,
    tearingDown: evictionTeardowns.size,
  };

  return body;
}

streamableHttpRouter.get("/health/sessions", async (req, res) => {
  // Gated with the same soft admin check as /health/upstream and GET
  // /metamcp/: it resolves the better-auth session and fails to "not an
  // admin" on every error path, so it can never 401 or throw on this
  // unauthenticated route.
  //
  // The catch enforces that same invariant one level out. `isAdminHealthRequest`
  // is contractually non-throwing, but express 4 does not catch an async
  // handler's rejection — if the gate ever regressed to throwing, the request
  // would hang with no response at all and take every liveness probe down
  // with it. Falling back to `false` keeps the 200 and keeps the failure
  // direction safe: a broken auth check withholds detail, it never exposes it.
  let isAdmin = false;
  try {
    isAdmin = await isAdminHealthRequest(req);
  } catch (error) {
    logger.error(
      "Admin check failed for /health/sessions:",
      describeDbError(error),
    );
  }

  res.json(buildSessionsHealthPayload(isAdmin));
});

streamableHttpRouter.get(
  "/:endpoint_name/mcp",
  lookupEndpoint,
  authenticateApiKey,
  rateLimitMiddleware,
  async (req, res, next) => {
    // const authReq = req as ApiKeyAuthenticatedRequest;
    // const { namespaceUuid, endpointName } = authReq;
    const sessionId = req.headers["mcp-session-id"] as string;

    // logger.info(
    //   `Received GET message for public endpoint ${endpointName} -> namespace ${namespaceUuid} sessionId ${sessionId}`,
    // );

    try {
      logger.info(`Looking up existing session: ${sessionId}`);

      const authReq = req as ApiKeyAuthenticatedRequest;
      // Endpoint- and credential-bound lookup. A session id presented on
      // another endpoint, or under a credential that did not create it, is
      // `refused` and skips recovery entirely — recovery would answer 401 and
      // confirm the id belongs to someone else. Both that case and a genuine
      // miss end at the single 404 below.
      let transport: StreamableHTTPServerTransport | undefined;
      const resolved = resolveBoundSession(sessionId, authReq);
      if (resolved.outcome === "ok") {
        transport = resolved.transport;
      } else {
        if (resolved.outcome === "absent") {
          logger.info(
            `Session ${sessionId} not found in session manager — attempting lazy recovery from mcp_sessions.`,
          );
          const recovery = await recoverPersistedSession(sessionId, authReq);
          if (recovery.status === "recovered") {
            transport = recovery.transport;
          } else if (recovery.status === "auth_failed") {
            res.status(401).end("Unauthorized");
            return;
          }
        }
        if (!transport) {
          // Stale, expired, or not this caller's sessionId. Per MCP
          // Streamable HTTP spec the client MUST start a new session in
          // response to HTTP 404 on a sessioned request. Surface a
          // header-flag for clients that honor the contract, and keep the
          // response body minimal (the previous body dumped the full
          // active-session list into logs/clients — info leak + not
          // actionable). ONE response statement for every non-servable
          // case, so a refused reuse is indistinguishable from a miss.
          res
            .status(404)
            .setHeader("Mcp-Session-Reinitialize-Required", "true")
            .end(
              "Session expired or unknown. Initialize a new MCP session " +
                "(send `initialize` without an `Mcp-Session-Id` header).",
            );
          return;
        }
      }
      logger.info(`Handling GET for session ${sessionId}`);
      // No consumer resolved for the standalone GET stream: it carries only
      // server-initiated notifications, never a tools/call, so nothing on this
      // leg reaches the auditing middleware or sends a backend request that
      // carries the verified caller (which would otherwise lack only its
      // descriptive email and label). The identity half of the binding still
      // rides the store via dispatchTracked, which costs no lookup.
      await dispatchTracked(authReq, transport, req, res, sessionId);
    } catch (error) {
      logger.error("Error in public endpoint /mcp route:", error);
      // Defer to the terminal error handler (middleware/error-handler): it
      // returns the constant INTERNAL_ERROR_BODY and destroys an already
      // streaming socket. Client-facing bodies here previously serialized the
      // raw error object (message, and on the branches below the session id
      // and endpoint name); detail stays in the server log above.
      return next(error);
    }
  },
);

/**
 * What `prereadSessionlessPost` decided: the request was answered and nothing
 * else may touch it, or it goes on to admission, carrying its body when the
 * pre-read consumed it.
 */
type SessionlessPostPreread =
  | { answered: true }
  | { answered: false; parsedBody?: unknown };

/**
 * Answer a POST without an `Mcp-Session-Id` that cannot open a session,
 * before the route admits one.
 *
 * WHY. Only an `initialize` opens a session, yet the new-session branch did
 * all the work of a real one for every session-less POST: a per-credential
 * ceiling slot (which at the ceiling can evict another idle session of the
 * same credential), a pooled server instance, `server.connect`, the
 * registration and the `mcp_sessions` row, all torn down again once the
 * transport refused the request with 400. A share of claude.ai connector
 * traffic is that request, every day, and under host CPU load each refusal
 * took seconds and added to the load. Deciding first makes it cost one body
 * read.
 *
 * HOW THE ANSWER STAYS THE SAME. The rejection is not rebuilt here. A
 * throwaway transport that is never connected answers it from the body read
 * here (`parsedBody`), so status, headers and JSON-RPC error come from the
 * SDK's own `handlePostRequest` with its order of checks intact (Accept 406,
 * Content-Type 415, batch size and message shape 400, then "Server not
 * initialized" 400). That transport only gets a body that cannot initialize:
 * an oversized batch is refused before any message is validated; otherwise
 * no message is an `initialize` by the SDK's own predicate (`mayInitialize`).
 * Its `sessionIdGenerator` throws if it ever tried. A body that may initialize
 * goes on to admission with `parsedBody`, so it is read once.
 * Two cases stay on the admission path:
 *
 *  - Accept or Content-Type the transport would refuse: it refuses them
 *    before reading the body, so the body is left unread and the request
 *    goes on to admission exactly as before (decided with the SDK's own
 *    checks, on the headers as the transport sees them, see
 *    `transportHeaderView`).
 *  - A body found over the limit while it is read (no Content-Length; a
 *    declared oversize never gets here, see `refuseDeclaredOversize`): the
 *    bytes read are pushed back with `unshift` and the request goes on to
 *    admission exactly as before, so the transport answers its own 413 and
 *    its HTTP adapter drains the rest of the upload as it does today.
 *
 * A body that is not JSON, or could not be read, also gets a throwaway
 * transport, with no parsed body: the spent or errored stream yields the
 * SDK's own 400 -32700 "Parse error: Invalid JSON". The adapter still runs
 * first, preserving its refusal for an invalid Host or URL too.
 *
 * WHAT A CALLER CAN STILL SEE CHANGE: only answers that admission itself
 * produced. A non-initialize request from a credential at its ceiling with
 * nothing to evict got the ceiling's 429, and one that hit a pool or connect
 * failure got a 500; both now get the transport's 400, the answer every
 * other non-initialize request gets. Neither could ever have opened a
 * session.
 *
 * ONE ANSWER IS THE GATEWAY'S OWN: `server/discover`, the era probe of MCP
 * revision 2026-07-28 (see `answerDiscoverAsLegacy` for why this reply).
 */
async function prereadSessionlessPost(
  req: express.Request,
  res: express.Response,
  endpointName: string,
): Promise<SessionlessPostPreread> {
  normalizeStreamableHttpAcceptHeader(req);
  const headers = transportHeaderView(req);
  const accept = headers?.get("accept");
  if (
    !headers ||
    // The SDK's Accept test as written there: a substring check on purpose.
    !accept?.includes("application/json") ||
    !accept.includes("text/event-stream") ||
    !isJsonContentType(headers.get("content-type")) ||
    // Nothing left to read: consumed already, or the client is gone.
    req.readableEnded ||
    req.destroyed
  ) {
    return { answered: false };
  }

  const read = await readBodyWithin(req, MCP_REQUEST_BODY_LIMIT_BYTES);
  if (read.outcome === "over_limit") {
    return { answered: false };
  }
  if (read.outcome === "failed") {
    await answerWithoutSession(req, res, undefined);
    logAnsweredWithoutSession(req, endpointName, 400, "body could not be read");
    return { answered: true };
  }
  let body: unknown;
  try {
    // Decoded as the SDK decodes it: UTF-8, lenient, leading BOM dropped.
    body = JSON.parse(new TextDecoder().decode(read.bytes));
  } catch {
    await answerWithoutSession(req, res, undefined);
    logAnsweredWithoutSession(req, endpointName, 400, "body is not JSON");
    return { answered: true };
  }

  if (mayInitialize(body)) {
    return { answered: false, parsedBody: body };
  }
  const discover = discoverRequest(body);
  if (discover && adapterWouldBuildRequest(req)) {
    answerDiscoverAsLegacy(res, discover.id);
    logAnsweredDiscover(req, endpointName, res.statusCode);
    return { answered: true };
  }
  await answerWithoutSession(req, res, body);
  logAnsweredWithoutSession(
    req,
    endpointName,
    res.statusCode,
    `methods: ${describeJsonRpcMethods(body)}`,
  );
  return { answered: true };
}

/**
 * The request headers as the SDK transport sees them. The transport reads a
 * Web `Request` that its HTTP adapter (`@hono/node-server`) builds from
 * `rawHeaders` (HTTP/2 pseudo-headers left out), which joins a repeated
 * header with ", " where Node's `req.headers` keeps only the first
 * `Content-Type`. Undefined when the headers do not make a valid `Headers`,
 * so the caller leaves the request to the transport.
 */
function transportHeaderView(req: express.Request): Headers | undefined {
  const pairs: [string, string][] = [];
  const raw = req.rawHeaders;
  for (let at = 0; at + 1 < raw.length; at += 2) {
    const name = raw[at];
    const value = raw[at + 1];
    if (name !== undefined && value !== undefined && !name.startsWith(":")) {
      pairs.push([name, value]);
    }
  }
  try {
    return new Headers(pairs);
  } catch {
    return undefined;
  }
}

type BodyRead =
  | { outcome: "complete"; bytes: Buffer }
  | { outcome: "over_limit" }
  | { outcome: "failed" };

/**
 * Read a request body of at most `limit` bytes, counting as the SDK's
 * `readRequestBody` counts (refused once more than `limit` have arrived).
 * Over the limit, reading stops and every byte read is pushed back onto the
 * stream with `unshift`, so the transport can read the body from the start
 * and answer it as it always has. `failed` is a stream error or a client
 * that went away before the end.
 */
function readBodyWithin(
  req: express.Request,
  limit: number,
): Promise<BodyRead> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let received = 0;
    const settle = (result: BodyRead) => {
      req.off("data", onData);
      req.off("end", onEnd);
      req.off("error", onFailed);
      req.off("close", onClose);
      resolve(result);
    };
    const onData = (chunk: Buffer) => {
      chunks.push(chunk);
      received += chunk.length;
      if (received > limit) {
        // Paused before the listener goes, so nothing more flows past it.
        req.pause();
        settle({ outcome: "over_limit" });
        req.unshift(Buffer.concat(chunks));
      }
    };
    const onEnd = () =>
      settle({ outcome: "complete", bytes: Buffer.concat(chunks) });
    const onFailed = () => settle({ outcome: "failed" });
    // A normal end settles first, so a close seen here came before the end.
    const onClose = () => settle({ outcome: "failed" });
    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onFailed);
    req.on("close", onClose);
  });
}

/**
 * Whether the transport could take this body as an initialization: a message
 * in it is an `initialize` by the SDK's own predicate, applied as
 * `handlePostRequest` applies it (to each message parsed with
 * `JSONRPCMessageSchema`, batches included) and, as a margin, to each raw
 * message too. An oversized batch cannot initialize because the SDK refuses
 * it before checking messages. Only a body for which this is false is
 * answered without a session.
 */
function mayInitialize(body: unknown): boolean {
  // The SDK refuses an oversized batch before validating any message. Keep
  // that bound here too: otherwise a few kilobytes of tiny invalid messages
  // can spend seconds in schema validation before reaching its cheap refusal.
  if (Array.isArray(body) && body.length > MAX_BATCH_SIZE) return false;
  const messages: unknown[] = Array.isArray(body) ? body : [body];
  return messages.some((message) => {
    if (isInitializeRequest(message)) return true;
    const parsed = JSONRPCMessageSchema.safeParse(message);
    return parsed.success && isInitializeRequest(parsed.data);
  });
}

/**
 * Let the SDK answer a session-less request that cannot initialize, on a
 * transport that is never connected, registered or persisted: it gives the
 * answer the route's own transport gave ("Server not initialized", or an
 * earlier check's refusal) and allocates nothing. It holds no stream once it
 * has answered, so it is left to the garbage collector. With no parsed body,
 * the spent or errored request stream yields its own parse-error response,
 * after the adapter's URL and header checks have run.
 */
async function answerWithoutSession(
  req: express.Request,
  res: express.Response,
  parsedBody: unknown,
): Promise<void> {
  if (res.headersSent || res.writableEnded || res.destroyed) return;
  const transport = new StreamableHTTPServerTransport({
    // Called only to initialize, which `mayInitialize` rules out for every
    // body this transport is given. Should a later SDK initialize anyway,
    // throwing turns it into the SDK's 400 rather than a 200 stream that no
    // server would ever answer.
    sessionIdGenerator: () => {
      logger.error(
        "A session-less request answered without a session reached initialization; refusing it.",
      );
      throw new Error("Not an initialization request");
    },
    // Unused with a parsed body; set so every transport this gateway builds
    // carries the same limit (see lib/metamcp/mcp-request-body-limit).
    maxRequestBodySize: MCP_REQUEST_BODY_LIMIT_BYTES,
  });
  await transport.handleRequest(req, res, parsedBody);
}

/** The method MCP revision 2026-07-28 clients probe a server's era with. */
const DISCOVER_METHOD = "server/discover";

/**
 * The reply's message names the versions this gateway negotiates, the SDK's
 * own list that `Server` answers `initialize` from, so a client that can only
 * surface the message still tells its user what to use.
 */
const DISCOVER_NOT_FOUND_MESSAGE =
  `Method not found: ${DISCOVER_METHOD}. This server speaks MCP ` +
  `${SUPPORTED_PROTOCOL_VERSIONS.join(", ")} and opens a session with initialize.`;

/**
 * The id of the body when it is a single `server/discover` request, parsed
 * with the schema `handlePostRequest` parses messages with. Anything else
 * keeps the transport's own answer: a batch (revision 2026-07-28 sends none),
 * a notification, or a message the SDK would refuse as malformed.
 */
function discoverRequest(body: unknown): { id: RequestId } | undefined {
  if (Array.isArray(body)) return undefined;
  const parsed = JSONRPCMessageSchema.safeParse(body);
  if (!parsed.success || !isJSONRPCRequest(parsed.data)) return undefined;
  return parsed.data.method === DISCOVER_METHOD
    ? { id: parsed.data.id }
    : undefined;
}

/**
 * Whether the SDK transport's HTTP adapter (`@hono/node-server`, `newRequest`)
 * would build a request from this one. It refuses one whose absolute target
 * does not parse, or whose Host header is missing or does not make a URL with
 * that host name, with a bodiless 400 before the transport reads anything.
 * The discover answer is written here, not through the adapter, so such a
 * request is left to the transport to keep that refusal. The route's tests
 * compare both cases with a bare SDK transport, so an adapter change shows.
 *
 * The host name is compared lower-cased, as the 2.x adapter does: the URL
 * parser lower-cases a host name, so `Example.com:8080` parses to
 * `example.com`, and 1.x refused such a Host (it compared the parsed name with
 * the header as written) where 2.x builds the request.
 */
function adapterWouldBuildRequest(req: express.Request): boolean {
  const target = req.url ?? "";
  if (target.startsWith("http://") || target.startsWith("https://")) {
    return URL.canParse(target);
  }
  const host = req.headers.host;
  if (!host) return false;
  try {
    const url = new URL(`http://${host}${target}`);
    return (
      url.hostname.length === host.length ||
      url.hostname === host.replace(/:\d+$/, "").toLowerCase()
    );
  } catch {
    return false;
  }
}

/**
 * Answer a session-less `server/discover` with `400 {-32601 Method not
 * found}` and the request's id, without a transport or a session.
 *
 * WHY. Claude Code (2.1.309 and later) opens every HTTP server with this
 * probe, carrying `MCP-Protocol-Version: 2026-07-28`. The gateway serves only
 * the session era (SDK 1.32.0 negotiates up to 2025-11-25 through
 * `initialize`), so the answer has to say "legacy, use initialize", and
 * nothing else. Specification revision 2026-07-28 makes `server/discover` a
 * method every modern server MUST implement, so method-not-found on it can
 * only mean a legacy server: SEP-2575 tells the client to fall back to
 * `initialize` on it, and the stdio binding names `-32601` as the usual
 * legacy answer. The TypeScript (2.4.0), Python, Go and Rust (rmcp 3.9.0)
 * SDK clients and Claude Code 2.1.319's bundled client all fall back on it
 * (source read 2026-11-07). The SDK's generic "Server not initialized" did
 * the same job, but says nothing about the method; this answer is the true
 * one, and its own log line separates the probes from requests that really
 * lost their session.
 *
 * WHY NOT A DiscoverResult LISTING THE LEGACY VERSIONS, or an
 * UnsupportedProtocolVersionError (-32022) whose `supported` list holds only
 * them. The specification reads both as a modern server ("the server is
 * modern ... Do not fall back to initialize", stdio Backward Compatibility;
 * "retry using the advertised supported versions ... rather than falling
 * back", Streamable HTTP Backward Compatibility). The Rust SDK's client
 * (rmcp 3.9.0, `discover_startup`) follows that and fails the connect with
 * `NoCompatibleProtocolVersion` on either one, where it falls back on a
 * -32601 or on the SDK's generic 400. A reply that some clients read as
 * modern can break every connector at once.
 *
 * WHY 400, NOT 404. Revision 2025-11-25, the one this gateway serves, says a
 * server that requires a session SHOULD answer a session-less request other
 * than `initialize` with 400, the status these probes have always had. 404
 * with -32601 is the 2026-07-28 answer for an unknown method on a modern
 * server, and a 4xx is where every client's fallback is most lenient (a 2xx
 * reply the TypeScript client cannot use is a connect error, not a fallback).
 *
 * WHAT IT DOES NOT SAVE. The probe is itself the extra round trip; no reply
 * removes it. Claude Code 2.1.319 remembers era verdicts for stdio and
 * claude.ai-proxied servers, not for a plain HTTP server like this one, so it
 * probes on every connect whatever the answer.
 */
function answerDiscoverAsLegacy(res: express.Response, id: RequestId): void {
  if (res.headersSent || res.writableEnded || res.destroyed) return;
  const body = JSON.stringify({
    jsonrpc: "2.0",
    id,
    error: {
      code: ErrorCode.MethodNotFound,
      message: DISCOVER_NOT_FOUND_MESSAGE,
    },
  });
  // The headers the SDK's own JSON error answers carry.
  res.writeHead(400, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(body),
  });
  res.end(body);
}

/** A method name logged as sent; anything else is replaced. */
const LOGGABLE_METHOD = /^[A-Za-z0-9_$./:-]{1,100}$/;
/** Distinct method labels named in one line; the rest are counted. */
const MAX_LOGGED_METHODS = 10;

/**
 * One INFO line per session-less request answered without a session, saying
 * what it asked for, so the logs show what these requests are. Method names
 * only, and only from a conservative character set so a body cannot forge log
 * lines; never params, ids, a session id or anything from the credential.
 * The `Mcp-Protocol-Version` header tells a client that believes it has
 * already initialized (it sends one) from one that has not.
 */
function logAnsweredWithoutSession(
  req: express.Request,
  endpointName: string,
  status: number,
  what: string,
): void {
  logger.info(
    `Public endpoint ${endpointName}: answered a POST without an Mcp-Session-Id ` +
      `(HTTP ${status}) without opening a session; ${what}; ` +
      `Mcp-Protocol-Version: ${protocolVersionLabel(req)}.`,
  );
}

/**
 * The one INFO line for a `server/discover` answered as a legacy server, in
 * place of the line above: these probes arrive on every client connect, so a
 * line of their own keeps them apart from requests that really lost or never
 * had a session. Same rules: no params, ids or credential material.
 */
function logAnsweredDiscover(
  req: express.Request,
  endpointName: string,
  status: number,
): void {
  logger.info(
    `Public endpoint ${endpointName}: answered ${DISCOVER_METHOD} as a ` +
      `session-era server (HTTP ${status}, JSON-RPC ${ErrorCode.MethodNotFound}) ` +
      `without opening a session; Mcp-Protocol-Version: ` +
      `${protocolVersionLabel(req)}.`,
  );
}

/** The request's `Mcp-Protocol-Version`, only when it looks like a version. */
function protocolVersionLabel(req: express.Request): string {
  const version = req.headers["mcp-protocol-version"];
  return version === undefined
    ? "absent"
    : typeof version === "string" && /^[A-Za-z0-9.-]{1,32}$/.test(version)
      ? version
      : "(unloggable)";
}

/** `tools/list`, or `batch of 3: tools/list, ping x2` for a batch. */
function describeJsonRpcMethods(body: unknown): string {
  // Match the SDK's cheap batch refusal in logging too: never walk an
  // unbounded number of messages just to summarize a rejected request.
  if (Array.isArray(body) && body.length > MAX_BATCH_SIZE) {
    return `batch of ${body.length}: (over SDK batch limit)`;
  }
  const messages: unknown[] = Array.isArray(body) ? body : [body];
  const counts = new Map<string, number>();
  for (const message of messages) {
    const label = jsonRpcMethodLabel(message);
    counts.set(label, (counts.get(label) ?? 0) + 1);
  }
  const labels = [...counts].map(([label, count]) =>
    count > 1 ? `${label} x${count}` : label,
  );
  const named = labels.slice(0, MAX_LOGGED_METHODS).join(", ");
  const rest =
    labels.length > MAX_LOGGED_METHODS
      ? ` and ${labels.length - MAX_LOGGED_METHODS} more`
      : "";
  return Array.isArray(body)
    ? `batch of ${messages.length}: ${named || "(empty)"}${rest}`
    : `${named}${rest}`;
}

function jsonRpcMethodLabel(message: unknown): string {
  if (typeof message === "object" && message !== null) {
    const { method } = message as { method?: unknown };
    if (typeof method === "string") {
      return LOGGABLE_METHOD.test(method) ? method : "(unloggable method name)";
    }
    if ("result" in message || "error" in message) {
      return "(response)";
    }
  }
  return "(not a JSON-RPC message)";
}

streamableHttpRouter.post(
  "/:endpoint_name/mcp",
  lookupEndpoint,
  authenticateApiKey,
  rateLimitMiddleware,
  // Before admission: a declared oversize must not take a ceiling slot, a
  // pooled instance, a registration or a row, nor trigger lazy recovery.
  refuseDeclaredOversize,
  async (req, res, next) => {
    const authReq = req as ApiKeyAuthenticatedRequest;
    const { namespaceUuid, endpointName } = authReq;
    const sessionId = req.headers["mcp-session-id"] as string | undefined;

    // Log authentication information for debugging
    logger.info(`POST /mcp request for endpoint: ${endpointName}`);
    logger.info(`Authentication method: ${authReq.authMethod || "none"}`);
    logger.info(`Session ID: ${sessionId || "new session"}`);

    // Resolve the calling consumer once (api-key name / OAuth user email) so
    // the audit middleware + client-connect event can show WHO. Registered
    // against the per-consumer sessionId below (per branch) for the middleware
    // to read via the session-client registry.
    const clientIdentity = await resolveClientIdentity(authReq);

    if (!sessionId) {
      // Only an `initialize` can open a session. Anything else is answered
      // here, before a ceiling slot, a pooled instance, a registration or a
      // row is taken (see `prereadSessionlessPost`); an initialize goes on
      // with the body that was read for the decision.
      let parsedBody: unknown;
      try {
        const preread = await prereadSessionlessPost(req, res, endpointName);
        if (preread.answered) return;
        parsedBody = preread.parsedBody;
      } catch (error) {
        logger.error("Error in public endpoint /mcp POST route:", error);
        return next(error);
      }

      // Enabled admissions reserve a slot until registration, whether they
      // evict or use free capacity. Release on failure and disconnection too;
      // a late pool result must not resurrect an abandoned admission.
      let admissionEviction: CeilingEviction | undefined;
      let releaseAdmission: (() => void) | undefined;
      let initializingSessionId: string | undefined;
      let initializingTransport: StreamableHTTPServerTransport | undefined;
      let admissionClosed = false;
      let admissionCleanup: Promise<void> | undefined;
      const cleanupAdmission = (id: string): Promise<void> => {
        if (admissionCleanup) return admissionCleanup;
        // This fresh initialize failed or lost its caller. Drop its count
        // before a potentially slow close, and tear down only once.
        const resident = sessionManager.getSession(id);
        // A recovery may have replaced this admission while it was awaiting
        // connect or dispatch. Its transport and id-keyed pools are its own.
        if (
          initializingTransport &&
          resident &&
          resident !== initializingTransport
        ) {
          return Promise.resolve();
        }
        const transport = initializingTransport ?? resident;
        sessionManager.removeSession(id);
        publicSessionSweeper.forget(id);
        admissionCleanup = cleanupSession(id, transport).catch(() => {
          logger.warn("Cleanup of an abandoned session admission failed.");
        });
        return admissionCleanup;
      };
      const onAdmissionClose = () => {
        if (res.writableEnded || !releaseAdmission) return;
        // A disconnected caller must not hold a reservation until a hung
        // pool resolves. The flag also prevents that late result registering.
        admissionClosed = true;
        releaseAdmission();
        if (initializingSessionId) {
          void cleanupAdmission(initializingSessionId);
        }
      };
      res.once("close", onAdmissionClose);
      try {
        // Per-credential concurrent-session ceiling, enforced at creation. A
        // credential already holding the maximum is refused here rather than
        // being allowed to mint another session that, once the shared backend
        // pool saturates, would evict other consumers' live connections. The
        // consumer's display name is threaded into the WARN and the throttled
        // gateway event so a leaking credential is nameable from the logs and
        // the History view, never from a database prompt.
        //
        // `evictIdle`: at the ceiling, first evict this credential's
        // longest-idle session with nothing in flight, if it has one, and
        // admit; otherwise refuse exactly as before. See
        // `checkConcurrentSessionCeiling`.
        const identity = resolveSessionIdentity(authReq);
        const ceiling = checkConcurrentSessionCeiling(identity, {
          label: clientIdentity?.name,
          evictIdle: true,
        });
        // Taken over before anything else can throw, so the `finally` owns
        // the reserved slot from the moment the decision returns.
        admissionEviction = ceiling.eviction;
        releaseAdmission = ceiling.releaseAdmission;
        if (res.destroyed && !res.writableEnded) onAdmissionClose();
        recordSessionCeilingEvent({
          identity,
          endpointName,
          label: clientIdentity?.name,
          decision: ceiling,
        });
        if (!ceiling.allowed) {
          res.status(429).json({
            error: `Too many concurrent sessions for this credential (${ceiling.current}/${ceiling.ceiling}). Close idle sessions, or ask an administrator to raise MCP_MAX_SESSIONS_PER_CREDENTIAL.`,
          });
          return;
        }
        if (admissionEviction) {
          // Let the victim release its pool state before this session takes
          // its own, so an eviction does not add to backend-pool pressure.
          // Bounded (EVICTION_ADMISSION_WAIT_MS): a slow backend teardown
          // must not stall this initialize, and this session's fresh id
          // shares nothing with the victim's. Never rejects.
          await admissionEviction.teardownWait;
        }
        if (admissionClosed) return;

        logger.info(
          `New public endpoint StreamableHttp connection request for ${endpointName} -> namespace ${namespaceUuid}`,
        );

        // Generate session ID upfront
        const newSessionId = randomUUID();
        logger.info(
          `Generated new session ID: ${newSessionId} for endpoint: ${endpointName}`,
        );

        // What this endpoint's settings say a new session presents (title,
        // instructions, output-schema trim), read once here because the
        // endpoint is known here and the proxy knows only the namespace. The
        // session is pinned to the answer (persisted below); a later edit
        // reaches only sessions that start afterwards. `undefined` for an
        // endpoint with no settings, and on any failure: it never throws and
        // never blocks initialize.
        const presentation = await resolveSessionPresentation(
          authReq.endpoint?.uuid,
        );
        if (admissionClosed) return;
        if (presentation !== undefined) {
          // Flags only: the text is administrator-written and stays out of logs.
          logger.info(
            `Endpoint ${endpointName} presents custom settings to session ${newSessionId} (title: ${presentation.title !== undefined}, instructions: ${presentation.instructions !== undefined}, trimmed output schemas: ${presentation.omitOutputSchemas}, lean listing: ${presentation.toolListing === "lean"})`,
          );
        }

        // Get or create MetaMCP server instance from the pool. The call keeps
        // its two-argument shape for every session without a presentation.
        const mcpServerInstance =
          presentation === undefined
            ? await metaMcpServerPool.getServer(newSessionId, namespaceUuid)
            : await metaMcpServerPool.getServer(
                newSessionId,
                namespaceUuid,
                false,
                presentation,
              );
        if (admissionClosed) {
          await cleanupAdmission(newSessionId);
          return;
        }
        if (!mcpServerInstance) {
          throw new Error("Failed to get MetaMCP server instance from pool");
        }

        // Stamp the calling consumer + caller binding onto the (possibly
        // idle-warmed) instance's handler context. Idle servers carry a
        // placeholder sessionId, so we can't key by sessionId — we set it
        // directly on the instance we just acquired.
        //
        // This is the FALLBACK carrier (migration 0030). The row an audit
        // write actually uses comes from the request-scoped store entered in
        // dispatchTracked; see `lib/metamcp/caller-context-store` for why a
        // per-instance object cannot be the source of truth.
        stampCallerContext(
          mcpServerInstance.handlerContext,
          authReq,
          clientIdentity,
        );

        logger.info(
          `Using MetaMCP server instance for public endpoint session ${newSessionId} (endpoint: ${endpointName})`,
        );

        // Create transport with the predetermined session ID
        const transport = new StreamableHTTPServerTransport({
          sessionIdGenerator: () => newSessionId,
          // See lib/metamcp/mcp-request-body-limit for the value and why.
          maxRequestBodySize: MCP_REQUEST_BODY_LIMIT_BYTES,
          onsessioninitialized: async (sessionId) => {
            try {
              logger.info(`Session initialized for sessionId: ${sessionId}`);
              // Client-facing session open — distinct from the gateway→backend
              // connection events in client.ts. This is the "who connected".
              metamcpLogStore.record({
                category: "client",
                serverName: endpointName,
                level: "info",
                message: "client connected",
                clientName: clientIdentity?.name,
                // Carried into `gateway_events.session_id` so the history says
                // WHICH session a client opened, not merely that one was
                // opened. Deliberately not described as a join key onto
                // `tool_call_audit`: that column is filled from
                // `handlerContext.sessionId`, which on the warm path still
                // holds the pool's placeholder id for an idle-promoted server.
                sessionId,
              });
            } catch (error) {
              logger.error(
                `Error initializing public endpoint session ${sessionId}:`,
                error,
              );
            }
          },
        });
        initializingTransport = transport;

        // Note: Cleanup is handled explicitly via DELETE requests
        // StreamableHTTP is designed to persist across multiple requests
        logger.info("Created public endpoint StreamableHttp transport");
        logger.info(
          `Session ${newSessionId} will be cleaned up when DELETE request is received`,
        );

        // Store transport reference, bound to the endpoint it was created
        // against AND to the credential that created it, so a later request
        // carrying this id on a different endpoint or under a different
        // credential is rejected (see resolveBoundSession).
        sessionManager.addSession(
          newSessionId,
          transport,
          requestBinding(authReq),
        );
        // Registration replaces the admission's reservation synchronously.
        releaseAdmission?.();
        // Seed idle-TTL tracking for the new session (dispatchTracked's
        // markInFlight/touch calls are guarded to no-op on an untracked
        // session — see their doc comments — so this unconditional seed is
        // required before the first dispatch, not just a convenience).
        publicSessionSweeper.beginTracking(newSessionId);
        // The initialize request is already running. A slow connect can exceed
        // any idle floor; protect it BEFORE the first connect/persist await.
        initializingSessionId = newSessionId;
        if (releaseAdmission) {
          publicSessionSweeper.markInFlight(newSessionId);
        }

        logger.info(
          `Public Endpoint Client <-> Proxy sessionId: ${newSessionId} for endpoint ${endpointName} -> namespace ${namespaceUuid}`,
        );
        logger.info(`Stored transport for sessionId: ${newSessionId}`);
        // Deliberately count-only: dumping getSessionIds() here leaked every
        // live Mcp-Session-Id into the logs on each new session (the exact
        // class the round-1 commit stripped from the HTTP payloads).
        logger.info(
          `Total active sessions: ${sessionManager.getSessionCount()}`,
        );

        // Connect the server to the transport before handling the request
        await mcpServerInstance.server.connect(transport);
        if (admissionClosed) return;

        // Persist the session row so a later metamcp restart can lazy-
        // recover this consumer's cached sessionId. Best-effort — a DB
        // outage during init shouldn't block the consumer; they'll just
        // lose the post-restart recovery path until the next init.
        const rawToken = extractPresentedCredential(req, authReq.endpoint);
        if (rawToken) {
          const authMethod = authMethodFromRequest(authReq);
          const principal = hashAuthPrincipal(rawToken, authMethod);
          const persisted = mcpSessionsRepository
            .persist({
              session_id: newSessionId,
              namespace_uuid: namespaceUuid,
              endpoint_name: endpointName,
              auth_principal: principal,
              auth_method: authMethod,
              // `{}` for a session with no presentation, exactly what was
              // always stored. Otherwise the behavioural pin that lazy
              // recovery restores (see presentationToInitParams).
              init_params: presentationToInitParams(presentation),
              gateway_boot_id: GATEWAY_BOOT_ID,
              capability_hash: GATEWAY_CAPABILITY_HASH,
            })
            .catch((error: unknown) =>
              logger.warn(
                `mcp_sessions persist failed for session ${newSessionId}; lazy-recovery will be unavailable for this consumer until next init.`,
                describeDbError(error),
              ),
            )
            .finally(() => {
              if (pendingSessionPersists.get(newSessionId) === persisted) {
                pendingSessionPersists.delete(newSessionId);
              }
            });
          // A row delete waits for this insert; see pendingSessionPersists.
          pendingSessionPersists.set(newSessionId, persisted);
        } else {
          logger.warn(
            `Session ${newSessionId} initialized without a recognizable credential; skipping mcp_sessions persist (recovery unavailable).`,
          );
        }

        // Now handle the request - server is guaranteed to be ready
        await dispatchTracked(
          authReq,
          transport,
          req,
          res,
          newSessionId,
          clientIdentity,
          parsedBody,
        );

        // The transport answered without initializing the session. Most
        // requests that cannot open one are answered before admission (see
        // `prereadSessionlessPost`); what still gets here is an Accept or
        // Content-Type the transport refuses, a body over the limit found
        // while reading it (a declared oversize never gets here, see
        // refuseDeclaredOversize), and a batch holding an `initialize` with
        // other messages. No session id went out, so nothing can reach this
        // session again; release everything admitted above (slot,
        // registration, idle tracking, pooled instance, row) rather than
        // leave it to the idle sweeper or an eviction.
        if (transport.sessionId === undefined) {
          logger.info(
            `Public endpoint session ${newSessionId} was not initialized (HTTP ${res.statusCode}); releasing it.`,
          );
          await cleanupAdmission(newSessionId);
        }
      } catch (error) {
        // Release an initialize that failed before giving the client its
        // session, whether or not the per-credential ceiling admitted it. The
        // guard used to require `releaseAdmission`, which exists only when
        // the ceiling and its eviction are on, so with the ceiling off (or
        // for a credential it does not count) a throw during connect or
        // dispatch left the registration, the pooled instance and the
        // `mcp_sessions` row behind for the idle sweeper.
        // Once an initialized transport's response started, its id belongs
        // to the client. A later dispatch throw must leave that live session
        // available for subsequent requests and DELETE, as the Inspector does.
        // `!admissionClosed`: a disconnect already started this cleanup.
        const answeredInitialize =
          initializingTransport?.sessionId !== undefined && res.headersSent;
        if (initializingSessionId && !admissionClosed && !answeredInitialize) {
          await cleanupAdmission(initializingSessionId);
        }
        logger.error("Error in public endpoint /mcp POST route:", error);
        // Constant body via the terminal error handler; no error message or
        // endpoint name in the client-facing response (detail is logged above).
        return next(error);
      } finally {
        res.off("close", onAdmissionClose);
        if (initializingSessionId && releaseAdmission) {
          publicSessionSweeper.markSettled(initializingSessionId);
        }
        releaseAdmission?.();
      }
    } else {
      // logger.info(
      //   `Received POST message for public endpoint ${endpointName} -> namespace ${namespaceUuid} sessionId ${sessionId}`,
      // );
      // Count only — session-id lists never belong in request-path logs
      // (see the round-1 payload/DELETE-log sweep this completes).
      logger.debug(`Active sessions: ${sessionManager.getSessionCount()}`);
      try {
        logger.info(`Looking up existing session: ${sessionId}`);

        let transport: StreamableHTTPServerTransport | undefined;
        const resolved = resolveBoundSession(sessionId, authReq);
        if (resolved.outcome === "ok") {
          transport = resolved.transport;
        } else {
          if (resolved.outcome === "absent") {
            logger.info(
              `Transport for sessionId ${sessionId} not in memory — attempting lazy recovery from mcp_sessions.`,
            );
            const recovery = await recoverPersistedSession(sessionId, authReq);
            if (recovery.status === "recovered") {
              transport = recovery.transport;
              // Bump idempotently so subsequent same-session reads hit the
              // in-memory map; touch already happened inside recovery.
            } else if (recovery.status === "auth_failed") {
              logger.warn(
                `Lazy recovery refused for session ${sessionId}: auth principal mismatch or missing credential.`,
              );
              res.status(401).json({
                error: "Unauthorized",
                message:
                  "Stored auth principal does not match incoming credential.",
                timestamp: new Date().toISOString(),
              });
              return;
            }
          }
          if (!transport) {
            logger.error(
              `No servable transport for sessionId ${sessionId} — absent, unrecoverable, or bound to another caller.`,
            );
            // Stale or expired sessionId. The prior response embedded
            // `available_sessions: sessionManager.getSessionIds()` —
            // a mild info leak of every live session UUID into client
            // logs + zero diagnostic value to the caller (the caller
            // just learns their own ID isn't in the list, which the
            // 404 already conveyed).
            //
            // Per MCP Streamable HTTP spec the client MUST start a new
            // session in response to HTTP 404 on a sessioned request.
            // The `Mcp-Session-Reinitialize-Required` header signals
            // that explicitly for spec-conformant clients; the body
            // message guides anyone reading it manually.
            //
            // Background: 2026-05-15 sub-agent validation run on the
            // CIPP MCP namespace hit this path 100% — Claude Code's
            // MCP connector held a sessionId rotated out by the server,
            // and the harness didn't auto-reinitialize on 404. Until
            // the client side honors reinit, this is the cleanest
            // server-side signal we can hand it. Task #29 has the
            // full background.
            //
            // A session resident under ANOTHER caller lands here too, on
            // the same statement, so the response says nothing about
            // which of the two it was.
            res
              .status(404)
              .setHeader("Mcp-Session-Reinitialize-Required", "true")
              .json({
                error: "Session not found",
                message:
                  "Session expired or unknown. Initialize a new MCP " +
                  "session (send `initialize` without an " +
                  "`Mcp-Session-Id` header).",
                timestamp: new Date().toISOString(),
              });
            return;
          }
        }
        // Refresh the pooled instance's fallback binding to THIS request.
        //
        // The authoritative binding for the audit row is the request-scoped
        // store `dispatchTracked` enters below; this keeps the fallback from
        // describing an older request. It matters because the handler context
        // is per-INSTANCE while the facts on it are per-REQUEST: `requestId`
        // and `callerIp` change on every call, and the instance is reached by
        // an in-memory session lookup that resolves on namespace + endpoint
        // rather than by re-deriving the caller from the credential presented
        // now. Neither property makes the pooled object safe to audit from,
        // which is exactly why the store exists — see
        // `lib/metamcp/caller-context-store`.
        //
        // A pure map read, never a create: an instance the pool no longer
        // holds means the transport is being served from lazy recovery, which
        // stamps its own binding. Nothing is keyed on the handler context's
        // own sessionId here — that is a placeholder on an idle-converted
        // instance — only on the transport session id the pool itself
        // assigned.
        const activeInstance = metaMcpServerPool.getServerInstance(sessionId);
        if (activeInstance) {
          stampCallerContext(
            activeInstance.handlerContext,
            authReq,
            clientIdentity,
          );
        }

        logger.info(`Handling POST for session ${sessionId}`);
        await dispatchTracked(
          authReq,
          transport,
          req,
          res,
          sessionId,
          clientIdentity,
        );
      } catch (error) {
        logger.error("Error in public endpoint /mcp route:", error);
        // Constant body via the terminal error handler; no error message,
        // session id or endpoint name in the client-facing response.
        return next(error);
      }
    }
  },
);

streamableHttpRouter.delete(
  "/:endpoint_name/mcp",
  lookupEndpoint,
  authenticateApiKey,
  rateLimitMiddleware,
  async (req, res, next) => {
    const authReq = req as ApiKeyAuthenticatedRequest;
    const { namespaceUuid, endpointName } = authReq;
    const sessionId = req.headers["mcp-session-id"] as string | undefined;

    logger.info(
      `Received DELETE message for public endpoint ${endpointName} -> namespace ${namespaceUuid} sessionId ${sessionId}`,
    );

    if (sessionId) {
      try {
        // Endpoint-binding guard — see resolveDeletableSession's doc
        // comment. Single 404 site: absent, cross-endpoint, and
        // lookup-failure all collapse into the same response shape.
        const resolution = await resolveDeletableSession(sessionId, authReq);
        if (resolution.outcome === "not_found") {
          res.status(404).json({
            error: "Session not found",
            message: "Session expired or unknown.",
            timestamp: new Date().toISOString(),
          });
          return;
        }

        logger.info(`Starting cleanup for session ${sessionId}`);

        await cleanupSession(sessionId);

        logger.info(
          `Public endpoint session ${sessionId} cleaned up successfully`,
        );

        // Response deliberately omits the live session-id list the prior
        // version returned (`remainingSessions`) — that leaked every other
        // consumer's session id to any authenticated caller.
        res.status(200).json({
          message: "Session cleaned up successfully",
          sessionId: sessionId,
        });
      } catch (error) {
        logger.error(
          "Error in public endpoint /mcp DELETE route:",
          describeDbError(error),
        );
        // Constant body via the terminal error handler; no error message or
        // session id in the client-facing response.
        return next(error);
      }
    } else {
      res.status(400).json({
        error: "Missing sessionId",
        message: "sessionId header is required for cleanup",
      });
    }
  },
);

// Initialize automatic cleanup timer using session manager
sessionManager.startCleanupTimer(async (sessionId, transport) => {
  await cleanupSession(sessionId, transport);
});

// Arm the idle-TTL sweeper (structural fix for the 2026-07-14 pool-cap
// saturation — see the sweeper's file header). No-op when either env knob
// disables it.
publicSessionSweeper.start();

export function stopPublicSessionSweeper(): void {
  publicSessionSweeper.stop();
}

export default streamableHttpRouter;
