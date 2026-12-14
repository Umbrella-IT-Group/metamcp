import {
  ErrorCode,
  ListToolsResultSchema,
  Tool,
} from "@modelcontextprotocol/sdk/types.js";
import { ServerParameters } from "@repo/zod-types";
import { z } from "zod";

import { describeDbError } from "@/lib/db-error-summary";
import logger from "@/utils/logger";

// Import the specific repo file (not the ../../db/repositories barrel): the
// barrel pulls in sibling repos whose module-load reaches db/index, which the
// pool unit test can't satisfy (no DATABASE_URL). server-error-tracker is
// fully mocked in that test, so this is the only live db import the pool has.
import { mcpServersRepository } from "../../db/repositories/mcp-servers.repo";
import { configService } from "../config.service";
import { backendErrorForLogging } from "./backend-auth-rejection";
import { ConnectedClient, connectMetaMcpClient } from "./client";
import { scrubConnectFailureReason } from "./connect-failure-reason";
import {
  collectToolsListPages,
  flattenToolPages,
  reportToolsListTruncation,
} from "./paginate-tools-list";
import { serverErrorTracker } from "./server-error-tracker";
import { toolsListRenotifyWatch } from "./tools-list-renotify";
import { toolsSyncCache } from "./tools-sync-cache";

// The reason kept for a failed connect that reported none (an early return in
// the connect loop: the server is already in ERROR state, or no client could
// be built).
const NO_CONNECT_REASON =
  "No connection was established (see the connection log)";

// Per-server tools/list timeout for the periodic sweep. Bounds a single
// backend's re-list so a slow or mid-restart server can't stall the sweep;
// the sweep already isolates per-server failures, this just caps the wait.
const TOOLS_SWEEP_REQUEST_TIMEOUT_MS = 10000;

// Bound on the re-notify probe's tools/list (probeServerTools). A backend
// that takes longer than this to list is not ready to be re-listed by every
// owed session at once; the watch probes again on its backoff.
const TOOLS_LIST_PROBE_TIMEOUT_MS = 10000;

/**
 * Whether a rejected health-check ping was in fact ANSWERED by the backend
 * with JSON-RPC -32601 "Method not found" (upstream metatool-ai/metamcp #337).
 *
 * `ping` is optional in the MCP spec ("The Model Context Protocol includes an
 * optional ping mechanism", basic/utilities/ping), so a healthy backend may
 * not implement it. Its error reply is still a reply over a working
 * connection, so it proves the connection alive; the spec's failure signal is
 * silence ("Timeouts SHOULD be treated as connection failures"). Without this,
 * both health checks treat such a backend as dead on every sweep: the idle
 * check recreates its idle connection every 60 s forever, and the active
 * check cascade-invalidates every pooled connection every second sweep.
 *
 * Deliberately narrow: only the numeric code the SDK sets on the McpError it
 * builds from an error RESPONSE. A timeout (-32001), a closed connection
 * (-32000) or a transport throw carries a different code or none and still
 * counts as dead. No message match, so a message that merely mentions "ping"
 * or "not found" cannot pass for an answer.
 */
export function isPingAnsweredError(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    (error as { code?: unknown }).code === ErrorCode.MethodNotFound
  );
}

// How long shutdown waits for connects already in flight. A connect has no
// cancellation hook and can stay pending indefinitely: an SSE backend that
// heartbeats without sending its `endpoint` event keeps SDK startup pending
// before the initialize timeout even starts. Established clients drain
// alongside this wait, never behind it. 5 s is half of Docker's default 10 s
// stop grace period, leaving the rest for that drain, the MetaMCP server pool
// and process exit before SIGKILL. A connect abandoned at the deadline still
// closes its client if it completes later (openReservedConnection).
export const SHUTDOWN_PENDING_CONNECT_WAIT_MS = 5000;

// One pending connect's hold on its server's capacity. Shutdown releases the
// hold of a connect it abandons, so `held` makes the release idempotent when
// that connect settles later and releases its own.
type ConnectReservation = { serverUuid: string; held: boolean };

// The server resets that one pending connect caused itself.
// connectMetaMcpClient retries in place, and a STDIO attempt that crashes
// resets its server (cleanupServerSessions), bumping the generation getSession
// sampled before connecting. That reset says nothing about a later attempt of
// the same connect, so getSession excludes exactly these bumps; any other bump
// still discards its result.
type OwnCrashResets = { count: number };

export interface McpServerPoolStatus {
  idle: number;
  active: number;
  // Reserved connects plus established clients awaiting publication or close.
  // idle + active + pending is the same physical count admission enforces.
  pending?: number;
  activeSessionIds: string[];
  idleServerUuids: string[];
  // Usable/connecting clients for upstream reachability. Retiring clients
  // reserve capacity (in pending) but cannot count as a live upstream route.
  perServerCounts?: Record<string, number>;
  maxConnectionsPerServer?: number;
  // Per-server connect/health telemetry for /health/upstream. A serverUuid
  // present in lastConnectFailureAt means its MOST RECENT connect attempt
  // failed (the stamp is cleared on every successful connect), so
  // "zero connections + a failure stamp" distinguishes a down backend
  // from one that simply hasn't been needed yet.
  lastConnectFailureAt?: Record<string, number>;
  lastConnectSuccessAt?: Record<string, number>;
  // Servers whose most recent connect the backend rejected with HTTP 401/403.
  backendAuthRejections?: Record<string, { at: number; status: 401 | 403 }>;
  pingFailures?: Record<string, number>;
}

export class McpServerPool {
  // Singleton instance
  private static instance: McpServerPool | null = null;

  // Idle sessions: serverUuid -> ConnectedClient (no sessionId assigned yet)
  private idleSessions: Record<string, ConnectedClient> = {};

  // Active sessions: sessionId -> Record<serverUuid, ConnectedClient>
  private activeSessions: Record<string, Record<string, ConnectedClient>> = {};

  // cleanupAll stops the pool's timers, so it is terminal. Both gateway
  // layers call it during shutdown; share one drain and stop new admission.
  private cleanupAllPromise: Promise<void> | null = null;

  // Ownership slots can alias one transport. Keep its physical reservation
  // through connect, publication, detachment and successful close. In
  // particular, freeing a map entry before close must not free capacity.
  private liveClients = new Map<ConnectedClient, string>();
  private pendingConnections: Record<string, number> = {};
  private connectionAttempts = new Map<
    Promise<ConnectedClient | undefined>,
    ConnectReservation
  >();
  private retiringClients = new Map<ConnectedClient, string>();
  private clientCleanupPromises = new Map<ConnectedClient, Promise<void>>();

  // Mapping: sessionId -> Set<serverUuid> for cleanup tracking
  private sessionToServers: Record<string, Set<string>> = {};

  // Mapping: sessionId -> namespaceUuid. Populated when a session is first
  // created (the namespace is known there) and dropped on cleanup. Used only by
  // capacity eviction to protect each namespace's floor of connections, so a
  // session opened without a namespace (none is passed) simply is not counted
  // toward any namespace's floor and stays freely evictable.
  private sessionToNamespace: Record<string, string> = {};

  // Session creation timestamps: sessionId -> timestamp
  private sessionTimestamps: Record<string, number> = {};

  // Server parameters cache: serverUuid -> ServerParameters
  private serverParamsCache: Record<string, ServerParameters> = {};

  // Track ongoing idle session creation to prevent duplicates
  private creatingIdleSessions: Set<string> = new Set();

  // Generation counter per server UUID: incremented by invalidateIdleSession() so
  // any in-flight createIdleSession / createIdleSessionAsync that resolves with a
  // stale generation knows to discard its result instead of storing it.
  private idleSessionGenerations: Record<string, number> = {};

  // Session cleanup timer
  private cleanupTimer: NodeJS.Timeout | null = null;

  // Health check timer for idle sessions
  private healthCheckTimer: NodeJS.Timeout | null = null;

  // Periodic tool-definition drift sweep timer. Re-lists tools over an
  // existing pooled connection and fires the invalidation cascade when the
  // full-definition hash has changed. Null when disabled
  // (TOOLS_SWEEP_INTERVAL_SECONDS <= 0).
  private toolsSweepTimer: NodeJS.Timeout | null = null;

  // Re-entrancy guard: at most one sweep runs at a time. An interval tick
  // that fires while the previous sweep is still awaiting backends is
  // skipped rather than overlapped.
  private toolsSweepInProgress = false;

  // Sweep-owned per-server baseline: the full-definition hash (Track A3's
  // toolsSyncCache.hashTools, used here as a pure function only — never the
  // shared cache's stateful hasChanged/update) that the SWEEP itself last
  // observed for each serverUuid. Deliberately independent of
  // toolsSyncCache's own state (review findings, 2026-07-14):
  //   - An idle-only server has zero listChangedSubscribers, so the
  //     invalidation fan-out reaches no one and nothing downstream ever
  //     touches toolsSyncCache. Comparing against that frozen cache would
  //     re-detect the SAME already-handled change every tick, forever.
  //   - Until 2026-10-14 tools.impl.sync overwrote toolsSyncCache with the
  //     NAMESPACE-FILTERED tool set whenever filterOutOverrideTools dropped
  //     a tool, while the sweep always lists the UNFILTERED set — a
  //     permanent false-drift mismatch even for servers with active
  //     consumers. The tools/list path now claims the unfiltered set, but
  //     the cache still belongs to that path and to the UI's sync, so the
  //     sweep keeps its own baseline.
  // Owning a separate baseline makes both impossible: always
  // unfiltered-vs-unfiltered, and updating it the moment a change is
  // observed makes the invalidate fire exactly ONCE per real change.
  private toolsSweepLastHash: Record<string, string> = {};

  // Sweep interval in ms. <= 0 disables the sweep entirely (no timer).
  private readonly toolsSweepIntervalMs: number;

  // Background idle sessions by namespace: namespaceUuid -> any
  private backgroundIdleSessionsByNamespace: Map<string, any> = new Map();

  // Consecutive health-sweep ping failures for ACTIVE pooled
  // connections, keyed by serverUuid. Eviction requires 2 consecutive
  // failed sweeps so one slow ping (e.g. a backend briefly saturated
  // by a long tool call) can't tear down a healthy connection set.
  // Cleared on any successful sweep and on eviction.
  private activePingFailures: Record<string, number> = {};

  // Env kill-switch for the active-session health sweep
  // (`MCP_ACTIVE_HEALTH_CHECK=false`). Default on. Same posture as
  // MCP_AUTO_NUKE_ON_CAPABILITY_CHANGE: disable only for forensic
  // debugging of a live pool.
  private readonly activeHealthCheckEnabled: boolean;

  // Last half-open probe per ERROR-gated server, keyed by serverUuid.
  // The ERROR circuit breaker (DB error_status) is otherwise sticky
  // forever: nothing on the request path resets it once the pool holds
  // any live connection for any OTHER server (the cold-start warmup's
  // idle===0 && active===0 guard never fires), so an ERROR-gated
  // backend stays excluded until an admin reset or a process restart.
  private lastErrorProbeAt: Record<string, number> = {};

  // Half-open probe interval (ms) for ERROR-gated servers, env
  // `MCP_ERROR_PROBE_INTERVAL_MS`; default 5 min; <= 0 disables.
  private readonly errorProbeIntervalMs: number;

  // Per-server timestamp of the most recent successful connection.
  // Used by the recovery-reset path: if a transport drop produces a
  // SUCCESSFUL reconnect within `MCP_RECOVERY_RESET_THRESHOLD_MS` of
  // the last success, we treat the drop as transient (watchtower
  // bounce / network blip) and clear the error tracker count so the
  // sticky circuit breaker doesn't accumulate against legitimate
  // bounces. If the gap exceeds the threshold, the bounce is treated
  // as a genuine failure cluster and the tracker count is preserved.
  private serverLastSuccessAt: Record<string, number> = {};

  // Per-server timestamp of the most recent FAILED connect attempt.
  // Cleared on every successful connect, so an entry here means the
  // latest attempt to reach this backend failed. HTTP/SSE backends
  // never trip the ERROR circuit breaker (crash counting is
  // STDIO-only), so without this stamp a hard-down HTTP backend reads
  // "reachable" on /health/upstream forever — the endpoint's only
  // signal was `!in_error`. Surfaced via getPoolStatus for the
  // external uptime probe.
  private lastConnectFailureAt: Record<string, number> = {};

  // The scrubbed reason for the stamp above, for the servers page's "last
  // connect failed" indicator (getLastConnectFailures). Set and cleared
  // together with lastConnectFailureAt, in memory only: a gateway restart
  // clears it, by decision (no column, no migration). Display only: nothing
  // reads it to decide anything about the server.
  private lastConnectFailureReason: Record<string, string> = {};

  // A server whose most recent CONNECT was rejected with HTTP 401 or 403, since
  // its last successful connect. Same lifecycle as lastConnectFailureAt: set
  // by the connect hook, cleared by markServerSuccess, pruned with the
  // registry. Connect-phase only on purpose: the handshake carries no caller
  // identity, so a refusal there is about the credentials the gateway sends,
  // while a refusal of a later request can be about one caller and sets no
  // pool state. A late report from an older concurrent connect can leave a
  // record next to a live connection; lastConnectFailureAt has the same
  // property.
  private backendAuthRejections: Record<
    string,
    { at: number; status: 401 | 403 }
  > = {};

  // Time-since-success threshold (ms) for the recovery reset path.
  // Tunable via `MCP_RECOVERY_RESET_THRESHOLD_MS`; default 5 min.
  private readonly recoveryResetThresholdMs: number;

  // Default number of idle sessions per server UUID
  private readonly defaultIdleCount: number;

  // Maximum physical reservations across connects, owners and retirement.
  private readonly maxTotalConnections: number;

  // Maximum connections per individual server UUID (prevents per-server process explosion)
  private readonly maxConnectionsPerServer: number;

  // Floor of active connections capacity eviction will not take from a
  // namespace. Guards against one namespace's burst filling the pool and then
  // evicting every other namespace's connections down to zero (the global-LRU
  // problem): eviction prefers a victim from a namespace that is ABOVE this
  // floor, and only falls back to an at-floor victim when no over-floor one
  // exists (so the floor never deadlocks the pool, which is the reason eviction
  // exists at all). Modest by design; with the production cap of 400 and a
  // handful of namespaces it costs a negligible reserved slice.
  private readonly minConnectionsPerNamespace: number;

  private constructor(
    defaultIdleCount: number = 1,
    maxTotalConnections: number = parseInt(
      process.env.MAX_TOTAL_CONNECTIONS || "100",
      10,
    ),
    maxConnectionsPerServer: number = parseInt(
      process.env.MAX_CONNECTIONS_PER_SERVER || "5",
      10,
    ),
    minConnectionsPerNamespace: number = parseInt(
      process.env.MCP_POOL_MIN_CONNECTIONS_PER_NAMESPACE || "2",
      10,
    ),
  ) {
    this.defaultIdleCount = defaultIdleCount;
    this.maxTotalConnections = maxTotalConnections;
    this.maxConnectionsPerServer = maxConnectionsPerServer;
    this.minConnectionsPerNamespace = Math.max(0, minConnectionsPerNamespace);
    this.recoveryResetThresholdMs = parseInt(
      process.env.MCP_RECOVERY_RESET_THRESHOLD_MS || "300000",
      10,
    );
    this.activeHealthCheckEnabled =
      (process.env.MCP_ACTIVE_HEALTH_CHECK || "true").toLowerCase() !== "false";
    this.errorProbeIntervalMs = parseInt(
      process.env.MCP_ERROR_PROBE_INTERVAL_MS || "300000",
      10,
    );
    this.toolsSweepIntervalMs =
      parseInt(process.env.TOOLS_SWEEP_INTERVAL_SECONDS || "60", 10) * 1000;
    this.startCleanupTimer();
    this.startHealthCheckTimer();
    this.startToolsSweepTimer();
  }

  /**
   * Get the singleton instance.
   *
   * FIX (audit finding, confirmed independently): this used to
   * hardcode `100` for maxTotalConnections and default
   * maxConnectionsPerServer to a literal `5`, both supplied unconditionally
   * — so the constructor's own MAX_TOTAL_CONNECTIONS /
   * MAX_CONNECTIONS_PER_SERVER env-parse defaults, just above, were dead
   * code since this method's introduction (commit 806c2b2): every value
   * getting an explicit argument, even the caller's default, means
   * `parseInt(...) || "100"` never runs. Two real outages trace to this: a
   * MAX_TOTAL_CONNECTIONS=400 cap raise never took effect — the pool
   * silently kept enforcing 100 — and a MAX_CONNECTIONS_PER_SERVER=50
   * change likewise never took effect (pool
   * enforced 5). All three params are now optional with NO default here, so
   * an omitted/undefined argument falls through to the constructor's own
   * default expression instead of this method silently overriding it.
   * Explicit arguments (used by tests) still win — only the previously-
   * hardcoded values changed to "don't override unless asked".
   */
  static getInstance(
    defaultIdleCount?: number,
    maxTotalConnections?: number,
    maxConnectionsPerServer?: number,
    minConnectionsPerNamespace?: number,
  ): McpServerPool {
    if (!McpServerPool.instance) {
      McpServerPool.instance = new McpServerPool(
        defaultIdleCount,
        maxTotalConnections,
        maxConnectionsPerServer,
        minConnectionsPerNamespace,
      );
    }
    return McpServerPool.instance;
  }

  /**
   * TEST-ONLY escape hatch: clears the cached singleton so the NEXT
   * getInstance() call re-runs the constructor (and its env-parse) against
   * whatever process.env the test has set up. Production code never calls
   * this — the entire point of getInstance() is one pool for the process's
   * lifetime. Exists because a singleton with no reset seam is untestable
   * across more than one env configuration per process, and the
   * getInstance()-hardcoded-caps bug above could only be regression-tested
   * by exercising getInstance() itself (a raw `new` via the private-
   * constructor cast, the pattern used elsewhere in this test suite,
   * bypasses getInstance() entirely and would have missed this bug too).
   * Callers must cleanupAll() the outgoing instance themselves first — this
   * only clears the reference, it doesn't tear down timers/sessions.
   *
   * Refuses outside a test run (vitest sets NODE_ENV to "test" when it is
   * unset). Called in a running gateway it would orphan the live pool, its
   * timers and every connection it holds behind a fresh, empty one, so a
   * stray call fails loudly instead. Production leaves NODE_ENV unset or sets
   * "production", and both refuse.
   */
  static resetInstanceForTests(): void {
    if (process.env.NODE_ENV !== "test") {
      throw new Error(
        `McpServerPool.resetInstanceForTests() is test-only (NODE_ENV=${process.env.NODE_ENV ?? "unset"})`,
      );
    }
    McpServerPool.instance = null;
  }

  private hasActiveOwner(serverUuid: string, client: ConnectedClient): boolean {
    return Object.values(this.activeSessions).some(
      (servers) => servers[serverUuid] === client,
    );
  }

  private physicalClients(): Map<ConnectedClient, string> {
    const clients = new Map(this.liveClients);
    for (const [uuid, client] of Object.entries(this.idleSessions)) {
      clients.set(client, uuid);
    }
    for (const servers of Object.values(this.activeSessions)) {
      for (const [uuid, client] of Object.entries(servers)) {
        clients.set(client, uuid);
      }
    }
    return clients;
  }

  private retireClient(
    serverUuid: string,
    client: ConnectedClient,
  ): Promise<void> {
    const pending = this.clientCleanupPromises.get(client);
    if (pending) return pending;
    this.liveClients.set(client, serverUuid);
    this.retiringClients.set(client, serverUuid);
    // Publish the promise before callbacks run, including synchronous throws
    // or re-entry. Failed closes stay reserved and unavailable for lending;
    // a later eviction/health sweep can retry them without spawning past caps.
    const cleanup = Promise.resolve()
      .then(() => client.cleanup())
      .then(() => {
        this.liveClients.delete(client);
        this.retiringClients.delete(client);
      })
      .finally(() => this.clientCleanupPromises.delete(client));
    this.clientCleanupPromises.set(client, cleanup);
    return cleanup;
  }

  private async retryRetiredClients(): Promise<void> {
    await Promise.allSettled(
      Array.from(this.retiringClients, async ([client, uuid]) => {
        if (this.clientCleanupPromises.has(client)) return;
        try {
          await this.retireClient(uuid, client);
        } catch (error) {
          logger.error(`Error retrying retired connection for ${uuid}:`, error);
        }
      }),
    );
  }

  private detachServerClients(serverUuid: string): Set<ConnectedClient> {
    // Server-wide invalidation deliberately releases every owner. Detach the
    // whole ownership graph before teardown or notification callbacks can
    // yield/re-enter, and close each transport once even when slots share it.
    const clients = new Set<ConnectedClient>();
    for (const [sid, servers] of Object.entries(this.activeSessions)) {
      if (servers[serverUuid]) {
        clients.add(servers[serverUuid]);
        delete servers[serverUuid];
        this.sessionToServers[sid]?.delete(serverUuid);
      }
    }
    if (this.idleSessions[serverUuid]) {
      clients.add(this.idleSessions[serverUuid]);
      delete this.idleSessions[serverUuid];
    }
    this.idleSessionGenerations[serverUuid] =
      (this.idleSessionGenerations[serverUuid] ?? 0) + 1;
    this.creatingIdleSessions.delete(serverUuid);
    return clients;
  }

  /**
   * Count all connections (idle + active + pending) for a specific server UUID
   */
  private countConnectionsForServer(serverUuid: string): number {
    return (
      Array.from(this.physicalClients().values()).filter(
        (uuid) => uuid === serverUuid,
      ).length + (this.pendingConnections[serverUuid] ?? 0)
    );
  }

  /**
   * Check if we can create another connection for a specific server
   */
  private canCreateConnectionForServer(serverUuid: string): boolean {
    const count = this.countConnectionsForServer(serverUuid);
    if (count >= this.maxConnectionsPerServer) {
      logger.warn(
        `Per-server connection limit reached for ${serverUuid}: ${count}/${this.maxConnectionsPerServer}`,
      );
      return false;
    }
    return true;
  }

  /**
   * Find the oldest active connection for a server UUID (for reuse when at cap)
   */
  private findOldestActiveConnectionForServer(
    serverUuid: string,
  ): ConnectedClient | undefined {
    let oldestSessionId: string | undefined;
    let oldestTimestamp = Infinity;

    for (const [sessionId, sessionServers] of Object.entries(
      this.activeSessions,
    )) {
      if (sessionServers[serverUuid]) {
        const timestamp = this.sessionTimestamps[sessionId] || Infinity;
        if (timestamp < oldestTimestamp) {
          oldestTimestamp = timestamp;
          oldestSessionId = sessionId;
        }
      }
    }

    if (oldestSessionId) {
      return this.activeSessions[oldestSessionId]?.[serverUuid];
    }
    return undefined;
  }

  /**
   * Get or create a session for a specific MCP server
   */
  async getSession(
    sessionId: string,
    serverUuid: string,
    params: ServerParameters,
    namespaceUuid?: string,
  ): Promise<ConnectedClient | undefined> {
    if (this.cleanupAllPromise) return undefined;

    // Update server params cache
    this.serverParamsCache[serverUuid] = params;

    // Check if we already have an active session for this sessionId and server
    if (this.activeSessions[sessionId]?.[serverUuid]) {
      // Touch timestamp on every access so SESSION_LIFETIME acts as idle timeout, not hard TTL
      this.sessionTimestamps[sessionId] = Date.now();
      return this.activeSessions[sessionId][serverUuid];
    }

    // Initialize session if it doesn't exist
    if (!this.activeSessions[sessionId]) {
      this.activeSessions[sessionId] = {};
      this.sessionToServers[sessionId] = new Set();
      this.sessionTimestamps[sessionId] = Date.now();
      // Record the namespace so capacity eviction can honor each namespace's
      // floor. Only stored when known; a session created without a namespace is
      // simply not counted toward any floor.
      if (namespaceUuid) {
        this.sessionToNamespace[sessionId] = namespaceUuid;
      }
    }

    // Check if we have an idle session for this server that we can convert
    const idleClient = this.idleSessions[serverUuid];
    if (idleClient) {
      // Convert idle session to active session
      delete this.idleSessions[serverUuid];
      this.activeSessions[sessionId][serverUuid] = idleClient;
      this.sessionToServers[sessionId].add(serverUuid);

      logger.info(
        `Converted idle session to active for server ${serverUuid}, session ${sessionId}`,
      );

      // Create a new idle session to replace the one we just used (ASYNC - NON-BLOCKING)
      this.createIdleSessionAsync(serverUuid, params, namespaceUuid);

      return idleClient;
    }

    // At either physical cap, borrow a usable client rather than evicting
    // another server to create an extra connection to this same backend.
    const perServerCapacity = this.canCreateConnectionForServer(serverUuid);
    if (!perServerCapacity || !this.canCreateConnection()) {
      const reusable = this.findOldestActiveConnectionForServer(serverUuid);
      if (reusable) {
        logger.info(
          `Reusing existing connection for server ${serverUuid} (physical connection cap reached)`,
        );
        this.activeSessions[sessionId][serverUuid] = reusable;
        this.sessionToServers[sessionId].add(serverUuid);
        return reusable;
      }
      // The cap can be occupied entirely by connects or retiring clients.
      // Neither is lendable, and falling through here would bypass that cap.
      if (!perServerCapacity) return undefined;
    }

    // The session map's identity also identifies this public-session lifetime.
    // DELETE can detach it while a connection is being established, and even
    // a new session with the same id must not inherit that orphaned result.
    // A generation bump means the server was updated, deleted or reset in the
    // meantime, except the resets this connect's own crashed attempts caused.
    const sessionServers = this.activeSessions[sessionId];
    const generation = this.idleSessionGenerations[serverUuid] ?? 0;
    const ownCrashResets: OwnCrashResets = { count: 0 };
    const newClient = await this.createNewConnection(
      params,
      namespaceUuid,
      ownCrashResets,
    );
    if (!newClient) {
      return undefined;
    }

    if (
      this.cleanupAllPromise ||
      this.activeSessions[sessionId] !== sessionServers ||
      (this.idleSessionGenerations[serverUuid] ?? 0) - ownCrashResets.count !==
        generation
    ) {
      try {
        await this.retireClient(serverUuid, newClient);
      } catch (error) {
        logger.error(
          `Error cleaning up released or invalidated connection ${sessionId}/${serverUuid}:`,
          error,
        );
      }
      return undefined;
    }

    // Re-check after the async gap: a concurrent getSession() call for the same
    // (sessionId, serverUuid) pair may have stored a connection while we were awaiting
    // createNewConnection(). If so, discard ours to avoid leaking the spawned process.
    if (this.activeSessions[sessionId]?.[serverUuid]) {
      this.retireClient(serverUuid, newClient).catch((error) => {
        logger.error(
          `Error cleaning up duplicate connection for server ${params.uuid}:`,
          error,
        );
      });
      return this.activeSessions[sessionId][serverUuid];
    }

    this.activeSessions[sessionId][serverUuid] = newClient;
    this.sessionToServers[sessionId].add(serverUuid);

    logger.info(
      `Created new active session for server ${serverUuid}, session ${sessionId}`,
    );

    // Also create an idle session for future use (ASYNC - NON-BLOCKING)
    this.createIdleSessionAsync(serverUuid, params, namespaceUuid);

    return newClient;
  }

  /**
   * Create a new connection for a server
   */
  private async createNewConnection(
    params: ServerParameters,
    namespaceUuid?: string,
    ownCrashResets?: OwnCrashResets,
  ): Promise<ConnectedClient | undefined> {
    if (this.cleanupAllPromise) return undefined;
    // Check connection limit before attempting to create. At the cap,
    // evict the least-valuable slot (oldest idle, else oldest active) and
    // retry instead of hard-refusing — a hard refuse permanently locks out
    // a backend that needs to reconnect after a restart and deadlocks the
    // pool until a manual `docker restart metamcp`. See evictOneForCapacity.
    if (!this.canCreateConnection()) {
      const freed = await this.evictOneForCapacity(params.uuid);
      if (!freed || !this.canCreateConnection()) {
        // The refusal is logged here, after eviction has failed (or a
        // concurrent creator took the freed slot), and not inside
        // canCreateConnection: logging there ran BEFORE eviction, so a
        // connection that eviction then admitted still read as "Refusing to
        // create new connection". The text is unchanged because operators
        // and the pool soak check grep for it.
        logger.warn(
          `Connection limit reached: ${this.getTotalConnectionCount()}/${this.maxTotalConnections}. Refusing to create new connection.`,
        );
        logger.warn(
          `Skipping connection for server ${params.name} (${params.uuid}) - connection limit reached`,
        );
        return undefined;
      }
    }

    // Eviction yields. Recheck both caps and terminal shutdown before making
    // one synchronous reservation; all active and idle creators use this gate.
    if (
      this.cleanupAllPromise ||
      !this.canCreateConnectionForServer(params.uuid)
    ) {
      return undefined;
    }
    const reservation: ConnectReservation = {
      serverUuid: params.uuid,
      held: true,
    };
    this.pendingConnections[params.uuid] =
      (this.pendingConnections[params.uuid] ?? 0) + 1;

    const attempt = this.openReservedConnection(
      params,
      reservation,
      namespaceUuid,
      ownCrashResets,
    );
    this.connectionAttempts.set(attempt, reservation);
    const finished = () => this.connectionAttempts.delete(attempt);
    attempt.then(finished, finished);
    return attempt;
  }

  private async openReservedConnection(
    params: ServerParameters,
    reservation: ConnectReservation,
    namespaceUuid?: string,
    ownCrashResets?: OwnCrashResets,
  ): Promise<ConnectedClient | undefined> {
    try {
      logger.info(
        `Creating new connection for server ${params.name} (${params.uuid}) with namespace: ${namespaceUuid || "none"}`,
      );

      // A crash reported while connecting is one of this connect's own failed
      // attempts: each failed attempt closes its transport before the retry,
      // and a closed transport reports no crash. Its reset is credited to
      // ownCrashResets. Later crashes are the returned client's.
      let connecting = true;
      // The reason of this connect's most recent failed attempt, reported by
      // the connect loop (onConnectAttemptFailed). The loop swallows its
      // errors and resolves undefined, so this hook is the only way the reason
      // reaches the pool.
      let lastAttemptReason: string | undefined;
      const connectedClient = await connectMetaMcpClient(
        params,
        (exitCode, signal) => {
          logger.info(
            `Crash handler callback called for server ${params.name} (${params.uuid}) with namespace: ${namespaceUuid || "none"}`,
          );
          const ownReset = connecting ? ownCrashResets : undefined;

          // Handle process crash - always set up crash handler
          if (namespaceUuid) {
            // If we have a namespace context, use it
            this.handleServerCrash(
              params.uuid,
              namespaceUuid,
              exitCode,
              signal,
              ownReset,
            ).catch((error) => {
              logger.error(
                `Error handling server crash for ${params.uuid} in ${namespaceUuid}:`,
                describeDbError(error),
              );
            });
          } else {
            // If no namespace context, still track the crash globally
            this.handleServerCrashWithoutNamespace(
              params.uuid,
              exitCode,
              signal,
              ownReset,
            ).catch((error) => {
              logger.error(
                `Error handling server crash for ${params.uuid} (no namespace):`,
                describeDbError(error),
              );
            });
          }
        },
        (reason, dropError) => {
          // HTTP/SSE parity with STDIO's `onProcessCrash`. Watchtower
          // restarts of the backend container leave our pooled
          // ConnectedClient with a dead socket; this callback fires
          // when the SDK Transport reports the drop (`onclose` or
          // `onerror`). We schedule the same cascade invalidation
          // PR #16 wired for the request-path recovery — fan out
          // `list_changed` (PR #19) and drop every pool slot for this
          // serverUuid so the next getSession spawns a fresh
          // connection. The async wrapper avoids blocking the SDK's
          // notification dispatcher on cleanup latency.
          this.handleTransportDrop(params.uuid, reason, dropError).catch(
            (error) => {
              logger.error(
                `Error handling transport drop for ${params.uuid}:`,
                error,
              );
            },
          );
        },
        {
          // A connect the backend rejected with HTTP 401 or 403: remember it
          // for the admin health view (see backendAuthRejections).
          onBackendAuthRejected: (info) =>
            this.noteBackendAuthRejection(params.uuid, info),
          onConnectAttemptFailed: ({ reason }) => {
            lastAttemptReason = reason;
          },
        },
      );
      connecting = false;
      if (!connectedClient) {
        // connectMetaMcpClient swallows its own errors and resolves
        // undefined, so this is the single chokepoint where every
        // failed connect attempt (cold start, sweep-triggered rebuild,
        // half-open probe) lands. Stamp it for /health/upstream.
        this.lastConnectFailureAt[params.uuid] = Date.now();
        // Scrubbed here, at the one place the reason is kept, whatever the
        // caller of the hook passed (see connect-failure-reason.ts).
        this.lastConnectFailureReason[params.uuid] = scrubConnectFailureReason(
          lastAttemptReason ?? NO_CONNECT_REASON,
        );
        return undefined;
      }

      // Convert the attempt reservation to a live-client reservation before
      // returning to the caller. Its publication happens in a later microtask.
      this.liveClients.set(connectedClient, params.uuid);
      this.releaseConnectionReservation(reservation);
      // Also the late-connect path for a connect shutdown stopped waiting
      // for: its client is closed here, never returned for publication.
      if (this.cleanupAllPromise) {
        try {
          await this.retireClient(params.uuid, connectedClient);
        } catch (error) {
          logger.error(
            `Error closing late connection for ${params.uuid} during shutdown:`,
            error,
          );
        }
        return undefined;
      }

      // Mark this serverUuid as having a recent successful connection.
      // Used by the recovery-reset threshold: if the next failure-then-
      // success cycle lands within the threshold, we'll clear the
      // circuit breaker accumulation.
      this.markServerSuccess(params.uuid);

      return connectedClient;
    } finally {
      this.releaseConnectionReservation(reservation);
    }
  }

  private noteBackendAuthRejection(
    serverUuid: string,
    info: { status: 401 | 403 },
  ): void {
    this.backendAuthRejections[serverUuid] = {
      at: Date.now(),
      status: info.status,
    };
  }

  private releaseConnectionReservation(reservation: ConnectReservation): void {
    if (!reservation.held) return;
    reservation.held = false;
    const { serverUuid } = reservation;
    this.pendingConnections[serverUuid]--;
    if (!this.pendingConnections[serverUuid])
      delete this.pendingConnections[serverUuid];
  }

  /**
   * Record that a server connection successfully established. Used
   * by the recovery-reset path: a drop followed by a quick success
   * means watchtower / network bounce, not real failure.
   */
  private markServerSuccess(serverUuid: string): void {
    this.serverLastSuccessAt[serverUuid] = Date.now();
    delete this.lastConnectFailureAt[serverUuid];
    delete this.lastConnectFailureReason[serverUuid];
    delete this.backendAuthRejections[serverUuid];
    serverErrorTracker.markSuccess(serverUuid);
    // A session whose tools/list left this server out is owed a
    // list_changed once it answers again: probe it now rather than on the
    // watch's backoff. A no-op when nobody is owed.
    toolsListRenotifyWatch.notifyConnected(serverUuid);
  }

  /**
   * Handle an HTTP/SSE transport drop callback. Mirrors the recovery
   * path used by `metamcp-proxy.ts`'s on-request recovery: cascade
   * invalidate every pool slot for the affected serverUuid (which
   * also fires `listChangedSubscribers` from PR #19) and, if we had
   * a recent success, reset the error tracker so a transient bounce
   * doesn't accumulate the circuit breaker count.
   */
  private async handleTransportDrop(
    serverUuid: string,
    reason: "close" | "error",
    error?: Error,
  ): Promise<void> {
    logger.warn(
      `Transport drop for server ${serverUuid}: reason=${reason}`,
      error,
    );

    // Recovery-reset: if the most recent success was within the
    // threshold, this is a transient bounce — clear the accumulated
    // crash attempts so the sticky circuit breaker can't refuse
    // future reconnects after a few bounces in a row. If the gap
    // exceeds the threshold (sustained failure), preserve the count.
    const lastSuccess = this.serverLastSuccessAt[serverUuid];
    if (
      lastSuccess !== undefined &&
      Date.now() - lastSuccess <= this.recoveryResetThresholdMs
    ) {
      logger.info(
        `Resetting error tracker attempts for ${serverUuid} (transient drop within ${this.recoveryResetThresholdMs}ms of last success)`,
      );
      serverErrorTracker.resetServerAttempts(serverUuid);
    }

    // Cascade invalidate across every session's slot for this
    // serverUuid. The `<transport-drop>` sentinel session-id is for
    // log readability — invalidateServerConnection iterates ALL
    // sessions, the parameter is only used in the log line.
    await this.invalidateServerConnection("<transport-drop>", serverUuid);
  }

  /**
   * Create an idle session for a server (blocking version for initial setup)
   */
  private async createIdleSession(
    serverUuid: string,
    params: ServerParameters,
    namespaceUuid?: string,
  ): Promise<void> {
    // Don't create if we already have an idle session or are already creating one.
    // Both checks are synchronous (before any await) so they act as a pre-await
    // mutex, matching the pattern used by createIdleSessionAsync.
    if (
      this.cleanupAllPromise ||
      this.idleSessions[serverUuid] ||
      this.creatingIdleSessions.has(serverUuid)
    ) {
      return;
    }

    // Don't create if at per-server cap (#260) — happens before the
    // generation-tracking guard from #273 to short-circuit cap-blocked
    // calls without entering the concurrency-protected critical section.
    if (!this.canCreateConnectionForServer(serverUuid)) {
      return;
    }

    this.creatingIdleSessions.add(serverUuid);
    const generation = this.idleSessionGenerations[serverUuid] ?? 0;

    try {
      const newClient = await this.createNewConnection(params, namespaceUuid);
      if (newClient) {
        const currentGeneration = this.idleSessionGenerations[serverUuid] ?? 0;
        if (
          !this.idleSessions[serverUuid] &&
          currentGeneration === generation
        ) {
          this.idleSessions[serverUuid] = newClient;
          logger.info(`Created idle session for server ${serverUuid}`);
        } else {
          // Either a concurrent call already stored an idle session, or
          // invalidateIdleSession() bumped the generation while we were awaiting,
          // meaning our result is stale. Discard it.
          this.retireClient(serverUuid, newClient).catch((error) => {
            logger.error(
              `Error cleaning up duplicate idle session for ${serverUuid}:`,
              error,
            );
          });
        }
      }
    } finally {
      // Only release the guard if we're still the current creation for this
      // server. If the generation was bumped while we were awaiting (e.g. by
      // invalidateIdleSession), the guard now belongs to the newer creation
      // and must not be removed here.
      if ((this.idleSessionGenerations[serverUuid] ?? 0) === generation) {
        this.creatingIdleSessions.delete(serverUuid);
      }
    }
  }

  /**
   * Create an idle session for a server asynchronously (non-blocking)
   */
  private createIdleSessionAsync(
    serverUuid: string,
    params: ServerParameters,
    namespaceUuid?: string,
  ): void {
    // Don't create if we already have an idle session or are already creating one
    if (
      this.cleanupAllPromise ||
      this.idleSessions[serverUuid] ||
      this.creatingIdleSessions.has(serverUuid)
    ) {
      return;
    }

    // Check per-server cap before spawning a background idle
    if (!this.canCreateConnectionForServer(serverUuid)) {
      return;
    }

    // Mark that we're creating an idle session for this server
    this.creatingIdleSessions.add(serverUuid);
    const generation = this.idleSessionGenerations[serverUuid] ?? 0;

    // Create the session in the background (fire and forget)
    this.createNewConnection(params, namespaceUuid)
      .then((newClient) => {
        const currentGeneration = this.idleSessionGenerations[serverUuid] ?? 0;
        if (
          newClient &&
          !this.idleSessions[serverUuid] &&
          currentGeneration === generation
        ) {
          this.idleSessions[serverUuid] = newClient;
          logger.info(
            `Created background idle session for server [${params.name}] ${serverUuid}`,
          );
          if (namespaceUuid) {
            this.setBackgroundIdleSessionsByNamespace(
              namespaceUuid,
              new Map().set("status", "created"),
            );
          }
        } else if (newClient) {
          // Either we already have an idle session, or invalidateIdleSession()
          // bumped the generation while we were awaiting (stale result). Discard it.
          this.retireClient(serverUuid, newClient).catch((error) => {
            logger.error(
              `Error cleaning up extra idle session for ${serverUuid}:`,
              error,
            );
          });
        }
      })
      .catch((error) => {
        logger.error(
          `Error creating background idle session for ${serverUuid}:`,
          error,
        );
      })
      .finally(() => {
        // Only release the guard if we're still the current creation for this
        // server. If the generation was bumped while we were awaiting (e.g. by
        // invalidateIdleSession), the guard now belongs to the newer creation
        // and must not be removed here.
        if ((this.idleSessionGenerations[serverUuid] ?? 0) === generation) {
          this.creatingIdleSessions.delete(serverUuid);
        }
      });
  }

  /**
   * Ensure idle sessions exist for all servers
   */
  async ensureIdleSessions(
    serverParams: Record<string, ServerParameters>,
    namespaceUuid?: string,
  ): Promise<void> {
    const promises = Object.entries(serverParams).map(
      async ([uuid, params]) => {
        if (!this.idleSessions[uuid]) {
          await this.createIdleSession(uuid, params, namespaceUuid);
        }
      },
    );

    await Promise.allSettled(promises);
  }

  /**
   * Cleanup a session by sessionId.
   * Recycles healthy connections back to the idle pool instead of destroying them.
   */
  async cleanupSession(sessionId: string): Promise<void> {
    const activeSession = this.activeSessions[sessionId];
    if (!activeSession) {
      return;
    }

    // Detach the public session synchronously, before any client cleanup can
    // yield. The per-server cap may assign the same ConnectedClient to more
    // than one public session, so this map is an ownership graph rather than
    // a one-session/one-client relationship. Detaching first makes concurrent
    // DELETEs observe a single, current set of remaining owners and also makes
    // a repeated DELETE a no-op while teardown is still in progress.
    delete this.activeSessions[sessionId];
    delete this.sessionTimestamps[sessionId];
    delete this.sessionToServers[sessionId];
    delete this.sessionToNamespace[sessionId];

    let recycled = 0;
    let destroyed = 0;
    let borrowed = 0;
    const cleanupPromises: Promise<void>[] = [];

    // Decide ownership for every connection without awaiting. This prevents
    // two concurrent cleanups from both deciding that they own the last
    // reference after one of them pauses on an earlier, slow teardown.
    for (const [serverUuid, client] of Object.entries(activeSession)) {
      const stillActive = this.hasActiveOwner(serverUuid, client);

      if (stillActive) {
        // Repair a legacy duplicate idle alias if one exists. A client that is
        // still active must not be handed to a third session as idle.
        if (this.idleSessions[serverUuid] === client) {
          delete this.idleSessions[serverUuid];
        }
        borrowed++;
      } else if (!this.idleSessions[serverUuid]) {
        // No idle session for this server — recycle the connection
        this.idleSessions[serverUuid] = client;
        recycled++;
        logger.info(
          `Recycled active connection for server ${serverUuid} to idle pool (session ${sessionId})`,
        );
      } else if (this.idleSessions[serverUuid] !== client) {
        // Already have an idle session — destroy the extra
        cleanupPromises.push(
          (async () => {
            try {
              await this.retireClient(serverUuid, client);
            } catch (error) {
              logger.error(
                `Error cleaning up extra connection for server ${serverUuid}:`,
                error,
              );
            }
          })(),
        );
        destroyed++;
      } else {
        // A previous owner already retained this exact client as idle.
        recycled++;
      }
    }

    await Promise.allSettled(cleanupPromises);

    logger.info(
      `Cleaned up session ${sessionId} (borrowed: ${borrowed}, recycled: ${recycled}, destroyed: ${destroyed})`,
    );
  }

  /**
   * Cleanup all sessions
   */
  cleanupAll(): Promise<void> {
    if (!this.cleanupAllPromise) {
      // Publish the drain before invoking any cleanup callbacks, including
      // synchronous ones, so re-entrant/concurrent shutdown settles once.
      this.cleanupAllPromise = Promise.resolve().then(() => this.drainAll());
    }
    return this.cleanupAllPromise;
  }

  private async drainAll(): Promise<void> {
    // Stop maintenance first. Already-started connects/closes are drained
    // below, and terminal admission prevents callbacks from replacing them.
    if (this.cleanupTimer) clearInterval(this.cleanupTimer);
    if (this.healthCheckTimer) clearInterval(this.healthCheckTimer);
    if (this.toolsSweepTimer) clearInterval(this.toolsSweepTimer);
    this.cleanupTimer = null;
    this.healthCheckTimer = null;
    this.toolsSweepTimer = null;
    // Retire pending creations before any teardown await. Otherwise a late
    // idle result can be stored after the idle snapshot and then lost when
    // maps are cleared, with its transport never closed.
    for (const uuid of new Set([
      ...Object.keys(this.idleSessionGenerations),
      ...this.creatingIdleSessions,
    ])) {
      this.idleSessionGenerations[uuid] =
        (this.idleSessionGenerations[uuid] ?? 0) + 1;
    }
    this.creatingIdleSessions.clear();

    // A connect may complete after shutdown started. It closes its result
    // before settling, so process exit cannot interrupt that late teardown.
    // Start the bounded wait first but await it last: one connect can stay
    // pending indefinitely, and established clients queued behind it were
    // left open when the process exited.
    const connectsSettled = this.waitForPendingConnects();

    // Cleanup all active sessions
    const activeSessionIds = Object.keys(this.activeSessions);
    await Promise.allSettled(
      activeSessionIds.map((sessionId) => this.cleanupSession(sessionId)),
    );

    // Include detached teardowns and unpublished/failed clients, not just
    // idle slots. A DELETE already in progress may have removed its entire
    // session before shutdown took its snapshot. Closed clients stay in the
    // maps until state is cleared below, so `swept` limits each client to
    // one sweep. The second sweep then reaches only late connects that
    // landed after the first: it joins a close still running and retries
    // one that failed, as shutdown did when it awaited connects first.
    const swept = new Set<ConnectedClient>();
    const sweepPhysicalClients = () =>
      Promise.allSettled(
        Array.from(this.physicalClients())
          .filter(([client]) => !swept.has(client))
          .map(async ([client, uuid]) => {
            swept.add(client);
            try {
              await this.retireClient(uuid, client);
            } catch (error) {
              logger.error(
                `Error cleaning up idle session ${uuid} during shutdown:`,
                error,
              );
            }
          }),
      );
    await sweepPhysicalClients();
    await connectsSettled;
    await sweepPhysicalClients();

    // Clear all state
    this.idleSessions = {};
    this.activeSessions = {};
    this.sessionToServers = {};
    this.sessionToNamespace = {};
    this.sessionTimestamps = {};
    this.serverParamsCache = {};

    if (this.liveClients.size) {
      logger.error(
        `MCP server pool shutdown has ${this.liveClients.size} unclosed connections`,
      );
    } else {
      logger.info("Cleaned up all MCP server pool sessions");
    }
  }

  /**
   * Wait up to SHUTDOWN_PENDING_CONNECT_WAIT_MS for the connects in flight
   * when shutdown began (terminal admission starts no new ones). A connect
   * still pending at the deadline is abandoned: its reservation is released,
   * because the terminal pool admits nothing and would otherwise keep
   * reporting capacity held by a connect shutdown no longer waits for.
   */
  private async waitForPendingConnects(): Promise<void> {
    if (!this.connectionAttempts.size) return;
    let deadline: NodeJS.Timeout | undefined;
    const timedOut = await Promise.race([
      Promise.allSettled(Array.from(this.connectionAttempts.keys())).then(
        () => false,
      ),
      new Promise<boolean>((resolve) => {
        deadline = setTimeout(
          () => resolve(true),
          SHUTDOWN_PENDING_CONNECT_WAIT_MS,
        );
      }),
    ]);
    clearTimeout(deadline);
    const abandoned = Array.from(this.connectionAttempts.values());
    if (!timedOut || !abandoned.length) return;
    for (const reservation of abandoned) {
      this.releaseConnectionReservation(reservation);
    }
    const servers = new Set(abandoned.map(({ serverUuid }) => serverUuid));
    logger.warn(
      `MCP server pool shutdown stopped waiting after ${SHUTDOWN_PENDING_CONNECT_WAIT_MS}ms for ${abandoned.length} pending connect(s) (${Array.from(servers).join(", ")}); each closes its client if it completes later`,
    );
  }

  /**
   * Get pool status for monitoring
   */
  getPoolStatus(): McpServerPoolStatus {
    const activeClients = new Set(
      Object.values(this.activeSessions).flatMap((servers) =>
        Object.values(servers),
      ),
    );
    const idleClients = new Set(
      Object.values(this.idleSessions).filter(
        (client) => !activeClients.has(client),
      ),
    );
    const idle = idleClients.size;
    const active = activeClients.size;

    // Calculate per-server breakdown
    const perServerCounts: Record<string, number> = {};
    for (const serverUuid of new Set([
      ...Object.keys(this.serverParamsCache),
      ...this.physicalClients().values(),
      ...Object.keys(this.pendingConnections),
    ])) {
      // /health/upstream uses this count to decide whether a failed backend
      // has any route left. A failed close must reserve resources without
      // masquerading as such a route; global pending still accounts for it.
      const retiring = Array.from(this.retiringClients.values()).filter(
        (uuid) => uuid === serverUuid,
      ).length;
      perServerCounts[serverUuid] =
        this.countConnectionsForServer(serverUuid) - retiring;
    }

    return {
      idle,
      active,
      pending: this.getTotalConnectionCount() - idle - active,
      activeSessionIds: Object.keys(this.activeSessions),
      idleServerUuids: Object.keys(this.idleSessions),
      perServerCounts,
      maxConnectionsPerServer: this.maxConnectionsPerServer,
      lastConnectFailureAt: { ...this.lastConnectFailureAt },
      lastConnectSuccessAt: { ...this.serverLastSuccessAt },
      backendAuthRejections: { ...this.backendAuthRejections },
      pingFailures: { ...this.activePingFailures },
    };
  }

  /**
   * Servers whose MOST RECENT connect failed: the failure time (ms) and a
   * short scrubbed reason, for the servers page's "last connect failed"
   * indicator. Cleared by the next successful connect and by a gateway
   * restart. An indicator only: it never changes a server's Error Status,
   * routing or availability. Copies, not live records.
   */
  getLastConnectFailures(): Record<string, { at: number; reason: string }> {
    const failures: Record<string, { at: number; reason: string }> = {};
    for (const [serverUuid, at] of Object.entries(this.lastConnectFailureAt)) {
      failures[serverUuid] = {
        at,
        reason: this.lastConnectFailureReason[serverUuid] ?? NO_CONNECT_REASON,
      };
    }
    return failures;
  }

  /**
   * Read-only view of the pool's EFFECTIVE connection caps, for
   * /health/upstream. Returns exactly what this running pool enforces —
   * the single source of truth — so the health endpoint never re-parses env
   * with its own (possibly divergent) defaults. Note: the singleton is
   * constructed via getInstance(), which currently passes hardcoded caps and
   * bypasses the constructor's env-parse; this getter faithfully reports the
   * value in effect regardless of how it was set.
   */
  getPoolConfig(): {
    maxConnectionsPerServer: number;
    maxTotalConnections: number;
  } {
    return {
      maxConnectionsPerServer: this.maxConnectionsPerServer,
      maxTotalConnections: this.maxTotalConnections,
    };
  }

  /**
   * Get total connection count (idle + active + pending)
   */
  private getTotalConnectionCount(): number {
    return (
      this.physicalClients().size +
      Object.values(this.pendingConnections).reduce(
        (sum, count) => sum + count,
        0,
      )
    );
  }

  /**
   * Check if we can create a new connection (respects maxTotalConnections limit).
   *
   * Pure predicate, no logging: its only caller (createNewConnection) tries
   * evictOneForCapacity when this is false, so a false result is not yet a
   * refusal. createNewConnection logs the refusal if eviction fails.
   *
   * The negated `>=` is deliberate, not `total < max`: the cap comes from
   * parseInt(MAX_TOTAL_CONNECTIONS), so a malformed value is NaN, and every
   * comparison with NaN is false. This form keeps the pre-existing answer
   * for NaN (true, the pool is uncapped). `total < max` would answer false,
   * and every new connection would destroy a live one through
   * evictOneForCapacity and then be refused anyway.
   */
  private canCreateConnection(): boolean {
    return !(this.getTotalConnectionCount() >= this.maxTotalConnections);
  }

  /**
   * Free ONE pool slot when at the global cap, so a server that needs a
   * fresh connection is never permanently locked out.
   *
   * Why this exists: `maxTotalConnections` was a HARD refuse. Under
   * persistent sessions (`sessionLifetime === null`) `cleanupExpiredSessions`
   * no-ops, so active sessions that clients never close keep their
   * connections until `getTotalConnectionCount` hits the cap. Once full,
   * `canCreateConnection` refused EVERY new connection, including the
   * recreation a backend needs after its container restarts (Watchtower).
   * The pool then deadlocked until a manual `docker restart metamcp`
   * (observed against a live deployment: a backend stayed wedged on
   * "connection limit reached" for minutes after a redeploy).
   *
   * The idle pool is NOT what fills up: `idleSessions` holds at most one
   * connection per server (every writer checks for an existing entry, and
   * `cleanupSession` destroys a recycled connection when its server already
   * has an idle one). The accumulation is active sessions that never close.
   *
   * Eviction reclaims capacity by DESTROYING (not recycling) the
   * least-valuable slot: an idle session first (no upstream client depends
   * on it, and there is at most one per server), else the oldest-touched
   * active connection. Returns true if a slot was freed. Note: we destroy
   * directly here; `cleanupSession` would recycle the connection back to
   * idle and free nothing.
   */
  private async evictOneForCapacity(forServerUuid: string): Promise<boolean> {
    // A prior failed close still consumes physical capacity. Retry those
    // reservations before taking a connection from another live owner.
    if (this.retiringClients.size) {
      const before = this.getTotalConnectionCount();
      await this.retryRetiredClients();
      if (this.getTotalConnectionCount() < before) return true;
    }
    // 1. Prefer an idle session. Avoid evicting the server we're about to
    //    (re)connect; fall back to any idle slot if it's the only one.
    const idleUuids = Object.keys(this.idleSessions);
    const idleTarget =
      idleUuids.find((uuid) => uuid !== forServerUuid) ?? idleUuids[0];
    if (idleTarget) {
      const client = this.idleSessions[idleTarget];
      // Detach synchronously so nobody can adopt a closing client. Its
      // physical reservation remains until cleanup succeeds.
      delete this.idleSessions[idleTarget];
      if (client && this.hasActiveOwner(idleTarget, client)) {
        // Repair a legacy idle alias, but removing an alias does not free a
        // physical reservation, so it cannot claim a successful eviction.
        logger.warn(
          `Pool at cap (${this.maxTotalConnections}); removed shared idle alias for ${idleTarget} to admit ${forServerUuid}`,
        );
        return false;
      } else {
        logger.warn(
          `Pool at cap (${this.maxTotalConnections}); destroying idle session for ${idleTarget} to admit ${forServerUuid}`,
        );
        try {
          if (client) await this.retireClient(idleTarget, client);
        } catch (error) {
          logger.error(
            `Error destroying idle session ${idleTarget} during capacity eviction:`,
            error,
          );
        }
        return !client || !this.liveClients.has(client);
      }
    }

    // 2. No idle slots — every slot is an in-use active connection. Destroy
    //    the oldest-touched active connection for some OTHER server (LRU by
    //    session timestamp), but PREFER a victim from a namespace that is above
    //    its floor so a bursting namespace cannot evict another namespace down
    //    to zero. Fall back to an at-floor victim only when no over-floor one
    //    exists, so the floor never turns a full pool into a hard refusal (the
    //    deadlock this eviction exists to prevent).
    const perNamespace = this.activeConnectionsPerNamespace();
    const victim =
      this.findOldestActiveVictim(forServerUuid, true, perNamespace) ??
      this.findOldestActiveVictim(forServerUuid, false, perNamespace);
    if (victim) {
      const client = this.activeSessions[victim.sid]?.[victim.uuid];
      if (client) {
        delete this.activeSessions[victim.sid][victim.uuid];
        this.sessionToServers[victim.sid]?.delete(victim.uuid);
        logger.warn(
          `Pool at cap (${this.maxTotalConnections}) with no idle slots; ` +
            `destroying oldest active connection ${victim.sid}/${victim.uuid} to admit ${forServerUuid}`,
        );
        try {
          await this.retireClient(victim.uuid, client);
        } catch (error) {
          logger.error(
            `Error destroying active connection ${victim.sid}/${victim.uuid} during capacity eviction:`,
            error,
          );
        }
        return !this.liveClients.has(client);
      }
    }

    return false;
  }

  /**
   * Count active backend connections per namespace, for capacity-eviction floor
   * decisions. Every connection under a session belongs to that session's
   * namespace; a session with no recorded namespace contributes to no
   * namespace's count (and so is never floor-protected).
   */
  private activeConnectionsPerNamespace(): Record<string, number> {
    const clients: Record<string, Set<ConnectedClient>> = {};
    for (const [sid, servers] of Object.entries(this.activeSessions)) {
      const ns = this.sessionToNamespace[sid];
      if (!ns) continue;
      clients[ns] ??= new Set();
      for (const client of Object.values(servers)) clients[ns].add(client);
    }
    return Object.fromEntries(
      Object.entries(clients).map(([ns, set]) => [ns, set.size]),
    );
  }

  /**
   * Oldest-touched active connection eligible for eviction (LRU by session
   * timestamp), for a server other than the one being admitted.
   *
   * When `respectFloor` is true, a connection whose namespace is at or below
   * `minConnectionsPerNamespace` is skipped, so a bursting namespace cannot
   * evict another namespace below its guaranteed floor. The caller retries with
   * `respectFloor` false when the floor pass finds nothing, so once every
   * namespace is already at its floor availability wins over the floor rather
   * than deadlocking the pool.
   */
  private findOldestActiveVictim(
    forServerUuid: string,
    respectFloor: boolean,
    perNamespace: Record<string, number>,
  ): { sid: string; uuid: string } | undefined {
    const owners = new Map<ConnectedClient, number>();
    for (const servers of Object.values(this.activeSessions)) {
      for (const client of Object.values(servers)) {
        owners.set(client, (owners.get(client) ?? 0) + 1);
      }
    }
    let oldestSid: string | undefined;
    let oldestUuid: string | undefined;
    let oldestTs = Infinity;
    for (const [sid, servers] of Object.entries(this.activeSessions)) {
      const ts = this.sessionTimestamps[sid] ?? Infinity;
      if (ts >= oldestTs) continue;
      if (respectFloor) {
        const ns = this.sessionToNamespace[sid];
        if (
          ns !== undefined &&
          (perNamespace[ns] ?? 0) <= this.minConnectionsPerNamespace
        ) {
          continue;
        }
      }
      for (const uuid of Object.keys(servers)) {
        if (uuid === forServerUuid) continue;
        // Removing one borrower frees no transport; closing it would break
        // all surviving borrowers. Only an exclusive owner can be evicted.
        if ((owners.get(servers[uuid]) ?? 0) > 1) continue;
        oldestTs = ts;
        oldestSid = sid;
        oldestUuid = uuid;
        break;
      }
    }
    if (oldestSid && oldestUuid) {
      return { sid: oldestSid, uuid: oldestUuid };
    }
    return undefined;
  }

  /**
   * Get active session connections for a specific session (for debugging/monitoring)
   */
  getSessionConnections(
    sessionId: string,
  ): Record<string, ConnectedClient> | undefined {
    return this.activeSessions[sessionId];
  }

  /**
   * Get all active session IDs (for debugging/monitoring)
   */
  getActiveSessionIds(): string[] {
    return Object.keys(this.activeSessions);
  }

  /**
   * Get background idle sessions by namespace
   */
  getBackgroundIdleSessionsByNamespace(): Map<string, any> {
    return this.backgroundIdleSessionsByNamespace;
  }

  /**
   * Set background idle sessions by namespace
   */
  setBackgroundIdleSessionsByNamespace(
    namespaceUuid: string,
    options: any,
  ): void {
    this.backgroundIdleSessionsByNamespace.set(namespaceUuid, options);
  }

  /**
   * Invalidate and refresh idle session for a specific server
   * This should be called when a server's parameters (command, args, etc.) change
   */
  async invalidateIdleSession(
    serverUuid: string,
    params: ServerParameters,
    namespaceUuid?: string,
  ): Promise<void> {
    logger.info(`Invalidating idle session for server ${serverUuid}`);

    // Update server params cache
    this.serverParamsCache[serverUuid] = params;

    // Retire pending creations before teardown yields. A completed stale
    // creation must not publish an old-parameter client during invalidation.
    this.idleSessionGenerations[serverUuid] =
      (this.idleSessionGenerations[serverUuid] ?? 0) + 1;
    this.creatingIdleSessions.delete(serverUuid);

    // Cleanup existing idle session if it exists
    const existingIdleSession = this.idleSessions[serverUuid];
    delete this.idleSessions[serverUuid];
    if (
      existingIdleSession &&
      !this.hasActiveOwner(serverUuid, existingIdleSession)
    ) {
      try {
        await this.retireClient(serverUuid, existingIdleSession);
        logger.info(
          `Cleaned up existing idle session for server ${serverUuid}`,
        );
      } catch (error) {
        logger.error(
          `Error cleaning up existing idle session for server ${serverUuid}:`,
          error,
        );
      }
    }

    // Create a new idle session with updated parameters
    await this.createIdleSession(serverUuid, params, namespaceUuid);
  }

  /**
   * Invalidate and refresh idle sessions for multiple servers
   */
  async invalidateIdleSessions(
    serverParams: Record<string, ServerParameters>,
    namespaceUuid?: string,
  ): Promise<void> {
    const promises = Object.entries(serverParams).map(([serverUuid, params]) =>
      this.invalidateIdleSession(serverUuid, params, namespaceUuid),
    );

    await Promise.allSettled(promises);
  }

  /**
   * Clean up idle session for a specific server without creating a new one
   * This should be called when a server is being deleted
   */
  async cleanupIdleSession(serverUuid: string): Promise<void> {
    logger.info(`Cleaning up idle session for server ${serverUuid}`);

    // Bump rather than delete the generation entry. Deleting would reset the
    // effective value to 0 (via the ?? 0 default), which could spuriously match
    // an in-flight creation that also captured 0 before this cleanup ran,
    // allowing a stale subprocess to repopulate idleSessions after the server
    // was removed.
    this.idleSessionGenerations[serverUuid] =
      (this.idleSessionGenerations[serverUuid] ?? 0) + 1;
    this.creatingIdleSessions.delete(serverUuid);

    // Remove from server params cache
    delete this.serverParamsCache[serverUuid];

    // Detach before cleanup yields so getSession cannot adopt a closing
    // transport and this cleanup cannot erase a newer replacement slot.
    const existingIdleSession = this.idleSessions[serverUuid];
    delete this.idleSessions[serverUuid];
    if (
      existingIdleSession &&
      !this.hasActiveOwner(serverUuid, existingIdleSession)
    ) {
      try {
        await this.retireClient(serverUuid, existingIdleSession);
        logger.info(`Cleaned up idle session for server ${serverUuid}`);
      } catch (error) {
        logger.error(
          `Error cleaning up idle session for server ${serverUuid}:`,
          error,
        );
      }
    }
  }

  /**
   * Ensure idle session exists for a newly created server
   * This should be called when a new server is created
   */
  async ensureIdleSessionForNewServer(
    serverUuid: string,
    params: ServerParameters,
    namespaceUuid?: string,
  ): Promise<void> {
    logger.info(`Ensuring idle session exists for new server ${serverUuid}`);

    // Update server params cache
    this.serverParamsCache[serverUuid] = params;

    // Only create if we don't already have one
    if (
      !this.idleSessions[serverUuid] &&
      !this.creatingIdleSessions.has(serverUuid)
    ) {
      await this.createIdleSession(serverUuid, params, namespaceUuid);
    }
  }

  /**
   * True while `client` still holds a pool slot for `serverUuid`: an active
   * slot in any session, or the server's idle slot.
   *
   * A tools/call recovery asks this before invalidating. An invalidation
   * retires EVERY client of the server, so a caller whose client was already
   * retired by someone else's invalidation (another session, or a parallel
   * call in the same one) must not invalidate again: that second cascade would
   * retire the fresh connection the first one just built, and cut calls
   * already running on it. Such a caller only needs a new session.
   */
  isPooledClient(serverUuid: string, client: ConnectedClient): boolean {
    if (this.idleSessions[serverUuid] === client) return true;
    for (const servers of Object.values(this.activeSessions)) {
      if (servers[serverUuid] === client) return true;
    }
    return false;
  }

  /**
   * Whether `params`' backend lists its tools right now: the probe of the
   * tools/list re-notify watch (tools-list-renotify.ts).
   *
   * Uses an existing pooled connection, preferring the idle slot, or creates
   * an idle connection if none exists (the same connect the health timer's
   * idle refill makes every 60 s, under the same caps). Lists the first page
   * with a bounded timeout, without moving any session's active slot. An
   * active connection must be usable here too: at the per-server cap there
   * may never be room for an idle slot, even after the backend recovers.
   * This read-only request shares a client just as the tool drift sweep does.
   * A listing over a connection that predates a restart fails, so a stale
   * idle client cannot read as recovered; the idle health check retires it
   * on its next tick.
   *
   * False, never a throw, when the pool is shutting down, another creation
   * for the server is in flight (the watch probes again when that connect
   * lands), the connect fails, or the listing fails or times out.
   */
  async probeServerTools(
    params: ServerParameters,
    namespaceUuid?: string,
  ): Promise<boolean> {
    if (this.cleanupAllPromise) return false;
    const serverUuid = params.uuid;
    let client =
      this.idleSessions[serverUuid] ??
      this.findOldestActiveConnectionForServer(serverUuid);
    if (!client) {
      try {
        await this.createIdleSession(serverUuid, params, namespaceUuid);
      } catch (error) {
        logger.info(
          `tools/list re-notify probe: connect to server ${params.name} (${serverUuid}) failed:`,
          error,
        );
        return false;
      }
      client =
        this.idleSessions[serverUuid] ??
        this.findOldestActiveConnectionForServer(serverUuid);
    }
    if (!client) return false;
    const probeClient = client;
    const generation = this.idleSessionGenerations[serverUuid] ?? 0;
    // Invalidation can detach this client while its reply is in flight.
    // Such a reply proves nothing about the replacement backend. Adoption
    // into an active slot is fine, provided it still belongs to this pool.
    const stillCurrent = () =>
      !this.cleanupAllPromise &&
      (this.idleSessionGenerations[serverUuid] ?? 0) === generation &&
      this.isPooledClient(serverUuid, probeClient);
    try {
      await probeClient.client.request(
        { method: "tools/list", params: {} },
        ListToolsResultSchema,
        { timeout: TOOLS_LIST_PROBE_TIMEOUT_MS },
      );
      return stillCurrent();
    } catch (error) {
      // -32601 is an answer over a working connection from a backend that
      // serves no tools: it is up, and there is nothing more to wait for.
      if (isPingAnsweredError(error)) return stillCurrent();
      logger.info(
        `tools/list re-notify probe: server ${params.name} (${serverUuid}) did not answer tools/list yet:`,
        backendErrorForLogging(error),
      );
      return false;
    }
  }

  /**
   * Drop the pooled backend connection(s) for a given (sessionId, serverUuid).
   *
   * Used when the backend MCP server reports our Mcp-Session-Id is unknown
   * (e.g. after the backend container restarts and loses its in-memory session
   * registry). Both the active session and the paired idle session share the
   * backend's session registry, so both are closed — if the backend forgot
   * the active session, it has forgotten the idle one too. No replacement is
   * created here; the next `getSession` call will establish a fresh
   * connection (and therefore a fresh backend session) on demand.
   */
  async invalidateServerConnection(
    sessionId: string,
    serverUuid: string,
  ): Promise<void> {
    // When a backend MCP container restarts, EVERY cached ConnectedClient
    // for that serverUuid is dead — not just the slot owned by the
    // sessionId that surfaced the error. The original implementation
    // only invalidated `activeSessions[sessionId][serverUuid]` plus the
    // single `idleSessions[serverUuid]` slot, which left stale clients
    // sitting in OTHER session's slots for the same backend.
    //
    // Once the cap-reuse branch in `getSession` engages
    // (`findOldestActiveConnectionForServer`), the recovery path would
    // hand back one of those stale clients to satisfy the recovery
    // request — and the retry would immediately fail with the same
    // "Not connected" envelope that triggered the recovery to begin
    // with. Production observation: the detector
    // fired correctly, recovery attempted re-init, recovery's retry call
    // ALSO got "Not connected", forcing a manual `docker restart metamcp`.
    //
    // Fix: cascade the invalidation to every session's slot for the
    // affected serverUuid. The next `getSession` call then has no stale
    // candidates to reuse and must `createNewConnection`, producing the
    // fresh transport the recovery path expects.
    // Collect every doomed ConnectedClient FIRST (before any cleanup
    // call) so we can snapshot + fire their `listChangedSubscribers`
    // BEFORE cleanup wipes the subscriber set. This catches the
    // watchtower-restart cycle: backend container restarts → existing
    // connection produces a recoverable error → we land here → fire
    // subscribers before tearing down so every upstream consumer
    // (Claude Code, Claude.ai) learns the tool list is suspect and
    // re-fetches on next interaction. Without this, a fresh
    // ConnectedClient appears in the pool but no upstream notification
    // is ever emitted (a backend has no session to notify on its own
    // startup, so it cannot do this itself).
    //
    // This fan-out fires while the backend is usually still DOWN, so a
    // consumer that re-lists at once can get a listing without this
    // server. That session is then owed a second list_changed once the
    // server answers again: the proxy arms tools-list-renotify.ts for it,
    // and markServerSuccess triggers its probe on the next connect.
    const doomedClients = this.detachServerClients(serverUuid);

    // Fire `list_changed` subscribers on every doomed client BEFORE we
    // start any cleanup. `cleanup()` clears the subscriber set, so we
    // MUST snapshot first or the fan-out targets would already be gone
    // by the time the cleanup promise's first synchronous frame runs.
    // Errors from individual subscribers are isolated by the proxy-side
    // try/catch; we additionally guard here so a misbehaving subscriber
    // can't break the invalidation cascade.
    for (const doomed of doomedClients) {
      const subscribers = Array.from(doomed.listChangedSubscribers);
      // Clear immediately so the upcoming cleanup() can't double-fire
      // a subscriber that we already invoked here.
      doomed.listChangedSubscribers.clear();
      for (const subscriber of subscribers) {
        try {
          // Don't await — these emit upstream notifications and we
          // don't want to block the invalidation/cleanup cascade on
          // upstream-client send latency. The proxy-side handler is
          // already async and wraps its own errors.
          Promise.resolve(subscriber()).catch((error) => {
            logger.warn(
              `list_changed subscriber threw during invalidation of ${serverUuid}:`,
              error,
            );
          });
        } catch (error) {
          logger.warn(
            `list_changed subscriber threw synchronously during invalidation of ${serverUuid}:`,
            error,
          );
        }
      }
    }

    // Now run cleanup. Each cleanup is wrapped so one cleanup failure
    // doesn't short-circuit the rest — we WANT every stale slot dropped
    // from the map.
    const cleanupPromises = Array.from(doomedClients, async (cachedClient) => {
      try {
        await this.retireClient(serverUuid, cachedClient);
      } catch (error) {
        logger.error(
          `Error cleaning up invalidated connection for ${serverUuid}:`,
          error,
        );
      }
    });

    await Promise.all(cleanupPromises);

    if (cleanupPromises.length > 0) {
      logger.warn(
        `Invalidated ${cleanupPromises.length} pooled backend connection(s) for server ${serverUuid} ` +
          `(triggered by session ${sessionId}; cascaded across every active + idle slot for this serverUuid)`,
      );
    } else {
      logger.warn(
        `Invalidated pooled backend connection for server ${serverUuid} (session ${sessionId}) — no clients were cached`,
      );
    }
  }

  /**
   * Handle server process crash. `ownCrashResets` is set only by a pending
   * pool connect whose own attempt crashed (openReservedConnection).
   */
  async handleServerCrash(
    serverUuid: string,
    namespaceUuid: string,
    exitCode: number | null,
    signal: string | null,
    ownCrashResets?: OwnCrashResets,
  ): Promise<void> {
    logger.warn(
      `Handling server crash for ${serverUuid} in namespace ${namespaceUuid}`,
    );

    // Record the crash in the error tracker
    await serverErrorTracker.recordServerCrash(serverUuid, exitCode, signal);

    // Clean up any existing sessions for this server
    await this.cleanupServerSessions(serverUuid, ownCrashResets);
  }

  /**
   * Handle server process crash without namespace context
   * This is used when servers are created without a specific namespace
   */
  async handleServerCrashWithoutNamespace(
    serverUuid: string,
    exitCode: number | null,
    signal: string | null,
    ownCrashResets?: OwnCrashResets,
  ): Promise<void> {
    logger.warn(
      `Handling server crash for ${serverUuid} (no namespace context)`,
    );

    // Record the crash in the error tracker
    logger.info(`Recording crash for server ${serverUuid}`);
    await serverErrorTracker.recordServerCrash(serverUuid, exitCode, signal);

    // Clean up any existing sessions for this server
    await this.cleanupServerSessions(serverUuid, ownCrashResets);
  }

  /**
   * Clean up all sessions for a specific server
   */
  private async cleanupServerSessions(
    serverUuid: string,
    ownCrashResets?: OwnCrashResets,
  ): Promise<void> {
    const clients = this.detachServerClients(serverUuid);
    // Credit the bump in the same synchronous step that made it, so the
    // connect's guard sees both or neither. Crediting at crash time instead
    // would also count a crash whose recording threw before any reset ran,
    // and that credit would cancel a real invalidation's bump.
    if (ownCrashResets) ownCrashResets.count++;
    await Promise.all(
      Array.from(clients, async (client) => {
        try {
          await this.retireClient(serverUuid, client);
          logger.info(`Cleaned up connection for crashed server ${serverUuid}`);
        } catch (error) {
          logger.error(
            `Error cleaning up connection for crashed server ${serverUuid}:`,
            error,
          );
        }
      }),
    );
  }

  /**
   * Check if a server is in error state
   */
  async isServerInErrorState(serverUuid: string): Promise<boolean> {
    return await serverErrorTracker.isServerInErrorState(serverUuid);
  }

  /**
   * Reset error state for a server (e.g., after manual recovery)
   */
  async resetServerErrorState(serverUuid: string): Promise<void> {
    // Reset crash attempts and error status
    await serverErrorTracker.resetServerErrorState(serverUuid);

    logger.info(`Reset error state for server ${serverUuid}`);
  }

  /**
   * Start the automatic cleanup timer for expired sessions
   */
  private startCleanupTimer(): void {
    // Check for expired sessions every 5 minutes
    this.cleanupTimer = setInterval(
      async () => {
        await this.cleanupExpiredSessions();
      },
      5 * 60 * 1000,
    ); // 5 minutes
  }

  /**
   * Clean up expired sessions based on session lifetime setting
   */
  private async cleanupExpiredSessions(): Promise<void> {
    try {
      const sessionLifetime = await configService.getSessionLifetime();

      // If session lifetime is null, sessions are infinite - skip cleanup
      if (sessionLifetime === null) {
        return;
      }

      const now = Date.now();
      const expiredSessionIds: string[] = [];

      // Find expired sessions
      for (const [sessionId, timestamp] of Object.entries(
        this.sessionTimestamps,
      )) {
        if (now - timestamp > sessionLifetime) {
          expiredSessionIds.push(sessionId);
        }
      }

      // Clean up expired sessions
      if (expiredSessionIds.length > 0) {
        logger.info(
          `Cleaning up ${expiredSessionIds.length} expired MCP server pool sessions: ${expiredSessionIds.join(", ")}`,
        );

        await Promise.allSettled(
          expiredSessionIds.map((sessionId) => this.cleanupSession(sessionId)),
        );
      }
    } catch (error) {
      logger.error(
        "Error during automatic session cleanup:",
        describeDbError(error),
      );
    }
  }

  /**
   * Start the health check timer for idle sessions
   */
  private startHealthCheckTimer(): void {
    // Check idle session health every 60 seconds
    this.healthCheckTimer = setInterval(async () => {
      await this.checkIdleSessionHealth();
    }, 60 * 1000); // 60 seconds
  }

  /**
   * Start the periodic tool-definition drift sweep.
   *
   * `TOOLS_SWEEP_INTERVAL_SECONDS <= 0` disables the sweep — no timer is
   * scheduled. `NaN > 0` is false, so a malformed value also disables it
   * rather than scheduling a broken interval.
   */
  private startToolsSweepTimer(): void {
    if (!(this.toolsSweepIntervalMs > 0)) {
      logger.info(
        "Tool-definition sweep disabled (TOOLS_SWEEP_INTERVAL_SECONDS <= 0)",
      );
      return;
    }
    this.toolsSweepTimer = setInterval(async () => {
      await this.sweepToolDefinitions();
    }, this.toolsSweepIntervalMs);
  }

  /**
   * Check health of idle sessions by pinging them.
   * Dead sessions are cleaned up and recreated.
   * Servers in ERROR state whose crash counters have been reset are retried.
   */
  private async checkIdleSessionHealth(): Promise<void> {
    if (this.retiringClients.size) await this.retryRetiredClients();
    // NOTE: no early return on an empty idle map. Zero idle sessions is
    // precisely the state a fully-zombied or fully-capped pool is in -
    // bailing here would skip the ERROR-state recreation loop and the
    // active-session sweep below, i.e. the health check would go blind
    // exactly when the pool is at its sickest.

    // PRUNE deleted servers FIRST. A server removed from the registry (rename,
    // UI delete, CI-sync prune, direct DB) leaves its serverParamsCache entry
    // behind; the ERROR-gated recreation loop below then reconnects to a
    // backend that no longer exists — a zombie reconnect every sweep, forever
    // (observed in production: a renamed server logged hundreds of failed
    // reconnects inside an hour, flooding the Live Logs view). The registry is the
    // source of truth; any pooled uuid absent from it is dead. One indexed
    // findAll() per 60s sweep. Guarded so a unit-test repo mock (no findAll)
    // or a transient DB blip can't take the health sweep down.
    if (typeof mcpServersRepository.findAll === "function") {
      try {
        const registered = new Set(
          (await mcpServersRepository.findAll()).map((s) => s.uuid),
        );
        const pooled = new Set<string>([
          ...Object.keys(this.serverParamsCache),
          ...Object.keys(this.idleSessions),
        ]);
        for (const serverUuid of pooled) {
          if (registered.has(serverUuid)) continue;
          logger.info(
            `Pruning pool state for server ${serverUuid} — no longer in the registry`,
          );
          // Evicts idle session + params cache + creation guards and bumps the
          // generation so an in-flight create can't repopulate it.
          await this.cleanupIdleSession(serverUuid);
          delete this.lastErrorProbeAt[serverUuid];
          delete this.activePingFailures[serverUuid];
          delete this.backendAuthRejections[serverUuid];
          // Same per-server-telemetry cleanup category as the two maps
          // above: a deregistered server's sweep baseline must not linger
          // and be compared against if the serverUuid is ever reused.
          delete this.toolsSweepLastHash[serverUuid];
          await serverErrorTracker
            .resetServerErrorState(serverUuid)
            .catch(() => {});
        }
      } catch (error) {
        logger.warn(
          "Pool prune (registry reconciliation) skipped this sweep:",
          describeDbError(error),
        );
      }
    }

    const serverUuids = Object.keys(this.idleSessions);

    for (const serverUuid of serverUuids) {
      const client = this.idleSessions[serverUuid];
      if (!client) continue;

      try {
        // Ping with a 5-second timeout
        await client.client.ping({ timeout: 5000 });
      } catch (error) {
        // A backend without `ping` answered: alive (see isPingAnsweredError).
        if (isPingAnsweredError(error)) continue;
        // The ping can finish after getSession promoted this client to active
        // and filled idle with a replacement. Only retire the slot we pinged;
        // active clients have their own two-strike health policy below.
        if (this.idleSessions[serverUuid] !== client) continue;
        delete this.idleSessions[serverUuid];
        if (this.hasActiveOwner(serverUuid, client)) continue;

        logger.warn(
          `Idle session health check failed for server ${serverUuid}, recreating...`,
        );

        // Clean up the dead session
        try {
          await this.retireClient(serverUuid, client);
        } catch (error) {
          logger.error(
            `Error cleaning up unhealthy idle session for ${serverUuid}:`,
            error,
          );
        }

        // Reset error state so we can retry
        await serverErrorTracker.resetServerErrorState(serverUuid);

        // Recreate if we have cached params
        const params = this.serverParamsCache[serverUuid];
        if (params) {
          this.createIdleSessionAsync(serverUuid, params);
        }
      }
    }

    // Also check for servers in ERROR state that have cached params but no idle session.
    // If they were reset (e.g., on startup), we should try to recreate them.
    for (const [serverUuid, params] of Object.entries(this.serverParamsCache)) {
      if (
        !this.idleSessions[serverUuid] &&
        !this.creatingIdleSessions.has(serverUuid)
      ) {
        const isError =
          await serverErrorTracker.isServerInErrorState(serverUuid);
        if (!isError) {
          // Not in error and no idle session - try to create one
          this.createIdleSessionAsync(serverUuid, params);
        } else if (this.errorProbeIntervalMs > 0) {
          // Half-open probe. The ERROR gate (DB error_status) blocks
          // every connectMetaMcpClient attempt and nothing on the
          // request path resets it while other servers keep the pool
          // non-empty — observed as the unkillable
          // `No session for: autotask` loop (the zero-tool outage).
          // Instead of staying open forever, let one reconnect attempt
          // through per probe interval: reset the gate and warm an
          // idle session. If the backend is genuinely back this heals
          // the server; if it's still down, STDIO crash-counting
          // re-trips the breaker after maxAttempts, and HTTP/SSE
          // connect failures leave the server unconnected for the next
          // probe — bounded retries either way.
          const lastProbe = this.lastErrorProbeAt[serverUuid] ?? 0;
          if (Date.now() - lastProbe >= this.errorProbeIntervalMs) {
            this.lastErrorProbeAt[serverUuid] = Date.now();
            logger.warn(
              `Half-open probe for ERROR-gated server ${serverUuid}: resetting error state and attempting reconnect (probe interval ${this.errorProbeIntervalMs}ms)`,
            );
            await serverErrorTracker.resetServerErrorState(serverUuid);
            this.createIdleSessionAsync(serverUuid, params);
          }
        }
      }
    }

    // ACTIVE connections need the sweep too. Idle StreamableHTTP
    // transports hold no socket between requests, so a Watchtower swap
    // of the backend container kills every pooled client WITHOUT firing
    // the onclose/onerror drop detectors from PR #20. At the per-server
    // cap every slot is active: the idle loop above sees nothing, the
    // cap can block idle recreation, and getSession's cap-reuse branch
    // hands the zombies out blind — indefinitely (the zero-tool outage).
    if (this.activeHealthCheckEnabled) {
      await this.checkActiveSessionHealth();
    }
  }

  /**
   * Ping every distinct ACTIVE pooled connection (the cap-reuse branch
   * shares one ConnectedClient across many sessionIds — ping each
   * object once, not once per session). A server whose connections fail
   * ping on TWO consecutive sweeps gets the full PR #16 cascade:
   * invalidateServerConnection (fires PR #19 list_changed subscribers),
   * error-state reset, and an async idle-session rebuild — the same
   * treatment the idle health check has always given dead idle slots.
   */
  private async checkActiveSessionHealth(): Promise<void> {
    const clientsByServer: Record<string, Set<ConnectedClient>> = {};
    for (const sessionServers of Object.values(this.activeSessions)) {
      for (const [serverUuid, client] of Object.entries(sessionServers)) {
        (clientsByServer[serverUuid] ??= new Set()).add(client);
      }
    }

    for (const [serverUuid, clientSet] of Object.entries(clientsByServer)) {
      const clients = Array.from(clientSet);
      const results = await Promise.allSettled(
        clients.map((c) => c.client.ping({ timeout: 5000 })),
      );
      // An answered -32601 is a live connection (see isPingAnsweredError).
      const deadCount = results.filter(
        (r) => r.status === "rejected" && !isPingAnsweredError(r.reason),
      ).length;

      if (deadCount === 0) {
        delete this.activePingFailures[serverUuid];
        continue;
      }

      const failures = (this.activePingFailures[serverUuid] ?? 0) + 1;
      this.activePingFailures[serverUuid] = failures;

      if (failures < 2) {
        logger.warn(
          `Active session health check: ${deadCount}/${clients.length} connection(s) for server ${serverUuid} failed ping (strike 1 of 2; evicting on the next consecutive failure)`,
        );
        continue;
      }

      delete this.activePingFailures[serverUuid];
      logger.warn(
        `Active session health check failed on two consecutive sweeps for server ${serverUuid} (${deadCount}/${clients.length} dead); cascade-invalidating every pooled connection and rebuilding`,
      );

      await this.invalidateServerConnection("<health-check>", serverUuid);

      // Mirror the dead-idle path: clear the error gate so the rebuild
      // isn't refused, then warm a fresh idle session in the background.
      await serverErrorTracker.resetServerErrorState(serverUuid);
      const params = this.serverParamsCache[serverUuid];
      if (params) {
        this.createIdleSessionAsync(serverUuid, params);
      }
    }
  }

  /**
   * Periodic PULL sweep for tool-definition drift.
   *
   * For every backend that already has a live pooled connection, re-list
   * its tools over that existing connection and compare the full-definition
   * hash (Track A3's `hashTools`) against the SWEEP's OWN prior observation
   * for that server (`toolsSweepLastHash`) — not `toolsSyncCache`. On a
   * genuine change, run the SAME invalidation cascade a transport drop uses
   * (`invalidateServerConnection` → `list_changed` fan-out → consumer
   * re-list → DB resync). No new propagation mechanism.
   *
   * Why the sweep owns its own baseline instead of reading `toolsSyncCache`
   * (review findings, 2026-07-14 — see the field doc on `toolsSweepLastHash`
   * for the full detail): that cache is shared with, and can be silently
   * frozen or overwritten by, the consumer-driven proxy/tools.impl DB-sync
   * path. Comparing against it directly made the sweep either re-fire the
   * same detected change forever (idle-only servers, whose invalidation
   * fan-out reaches no subscribers) or never fire at all (servers where
   * `tools.impl.sync` cached a namespace-FILTERED hash against the sweep's
   * UNFILTERED list). Owning a separate baseline — seeded on first sight,
   * updated on every tick, compared only to its own prior value — makes
   * both failure modes structurally impossible: the invalidate fires
   * exactly once per real change, independent of whether anything
   * downstream reacts to it.
   *
   * Why a pull sweep exists at all: prod backends deliver tool updates as
   * container REPLACES that kill the process, and the SDK's standalone GET
   * stream — the only push channel — dies and exhausts its auto-reconnect
   * before the replacement container finishes booting, so no push
   * notification survives an update. A periodic re-list is the only
   * reliable signal, and Track A3's full-definition hash is what lets it
   * detect a schema/description change that kept every tool name identical
   * (name-only hashing missed exactly that).
   *
   * Guard rails: at most one sweep runs at a time (an overlapping tick is
   * skipped); a per-server failure (tools/list OR the invalidate cascade)
   * is logged and never aborts the loop or crashes the timer; we never open
   * a NEW connection just to sweep — a server with no live connection gets
   * fresh tools at its next connect anyway.
   */
  private async sweepToolDefinitions(): Promise<void> {
    if (this.toolsSweepInProgress) {
      logger.debug(
        "Tool-definition sweep skipped: previous sweep still in progress",
      );
      return;
    }
    this.toolsSweepInProgress = true;

    try {
      // One existing pooled client per server. Active slots are preferred
      // because they carry the `listChangedSubscribers` a detected change
      // can fan out to; an idle slot is a valid fallback for detection —
      // the sweep-owned baseline (not the subscriber fan-out) is what makes
      // detection correct even when there's no one to notify. Every
      // connection to a backend serves the same tool list, so one client
      // per server is enough and cheapest.
      const clientByServer = new Map<string, ConnectedClient>();
      for (const sessionServers of Object.values(this.activeSessions)) {
        for (const [serverUuid, client] of Object.entries(sessionServers)) {
          if (!clientByServer.has(serverUuid)) {
            clientByServer.set(serverUuid, client);
          }
        }
      }
      for (const [serverUuid, client] of Object.entries(this.idleSessions)) {
        if (!clientByServer.has(serverUuid)) {
          clientByServer.set(serverUuid, client);
        }
      }

      let swept = 0;
      let changed = 0;

      for (const [serverUuid, client] of clientByServer) {
        try {
          const tools = await this.listToolsForSweep(client, serverUuid);
          swept++;

          // Pure hashing utility only — deliberately not toolsSyncCache's
          // stateful hasChanged/update (see the class-field doc above).
          const newHash = toolsSyncCache.hashTools(tools);
          const priorHash = this.toolsSweepLastHash[serverUuid];
          // Update on EVERY tick, seed included, so the baseline always
          // reflects what the sweep itself last observed. Doing this before
          // the invalidate call below is what makes the fan-out exactly-
          // once per change: the NEXT tick's comparison is against the
          // hash we just observed, not the (possibly still-stale) hash a
          // downstream consumer may or may not have picked up.
          this.toolsSweepLastHash[serverUuid] = newHash;

          if (priorHash === undefined) {
            // First observation of this server since the sweep started (or
            // since it was pruned on deregistration) — nothing to compare
            // against yet. Seed only; firing here would treat "the sweep
            // just started watching this server" as if it just changed.
            continue;
          }

          if (newHash !== priorHash) {
            changed++;
            const serverName =
              this.serverParamsCache[serverUuid]?.name || serverUuid;
            // One INFO line per detected change (prod LOG_LEVEL=info
            // surfaces INFO in docker logs).
            logger.info(
              `tool definitions changed for ${serverName}, resyncing`,
            );
            // Fire even when this client has zero listChangedSubscribers
            // (idle-only server, no consumer currently attached) — it still
            // primes a fresh connection for whenever a consumer shows up,
            // and the baseline update above already guarantees this can't
            // refire on the next tick regardless of whether anyone reacted.
            await this.invalidateServerConnection("<tools-sweep>", serverUuid);
          }
        } catch (error) {
          // A single backend's failure — tools/list OR the invalidate
          // cascade — must never abort the sweep or crash the interval
          // callback.
          logger.debug(
            `Tool-definition sweep: iteration failed for ${serverUuid}, skipping this tick:`,
            backendErrorForLogging(error),
          );
        }
      }

      logger.debug(
        `Tool-definition sweep: ${swept} server(s) checked, ${changed} changed`,
      );
    } catch (error) {
      // Defensive: the sweep body should never throw, but the timer callback
      // must survive it if it does.
      logger.warn(
        "Tool-definition sweep aborted with an unexpected error:",
        error,
      );
    } finally {
      this.toolsSweepInProgress = false;
    }
  }

  /**
   * Fetch the FULL tool list (all pages) over an existing pooled client,
   * bounded by a per-request timeout. Pagination mirrors metamcp-proxy's
   * tools/list loop so the hash input matches what a consumer would see —
   * a first-page-only read would diverge from a multi-page baseline and
   * false-positive every sweep. Runs as an ordinary JSON-RPC request over
   * the shared transport, so it multiplexes with in-flight tool calls
   * rather than blocking them.
   *
   * Guarded against a misbehaving backend that never terminates pagination
   * by the one loop every tools/list site shares (paginate-tools-list.ts): a
   * cursor the backend hands out a second time stops it (the "returns a
   * constant nextCursor" shape and any longer cycle), and a page cap stops
   * any other endless shape. Without this, `toolsSweepInProgress` only clears
   * in `sweepToolDefinitions`'s `finally` — an unbounded loop here would
   * wedge the sweep permanently, with every future tick skipped by the
   * in-flight guard. A stopped listing is truncated, not failed, and is
   * reported (once per server per window): the sweep must see the same set
   * the proxy serves, or its hash would differ from what consumers receive
   * and read as a change on every tick.
   */
  private async listToolsForSweep(
    client: ConnectedClient,
    serverUuid: string,
  ): Promise<Tool[]> {
    const collected = await collectToolsListPages(
      (cursor): Promise<z.infer<typeof ListToolsResultSchema>> =>
        client.client.request(
          { method: "tools/list", params: { cursor } },
          ListToolsResultSchema,
          { timeout: TOOLS_SWEEP_REQUEST_TIMEOUT_MS },
        ),
    );
    if (collected.stopped) {
      reportToolsListTruncation({
        serverName: this.serverParamsCache[serverUuid]?.name || serverUuid,
        serverUuid,
        stopped: collected.stopped,
        pages: collected.pages.length,
        scope: "tool-definition sweep",
      });
    }
    return flattenToolPages(collected);
  }

  /**
   * Get session age in milliseconds
   */
  getSessionAge(sessionId: string): number | undefined {
    const timestamp = this.sessionTimestamps[sessionId];
    return timestamp ? Date.now() - timestamp : undefined;
  }

  /**
   * Check if a session is expired
   */
  async isSessionExpired(sessionId: string): Promise<boolean> {
    const age = this.getSessionAge(sessionId);
    if (age === undefined) return false;

    const sessionLifetime = await configService.getSessionLifetime();
    if (sessionLifetime === null) return false; // infinite sessions
    return age > sessionLifetime;
  }
}

// Create a singleton instance
export const mcpServerPool = McpServerPool.getInstance();
