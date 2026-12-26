/**
 * Unit tests for `McpServerPool.invalidateServerConnection`.
 *
 * The unit-under-test is the invalidation cascade introduced after a
 * production case where PR #13's recovery path
 * engaged correctly (detector fired, `invalidateServerConnection`
 * logged), but the recovery's retry call ALSO got `Not connected`
 * because the cap-reuse branch in `getSession` handed back a stale
 * ConnectedClient cached under a DIFFERENT session's slot for the same
 * serverUuid.
 *
 * These tests poke the pool's internal maps directly (cast to
 * `any` once at the top so the tests don't have to negotiate the
 * private-field discipline). They do NOT exercise the
 * `connectMetaMcpClient` path — that's the integration layer; the
 * unit-under-test here is the invalidation surface.
 */

import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  type MockInstance,
  vi,
} from "vitest";

// `mcp-server-pool.ts` instantiates a `connectMetaMcpClient` -driven
// pool at module load time. Stub the heavy imports so the unit test
// doesn't need a postgres or a real upstream MCP.
vi.mock("./client", () => ({
  connectMetaMcpClient: vi.fn(),
}));
vi.mock("../config.service", () => ({
  configService: {
    getSessionLifetime: vi.fn().mockResolvedValue(null),
    getMaxConnections: vi.fn().mockResolvedValue(100),
    getMaxConnectionsPerServer: vi.fn().mockResolvedValue(5),
    getMcpTimeout: vi.fn().mockResolvedValue(60000),
    getMcpMaxTotalTimeout: vi.fn().mockResolvedValue(60000),
    getMcpResetTimeoutOnProgress: vi.fn().mockResolvedValue(true),
    getMaxAttempts: vi.fn().mockResolvedValue(3),
  },
}));
vi.mock("../../db/repositories/mcp-servers.repo", () => ({
  mcpServersRepository: {},
}));

import { ErrorCode, McpError } from "@modelcontextprotocol/sdk/types.js";

import logger from "@/utils/logger";

import { isPingAnsweredError, McpServerPool } from "./mcp-server-pool";
import { toolsSyncCache } from "./tools-sync-cache";

// Bypass the private-constructor discipline once, file-wide, without a
// TS2673 per instantiation. Tests poke internals; the singleton
// accessor would leak state across describes.
const PoolConstructor = McpServerPool as unknown as new () => McpServerPool;

type FakeClient = {
  cleanup: ReturnType<typeof vi.fn>;
  closed: boolean;
  listChangedSubscribers: Set<() => void | Promise<void>>;
};

function makeFakeClient(): FakeClient {
  const fake: FakeClient = {
    cleanup: vi.fn(async () => {
      fake.closed = true;
      fake.listChangedSubscribers.clear();
    }),
    closed: false,
    listChangedSubscribers: new Set(),
  };
  return fake;
}

describe("McpServerPool.invalidateServerConnection — cascade across sessions", () => {
  let pool: McpServerPool;
  let internals: {
    activeSessions: Record<string, Record<string, FakeClient>>;
    idleSessions: Record<string, FakeClient>;
    sessionToServers: Record<string, Set<string>>;
    creatingIdleSessions: Set<string>;
  };

  beforeEach(() => {
    pool = new PoolConstructor();

    internals = pool as any;
    internals.activeSessions = {};
    internals.idleSessions = {};
    internals.sessionToServers = {};
    internals.creatingIdleSessions = new Set();
  });

  it("invalidates the cached client for the triggering session", async () => {
    const triggering = makeFakeClient();
    internals.activeSessions["session-A"] = {
      "server-1": triggering as never,
    };
    internals.sessionToServers["session-A"] = new Set(["server-1"]);

    await pool.invalidateServerConnection("session-A", "server-1");

    expect(triggering.cleanup).toHaveBeenCalledTimes(1);
    expect(triggering.closed).toBe(true);
    expect(internals.activeSessions["session-A"]?.["server-1"]).toBeUndefined();
    expect(internals.sessionToServers["session-A"]?.has("server-1")).toBe(
      false,
    );
  });

  it("cascades to every other session's slot for the same serverUuid", async () => {
    // The original bug: only session-A's slot got invalidated; sessions
    // B + C kept their stale clients, and the next getSession() hit the
    // cap-reuse branch which handed one back to the recovery path.
    const clientA = makeFakeClient();
    const clientB = makeFakeClient();
    const clientC = makeFakeClient();
    internals.activeSessions["session-A"] = { "server-1": clientA as never };
    internals.activeSessions["session-B"] = { "server-1": clientB as never };
    internals.activeSessions["session-C"] = { "server-1": clientC as never };
    internals.sessionToServers["session-A"] = new Set(["server-1"]);
    internals.sessionToServers["session-B"] = new Set(["server-1"]);
    internals.sessionToServers["session-C"] = new Set(["server-1"]);

    await pool.invalidateServerConnection("session-A", "server-1");

    expect(clientA.cleanup).toHaveBeenCalled();
    expect(clientB.cleanup).toHaveBeenCalled();
    expect(clientC.cleanup).toHaveBeenCalled();
    expect(internals.activeSessions["session-A"]?.["server-1"]).toBeUndefined();
    expect(internals.activeSessions["session-B"]?.["server-1"]).toBeUndefined();
    expect(internals.activeSessions["session-C"]?.["server-1"]).toBeUndefined();
    expect(internals.sessionToServers["session-A"]?.has("server-1")).toBe(
      false,
    );
    expect(internals.sessionToServers["session-B"]?.has("server-1")).toBe(
      false,
    );
    expect(internals.sessionToServers["session-C"]?.has("server-1")).toBe(
      false,
    );
  });

  it("does NOT touch slots for other serverUuids on the same session", async () => {
    // A backend restart on server-1 should not blow away server-2's
    // healthy cached client on the same session.
    const stale = makeFakeClient();
    const healthy = makeFakeClient();
    internals.activeSessions["session-A"] = {
      "server-1": stale as never,
      "server-2": healthy as never,
    };
    internals.sessionToServers["session-A"] = new Set(["server-1", "server-2"]);

    await pool.invalidateServerConnection("session-A", "server-1");

    expect(stale.cleanup).toHaveBeenCalled();
    expect(healthy.cleanup).not.toHaveBeenCalled();
    expect(internals.activeSessions["session-A"]?.["server-1"]).toBeUndefined();
    expect(internals.activeSessions["session-A"]?.["server-2"]).toBe(healthy);
    expect(internals.sessionToServers["session-A"]?.has("server-2")).toBe(true);
  });

  it("also clears the idle slot for the affected serverUuid", async () => {
    const idle = makeFakeClient();
    internals.idleSessions["server-1"] = idle as never;

    await pool.invalidateServerConnection("session-A", "server-1");

    expect(idle.cleanup).toHaveBeenCalled();
    expect(internals.idleSessions["server-1"]).toBeUndefined();
  });

  it("clears the creatingIdleSessions guard so a pending creation can't re-store a stale client", async () => {
    internals.creatingIdleSessions.add("server-1");

    await pool.invalidateServerConnection("session-A", "server-1");

    expect(internals.creatingIdleSessions.has("server-1")).toBe(false);
  });

  it("continues cleaning up siblings when one cleanup throws", async () => {
    // The bug-fix needs to be defensive — one cleanup() failure must
    // not leave OTHER stale slots cached. Per-cleanup try/catch is
    // load-bearing for the cascade.
    const blowsUp = makeFakeClient();
    blowsUp.cleanup = vi.fn(async () => {
      throw new Error("cleanup raised");
    });
    const recovers = makeFakeClient();
    internals.activeSessions["session-A"] = { "server-1": blowsUp as never };
    internals.activeSessions["session-B"] = { "server-1": recovers as never };

    await pool.invalidateServerConnection("session-A", "server-1");

    expect(blowsUp.cleanup).toHaveBeenCalled();
    expect(recovers.cleanup).toHaveBeenCalled();
    // Slots dropped regardless of cleanup() exceptions.
    expect(internals.activeSessions["session-A"]?.["server-1"]).toBeUndefined();
    expect(internals.activeSessions["session-B"]?.["server-1"]).toBeUndefined();
  });

  it("is a no-op when no clients are cached for the serverUuid (defensive)", async () => {
    // The recovery path may call invalidate even when the maps have
    // already been drained by a concurrent cleanup. Don't throw.
    await expect(
      pool.invalidateServerConnection("session-A", "server-1"),
    ).resolves.not.toThrow();
  });

  // ---------------------------------------------------------------
  // list_changed fan-out on invalidation
  //
  // When the pool drops a ConnectedClient (recoverable backend error
  // surfaced via PR #13's detector OR a watchtower-restart cycle), we
  // fire the client's `listChangedSubscribers` BEFORE running cleanup.
  // metamcp-proxy.ts registers those subscribers; they invalidate
  // tools-sync-cache and emit `notifications/tools/list_changed`
  // upstream. Without this, the gateway swaps in a fresh
  // ConnectedClient but the consumer (Claude Code, Claude.ai) never
  // learns the tool list might have changed.
  // ---------------------------------------------------------------
  it("fires listChangedSubscribers on every doomed client before cleanup", async () => {
    const stale = makeFakeClient();
    const subscriberA = vi.fn();
    const subscriberB = vi.fn();
    stale.listChangedSubscribers.add(subscriberA);
    stale.listChangedSubscribers.add(subscriberB);
    internals.activeSessions["session-A"] = { "server-1": stale as never };

    await pool.invalidateServerConnection("session-A", "server-1");
    // Allow the fire-and-forget promise scheduled by the cascade to
    // resolve before we assert.
    await new Promise((resolve) => setImmediate(resolve));

    expect(subscriberA).toHaveBeenCalledTimes(1);
    expect(subscriberB).toHaveBeenCalledTimes(1);
    expect(stale.cleanup).toHaveBeenCalledTimes(1);
  });

  it("fires subscribers across active AND idle clients for the same serverUuid", async () => {
    const active = makeFakeClient();
    const idle = makeFakeClient();
    const activeSub = vi.fn();
    const idleSub = vi.fn();
    active.listChangedSubscribers.add(activeSub);
    idle.listChangedSubscribers.add(idleSub);
    internals.activeSessions["session-A"] = { "server-1": active as never };
    internals.idleSessions["server-1"] = idle as never;

    await pool.invalidateServerConnection("session-A", "server-1");
    await new Promise((resolve) => setImmediate(resolve));

    expect(activeSub).toHaveBeenCalledTimes(1);
    expect(idleSub).toHaveBeenCalledTimes(1);
  });

  it("isolates a throwing subscriber so cleanup still completes", async () => {
    // A bad subscriber must not strand the invalidation cascade. We
    // log-and-continue (see invalidateServerConnection body).
    const stale = makeFakeClient();
    stale.listChangedSubscribers.add(() => {
      throw new Error("subscriber blew up");
    });
    const healthySubscriber = vi.fn();
    stale.listChangedSubscribers.add(healthySubscriber);
    internals.activeSessions["session-A"] = { "server-1": stale as never };

    await expect(
      pool.invalidateServerConnection("session-A", "server-1"),
    ).resolves.not.toThrow();
    await new Promise((resolve) => setImmediate(resolve));

    expect(healthySubscriber).toHaveBeenCalledTimes(1);
    expect(stale.cleanup).toHaveBeenCalled();
    expect(internals.activeSessions["session-A"]?.["server-1"]).toBeUndefined();
  });

  it("does not fire subscribers on clients for other serverUuids", async () => {
    // Watchtower restarting `server-1` must not trigger fan-out on
    // healthy `server-2` clients.
    const target = makeFakeClient();
    const bystander = makeFakeClient();
    const targetSub = vi.fn();
    const bystanderSub = vi.fn();
    target.listChangedSubscribers.add(targetSub);
    bystander.listChangedSubscribers.add(bystanderSub);
    internals.activeSessions["session-A"] = {
      "server-1": target as never,
      "server-2": bystander as never,
    };

    await pool.invalidateServerConnection("session-A", "server-1");
    await new Promise((resolve) => setImmediate(resolve));

    expect(targetSub).toHaveBeenCalledTimes(1);
    expect(bystanderSub).not.toHaveBeenCalled();
  });
});

// -------------------------------------------------------------------
// Transport-drop cascade (PR #20)
//
// The pool wires a transport's `onclose`/`onerror` callbacks to a private
// `handleTransportDrop` that cascade-invalidates every pool slot for the
// affected serverUuid (reusing PR #16's path — which fires PR #19
// list_changed subscribers on the way out).
// -------------------------------------------------------------------

describe("McpServerPool.isPooledClient", () => {
  let pool: McpServerPool;
  let internals: {
    activeSessions: Record<string, Record<string, FakeClient>>;
    idleSessions: Record<string, FakeClient>;
    sessionToServers: Record<string, Set<string>>;
    creatingIdleSessions: Set<string>;
  };

  beforeEach(() => {
    pool = new PoolConstructor();
    internals = pool as any;
    internals.activeSessions = {};
    internals.idleSessions = {};
    internals.sessionToServers = {};
    internals.creatingIdleSessions = new Set();
  });

  it("is true for a client in any session's active slot or in the idle slot", () => {
    const active = makeFakeClient();
    const idle = makeFakeClient();
    internals.activeSessions["session-B"] = { "server-1": active };
    internals.idleSessions["server-1"] = idle;

    expect(pool.isPooledClient("server-1", active as never)).toBe(true);
    expect(pool.isPooledClient("server-1", idle as never)).toBe(true);
  });

  it("is false for the same client under another server, and for a stranger", () => {
    const active = makeFakeClient();
    internals.activeSessions["session-A"] = { "server-1": active };

    expect(pool.isPooledClient("server-2", active as never)).toBe(false);
    expect(pool.isPooledClient("server-1", makeFakeClient() as never)).toBe(
      false,
    );
  });

  it("is false for every client an invalidation retired", async () => {
    const a = makeFakeClient();
    const b = makeFakeClient();
    internals.activeSessions["session-A"] = { "server-1": a };
    internals.activeSessions["session-B"] = { "server-1": b };
    internals.sessionToServers["session-A"] = new Set(["server-1"]);
    internals.sessionToServers["session-B"] = new Set(["server-1"]);

    await pool.invalidateServerConnection("session-A", "server-1");

    // A recovery in session B now knows its client was already retired and
    // must not cascade a second time.
    expect(pool.isPooledClient("server-1", a as never)).toBe(false);
    expect(pool.isPooledClient("server-1", b as never)).toBe(false);
  });
});

describe("McpServerPool.handleTransportDrop — recovery cascade", () => {
  let pool: McpServerPool;
  let internals: {
    activeSessions: Record<string, Record<string, FakeClient>>;
    idleSessions: Record<string, FakeClient>;
    handleTransportDrop: (
      serverUuid: string,
      reason: "close" | "error",
      error?: Error,
    ) => Promise<void>;
  };

  beforeEach(() => {
    pool = new PoolConstructor();
    internals = pool as never;
    internals.activeSessions = {};
    internals.idleSessions = {};
  });

  it("cascade-invalidates every pool slot on transport drop", async () => {
    const clientA = makeFakeClient();
    const clientB = makeFakeClient();
    internals.activeSessions["session-A"] = { "server-1": clientA as never };
    internals.activeSessions["session-B"] = { "server-1": clientB as never };

    await internals.handleTransportDrop("server-1", "close");

    expect(clientA.cleanup).toHaveBeenCalledTimes(1);
    expect(clientB.cleanup).toHaveBeenCalledTimes(1);
    expect(internals.activeSessions["session-A"]?.["server-1"]).toBeUndefined();
    expect(internals.activeSessions["session-B"]?.["server-1"]).toBeUndefined();
  });

  it("fires listChangedSubscribers on transport drop (PR #19 synergy)", async () => {
    // End-to-end: a transport drop should produce the same upstream
    // list_changed fan-out as PR #16's invalidation path. Without
    // this, watchtower-restart cycles would leave consumers unaware
    // their tools moved.
    const stale = makeFakeClient();
    const subscriber = vi.fn();
    stale.listChangedSubscribers.add(subscriber);
    internals.activeSessions["session-A"] = { "server-1": stale as never };

    await internals.handleTransportDrop("server-1", "close");
    await new Promise((resolve) => setImmediate(resolve));

    expect(subscriber).toHaveBeenCalledTimes(1);
  });
});

// -------------------------------------------------------------------
// Capacity eviction (LRU at the global cap)
//
// Before this, `maxTotalConnections` was a HARD refuse. Under
// persistent sessions (sessionLifetime=null) cleanupExpiredSessions
// no-ops, so active sessions that clients never close keep their
// connections until the pool reaches the cap, and then EVERY new
// connection was refused, including the recreation a backend needs
// after a Watchtower restart. The idle pool is NOT where that
// accumulation happens: idleSessions holds at most one connection per
// server (every writer checks for an existing entry, and
// cleanupSession destroys a recycled connection when its server
// already has an idle one). The pool deadlocked on "connection limit
// reached" until a manual `docker restart metamcp` (observed against
// a live deployment: a backend stayed wedged for minutes after a
// redeploy).
//
// evictOneForCapacity reclaims one slot by DESTROYING (not recycling)
// the least-valuable connection: idle first, then oldest active.
// -------------------------------------------------------------------
describe("McpServerPool.evictOneForCapacity — LRU eviction at the cap", () => {
  let pool: McpServerPool;
  let internals: {
    activeSessions: Record<string, Record<string, FakeClient>>;
    idleSessions: Record<string, FakeClient>;
    sessionToServers: Record<string, Set<string>>;
    sessionTimestamps: Record<string, number>;
    evictOneForCapacity: (forServerUuid: string) => Promise<boolean>;
  };

  beforeEach(() => {
    pool = new PoolConstructor();
    internals = pool as never;
    internals.activeSessions = {};
    internals.idleSessions = {};
    internals.sessionToServers = {};
    internals.sessionTimestamps = {};
  });

  it("destroys an idle session and frees the slot (preferring a server other than the one being admitted)", async () => {
    const idleSelf = makeFakeClient();
    const idleOther = makeFakeClient();
    internals.idleSessions["server-1"] = idleSelf as never;
    internals.idleSessions["server-2"] = idleOther as never;

    const freed = await internals.evictOneForCapacity("server-1");

    expect(freed).toBe(true);
    // Evicts server-2's idle (not the server we're admitting); destroys it.
    expect(idleOther.cleanup).toHaveBeenCalledTimes(1);
    expect(internals.idleSessions["server-2"]).toBeUndefined();
    expect(internals.idleSessions["server-1"]).toBe(idleSelf);
  });

  it("falls back to the only idle slot even if it's the admitted server's", async () => {
    const idleSelf = makeFakeClient();
    internals.idleSessions["server-1"] = idleSelf as never;

    const freed = await internals.evictOneForCapacity("server-1");

    expect(freed).toBe(true);
    expect(idleSelf.cleanup).toHaveBeenCalledTimes(1);
    expect(internals.idleSessions["server-1"]).toBeUndefined();
  });

  it("destroys the oldest-touched active connection when no idle slots exist", async () => {
    const cOld = makeFakeClient();
    const cNew = makeFakeClient();
    internals.activeSessions["session-old"] = { "server-2": cOld as never };
    internals.activeSessions["session-new"] = { "server-3": cNew as never };
    internals.sessionToServers["session-old"] = new Set(["server-2"]);
    internals.sessionToServers["session-new"] = new Set(["server-3"]);
    internals.sessionTimestamps["session-old"] = 1000;
    internals.sessionTimestamps["session-new"] = 2000;

    const freed = await internals.evictOneForCapacity("server-1");

    expect(freed).toBe(true);
    // Oldest (session-old) destroyed; newer untouched.
    expect(cOld.cleanup).toHaveBeenCalledTimes(1);
    expect(cNew.cleanup).not.toHaveBeenCalled();
    expect(
      internals.activeSessions["session-old"]?.["server-2"],
    ).toBeUndefined();
    expect(internals.sessionToServers["session-old"]?.has("server-2")).toBe(
      false,
    );
    expect(internals.activeSessions["session-new"]?.["server-3"]).toBe(cNew);
  });

  it("never evicts the server being admitted, and returns false when nothing else is evictable", async () => {
    const cSelf = makeFakeClient();
    internals.activeSessions["session-A"] = { "server-1": cSelf as never };
    internals.sessionToServers["session-A"] = new Set(["server-1"]);
    internals.sessionTimestamps["session-A"] = 1000;

    const freed = await internals.evictOneForCapacity("server-1");

    expect(freed).toBe(false);
    expect(cSelf.cleanup).not.toHaveBeenCalled();
    expect(internals.activeSessions["session-A"]?.["server-1"]).toBe(cSelf);
  });

  it("returns false when the pool is empty (nothing to evict)", async () => {
    const freed = await internals.evictOneForCapacity("server-1");
    expect(freed).toBe(false);
  });
});

// -------------------------------------------------------------------
// Refusal wording at the cap
//
// `canCreateConnection` used to log "Connection limit reached ...
// Refusing to create new connection." itself, BEFORE createNewConnection
// ran evictOneForCapacity. A connection that eviction then admitted
// therefore read as a refusal in the logs, and an operator grepping
// "Refusing" during an incident saw refusals that never happened. The
// refusal line now fires only once eviction has failed (or a concurrent
// creator re-filled the freed slot). The "Pool at cap" WARN from
// evictOneForCapacity is the saturation signal and must stay.
// -------------------------------------------------------------------
describe("McpServerPool.createNewConnection: refusal logged only when eviction fails", () => {
  type CapInternals = {
    activeSessions: Record<string, Record<string, FakeClient>>;
    idleSessions: Record<string, FakeClient>;
    sessionToServers: Record<string, Set<string>>;
    sessionTimestamps: Record<string, number>;
    maxTotalConnections: number;
    evictOneForCapacity: (forServerUuid: string) => Promise<boolean>;
    createNewConnection: (params: {
      uuid: string;
      name: string;
    }) => Promise<unknown>;
  };

  let pool: McpServerPool;
  let internals: CapInternals;
  let connectMock: ReturnType<typeof vi.fn>;
  let warnSpy: MockInstance<typeof logger.warn>;

  const warnMessages = (): string[] =>
    warnSpy.mock.calls.map((call) => String(call[0]));
  const refusalLines = (): string[] =>
    warnMessages().filter((m) => m.includes("Refusing to create"));
  const skipLines = (): string[] =>
    warnMessages().filter((m) => m.startsWith("Skipping connection"));
  const poolAtCapLines = (): string[] =>
    warnMessages().filter((m) => m.startsWith("Pool at cap"));

  beforeEach(async () => {
    pool = new PoolConstructor();
    internals = pool as never;
    internals.activeSessions = {};
    internals.idleSessions = {};
    internals.sessionToServers = {};
    internals.sessionTimestamps = {};
    connectMock = (await import("./client"))
      .connectMetaMcpClient as unknown as ReturnType<typeof vi.fn>;
    connectMock.mockReset();
    connectMock.mockResolvedValue({ client: {}, cleanup: vi.fn() });
    warnSpy = vi.spyOn(logger, "warn").mockImplementation(() => {});
  });

  afterEach(() => {
    warnSpy.mockRestore();
  });

  it("logs no refusal and no skip when evicting an idle session admits the connection", async () => {
    internals.maxTotalConnections = 2;
    const idleOther = makeFakeClient();
    internals.idleSessions["server-A"] = idleOther as never;
    internals.idleSessions["server-B"] = makeFakeClient() as never;

    const result = await internals.createNewConnection({
      uuid: "server-C",
      name: "backend-c",
    });

    expect(result).toBeDefined();
    expect(connectMock).toHaveBeenCalledTimes(1);
    expect(idleOther.cleanup).toHaveBeenCalledTimes(1);
    expect(refusalLines()).toEqual([]);
    expect(skipLines()).toEqual([]);
    // The saturation signal (METAMCP-POOL-1 soak criterion) is unchanged.
    expect(poolAtCapLines()).toEqual([
      "Pool at cap (2); destroying idle session for server-A to admit server-C",
    ]);
  });

  it("logs no refusal and no skip when evicting an active connection admits the connection", async () => {
    internals.maxTotalConnections = 2;
    const cOld = makeFakeClient();
    internals.activeSessions["session-old"] = { "server-A": cOld as never };
    internals.activeSessions["session-new"] = {
      "server-B": makeFakeClient() as never,
    };
    internals.sessionToServers["session-old"] = new Set(["server-A"]);
    internals.sessionToServers["session-new"] = new Set(["server-B"]);
    internals.sessionTimestamps["session-old"] = 1000;
    internals.sessionTimestamps["session-new"] = 2000;

    const result = await internals.createNewConnection({
      uuid: "server-C",
      name: "backend-c",
    });

    expect(result).toBeDefined();
    expect(cOld.cleanup).toHaveBeenCalledTimes(1);
    expect(refusalLines()).toEqual([]);
    expect(skipLines()).toEqual([]);
    expect(poolAtCapLines()).toEqual([
      "Pool at cap (2) with no idle slots; destroying oldest active connection session-old/server-A to admit server-C",
    ]);
  });

  it("logs nothing below the cap", async () => {
    internals.maxTotalConnections = 5;
    internals.idleSessions["server-A"] = makeFakeClient() as never;

    const result = await internals.createNewConnection({
      uuid: "server-C",
      name: "backend-c",
    });

    expect(result).toBeDefined();
    expect(warnMessages()).toEqual([]);
  });

  it("treats a NaN cap (malformed MAX_TOTAL_CONNECTIONS) as uncapped: admits, evicts nothing, logs nothing", async () => {
    internals.maxTotalConnections = Number.NaN;
    const idle = makeFakeClient();
    internals.idleSessions["server-A"] = idle as never;

    const result = await internals.createNewConnection({
      uuid: "server-C",
      name: "backend-c",
    });

    expect(result).toBeDefined();
    expect(connectMock).toHaveBeenCalledTimes(1);
    expect(idle.cleanup).not.toHaveBeenCalled();
    expect(warnMessages()).toEqual([]);
  });

  it("logs the refusal with its total/cap context when eviction cannot free a slot", async () => {
    // The only connection at the cap belongs to the server being admitted,
    // and eviction never takes the admitted server's own connection.
    internals.maxTotalConnections = 1;
    const cSelf = makeFakeClient();
    internals.activeSessions["session-A"] = { "server-C": cSelf as never };
    internals.sessionToServers["session-A"] = new Set(["server-C"]);
    internals.sessionTimestamps["session-A"] = 1000;
    const realEvict = internals.evictOneForCapacity.bind(pool);
    const evictSpy = vi.fn(realEvict);
    internals.evictOneForCapacity = evictSpy;

    const result = await internals.createNewConnection({
      uuid: "server-C",
      name: "backend-c",
    });

    expect(result).toBeUndefined();
    expect(connectMock).not.toHaveBeenCalled();
    expect(cSelf.cleanup).not.toHaveBeenCalled();
    expect(refusalLines()).toEqual([
      "Connection limit reached: 1/1. Refusing to create new connection.",
    ]);
    expect(skipLines()).toEqual([
      "Skipping connection for server backend-c (server-C) - connection limit reached",
    ]);
    expect(poolAtCapLines()).toEqual([]);

    // The refusal is a verdict on a failed eviction, so it must be logged
    // AFTER eviction was attempted, never before it.
    expect(evictSpy).toHaveBeenCalledTimes(1);
    const refusalCallIndex = warnMessages().findIndex((m) =>
      m.includes("Refusing to create"),
    );
    expect(evictSpy.mock.invocationCallOrder[0]).toBeLessThan(
      warnSpy.mock.invocationCallOrder[refusalCallIndex],
    );
  });

  it("logs the refusal when eviction frees a slot but a concurrent creator re-fills it", async () => {
    // evictOneForCapacity awaits the victim's cleanup, so another creator
    // can take the freed slot before createNewConnection re-checks. The
    // connection really is refused in that case, and the log must say so.
    internals.maxTotalConnections = 1;
    internals.idleSessions["server-A"] = makeFakeClient() as never;
    const realEvict = internals.evictOneForCapacity.bind(pool);
    internals.evictOneForCapacity = vi.fn(async (forServerUuid: string) => {
      const freed = await realEvict(forServerUuid);
      internals.idleSessions["server-late"] = makeFakeClient() as never;
      return freed;
    });

    const result = await internals.createNewConnection({
      uuid: "server-C",
      name: "backend-c",
    });

    expect(result).toBeUndefined();
    expect(connectMock).not.toHaveBeenCalled();
    expect(refusalLines()).toEqual([
      "Connection limit reached: 1/1. Refusing to create new connection.",
    ]);
    expect(skipLines()).toHaveLength(1);
    expect(poolAtCapLines()).toHaveLength(1);
  });
});

describe("McpServerPool.checkActiveSessionHealth — zombie active-connection sweep", () => {
  // Active StreamableHTTP connections to a swapped backend container die
  // silently (no socket, no onclose/onerror). At the per-server cap every
  // slot is active, so the idle health check sees nothing and the
  // cap-reuse branch in getSession serves the zombies forever
  // (the zero-tool outage). The sweep pings distinct active clients and
  // cascade-invalidates after two consecutive failed sweeps.

  type PingableFakeClient = FakeClient & {
    client: { ping: ReturnType<typeof vi.fn> };
  };

  function makePingableClient(alive: boolean): PingableFakeClient {
    const fake = makeFakeClient() as PingableFakeClient;
    fake.client = {
      ping: alive
        ? vi.fn().mockResolvedValue({})
        : vi.fn().mockRejectedValue(new Error("Not connected")),
    };
    return fake;
  }

  let pool: McpServerPool;
  let internals: {
    activeSessions: Record<string, Record<string, PingableFakeClient>>;
    idleSessions: Record<string, PingableFakeClient>;
    sessionToServers: Record<string, Set<string>>;
    creatingIdleSessions: Set<string>;
    serverParamsCache: Record<string, unknown>;
    activePingFailures: Record<string, number>;
    checkActiveSessionHealth: () => Promise<void>;
  };

  beforeEach(() => {
    pool = new PoolConstructor();

    internals = pool as never;
    internals.activeSessions = {};
    internals.idleSessions = {};
    internals.sessionToServers = {};
    internals.creatingIdleSessions = new Set();
    internals.serverParamsCache = {};
    internals.activePingFailures = {};
  });

  it("leaves healthy active connections alone and clears the failure counter", async () => {
    const healthy = makePingableClient(true);
    internals.activeSessions["session-A"] = { "server-1": healthy };
    internals.sessionToServers["session-A"] = new Set(["server-1"]);
    internals.activePingFailures["server-1"] = 1; // prior strike

    await internals.checkActiveSessionHealth();

    expect(healthy.client.ping).toHaveBeenCalledTimes(1);
    expect(healthy.cleanup).not.toHaveBeenCalled();
    expect(internals.activePingFailures["server-1"]).toBeUndefined();
    expect(internals.activeSessions["session-A"]["server-1"]).toBe(healthy);
  });

  it("first failed sweep is strike one — no eviction yet", async () => {
    const dead = makePingableClient(false);
    internals.activeSessions["session-A"] = { "server-1": dead };
    internals.sessionToServers["session-A"] = new Set(["server-1"]);

    await internals.checkActiveSessionHealth();

    expect(dead.cleanup).not.toHaveBeenCalled();
    expect(internals.activePingFailures["server-1"]).toBe(1);
    expect(internals.activeSessions["session-A"]["server-1"]).toBe(dead);
  });

  it("second consecutive failed sweep cascade-invalidates every slot for the server", async () => {
    const deadA = makePingableClient(false);
    const deadB = makePingableClient(false);
    internals.activeSessions["session-A"] = { "server-1": deadA };
    internals.activeSessions["session-B"] = { "server-1": deadB };
    internals.sessionToServers["session-A"] = new Set(["server-1"]);
    internals.sessionToServers["session-B"] = new Set(["server-1"]);

    await internals.checkActiveSessionHealth(); // strike 1
    await internals.checkActiveSessionHealth(); // strike 2 → evict

    expect(deadA.cleanup).toHaveBeenCalledTimes(1);
    expect(deadB.cleanup).toHaveBeenCalledTimes(1);
    expect(internals.activeSessions["session-A"]?.["server-1"]).toBeUndefined();
    expect(internals.activeSessions["session-B"]?.["server-1"]).toBeUndefined();
    expect(internals.activePingFailures["server-1"]).toBeUndefined();
  });

  it("a healthy sweep between failures resets the strike counter", async () => {
    const flaky = makePingableClient(false);
    internals.activeSessions["session-A"] = { "server-1": flaky };
    internals.sessionToServers["session-A"] = new Set(["server-1"]);

    await internals.checkActiveSessionHealth(); // strike 1
    flaky.client.ping = vi.fn().mockResolvedValue({}); // backend recovers
    await internals.checkActiveSessionHealth(); // healthy → reset
    flaky.client.ping = vi.fn().mockRejectedValue(new Error("Not connected"));
    await internals.checkActiveSessionHealth(); // strike 1 again, NOT 2

    expect(flaky.cleanup).not.toHaveBeenCalled();
    expect(internals.activePingFailures["server-1"]).toBe(1);
  });

  it("pings a cap-reuse-shared client once, not once per session", async () => {
    const shared = makePingableClient(true);
    internals.activeSessions["session-A"] = { "server-1": shared };
    internals.activeSessions["session-B"] = { "server-1": shared };
    internals.activeSessions["session-C"] = { "server-1": shared };

    await internals.checkActiveSessionHealth();

    expect(shared.client.ping).toHaveBeenCalledTimes(1);
  });

  it("only invalidates the failing server, not its healthy neighbors", async () => {
    const dead = makePingableClient(false);
    const healthy = makePingableClient(true);
    internals.activeSessions["session-A"] = {
      "server-dead": dead,
      "server-ok": healthy,
    };
    internals.sessionToServers["session-A"] = new Set([
      "server-dead",
      "server-ok",
    ]);

    await internals.checkActiveSessionHealth(); // strike 1
    await internals.checkActiveSessionHealth(); // strike 2 → evict dead only

    expect(dead.cleanup).toHaveBeenCalledTimes(1);
    expect(healthy.cleanup).not.toHaveBeenCalled();
    expect(internals.activeSessions["session-A"]["server-ok"]).toBe(healthy);
  });

  it("closes only the connection that stayed silent, and tells only its sessions", async () => {
    const silent = makePingableClient(false);
    const healthy = makePingableClient(true);
    const told = { silent: vi.fn(), healthy: vi.fn() };
    silent.listChangedSubscribers.add(told.silent);
    healthy.listChangedSubscribers.add(told.healthy);
    // Two sessions hold the silent one, a third holds the healthy one.
    for (const sid of ["session-A", "session-B"]) {
      internals.activeSessions[sid] = { "server-1": silent };
      internals.sessionToServers[sid] = new Set(["server-1"]);
    }
    internals.activeSessions["session-C"] = { "server-1": healthy };
    internals.sessionToServers["session-C"] = new Set(["server-1"]);

    await internals.checkActiveSessionHealth();
    expect(silent.cleanup).not.toHaveBeenCalled();
    await internals.checkActiveSessionHealth();

    expect(silent.cleanup).toHaveBeenCalledTimes(1);
    expect(told.silent).toHaveBeenCalledTimes(1);
    for (const sid of ["session-A", "session-B"]) {
      expect(internals.activeSessions[sid]["server-1"]).toBeUndefined();
      expect(internals.sessionToServers[sid].has("server-1")).toBe(false);
    }
    // Closing this one would cut the calls running on it.
    expect(healthy.cleanup).not.toHaveBeenCalled();
    expect(told.healthy).not.toHaveBeenCalled();
    expect(internals.activeSessions["session-C"]["server-1"]).toBe(healthy);
    expect(internals.activePingFailures["server-1"]).toBeUndefined();
  });

  it("counts silence per connection: two different ones missing one check each close nothing", async () => {
    const first = makePingableClient(false);
    const second = makePingableClient(true);
    internals.activeSessions["session-A"] = { "server-1": first };
    internals.activeSessions["session-B"] = { "server-1": second };

    await internals.checkActiveSessionHealth();
    first.client.ping = vi.fn().mockResolvedValue({});
    second.client.ping = vi.fn().mockRejectedValue(new Error("timed out"));
    await internals.checkActiveSessionHealth();

    expect(first.cleanup).not.toHaveBeenCalled();
    expect(second.cleanup).not.toHaveBeenCalled();
    expect(internals.activePingFailures["server-1"]).toBe(1);
  });

  it.each([
    ["an answer", () => vi.fn().mockResolvedValue({})],
    [
      "an answered -32601",
      () =>
        vi
          .fn()
          .mockRejectedValue(
            new McpError(ErrorCode.MethodNotFound, "Method not found"),
          ),
    ],
  ])(
    "forgets a strike once the connection gives %s as the idle spare",
    async (_what, answering) => {
      const connection = makePingableClient(false);
      internals.activeSessions["session-A"] = { "server-1": connection };
      await internals.checkActiveSessionHealth(); // strike 1

      // Its session leaves, it is kept as the spare, and there it answers.
      delete internals.activeSessions["session-A"];
      internals.idleSessions["server-1"] = connection;
      connection.client.ping = answering();
      await (
        pool as never as { checkIdleSessionHealth: () => Promise<void> }
      ).checkIdleSessionHealth();

      // A new session takes it, and its first miss is a first miss.
      delete internals.idleSessions["server-1"];
      internals.activeSessions["session-B"] = { "server-1": connection };
      connection.client.ping = vi.fn().mockRejectedValue(new Error("silent"));
      await internals.checkActiveSessionHealth();

      expect(connection.cleanup).not.toHaveBeenCalled();
      expect(internals.activePingFailures["server-1"]).toBe(1);
    },
  );

  it("closes every silent connection together when none answers, also one opened since the first check", async () => {
    const old = makePingableClient(false);
    const recent = makePingableClient(false);
    internals.activeSessions["session-A"] = { "server-1": old };
    await internals.checkActiveSessionHealth();
    internals.activeSessions["session-B"] = { "server-1": recent };

    await internals.checkActiveSessionHealth();

    expect(old.cleanup).toHaveBeenCalledTimes(1);
    expect(recent.cleanup).toHaveBeenCalledTimes(1);
  });

  it("asks a silent connection once more before counting it, so a gateway that was held up counts nothing", async () => {
    const late = makePingableClient(true);
    late.client.ping = vi
      .fn()
      .mockRejectedValueOnce(new Error("timed out"))
      .mockResolvedValue({});
    internals.activeSessions["session-A"] = { "server-1": late };

    await internals.checkActiveSessionHealth();

    expect(late.client.ping).toHaveBeenCalledTimes(2);
    expect(internals.activePingFailures["server-1"]).toBeUndefined();
  });

  it("does not close a connection another path replaced while the pings ran", async () => {
    const old = makePingableClient(false);
    const replacement = makePingableClient(true);
    internals.activeSessions["session-A"] = { "server-1": old };
    await internals.checkActiveSessionHealth();
    old.client.ping = vi.fn().mockImplementation(async () => {
      internals.activeSessions["session-A"]["server-1"] = replacement;
      throw new Error("Not connected");
    });

    await internals.checkActiveSessionHealth();

    expect(old.cleanup).not.toHaveBeenCalled();
    expect(replacement.cleanup).not.toHaveBeenCalled();
    expect(internals.activeSessions["session-A"]["server-1"]).toBe(replacement);
  });

  it("does not start a check while the previous one still waits", async () => {
    vi.useFakeTimers();
    try {
      const timed = new PoolConstructor() as never as {
        checkIdleSessionHealth: () => Promise<void>;
        cleanupAll: () => Promise<void>;
      };
      let release!: () => void;
      const check = vi
        .spyOn(timed, "checkIdleSessionHealth")
        .mockImplementation(() => new Promise((done) => (release = done)));

      await vi.advanceTimersByTimeAsync(180_000);
      expect(check).toHaveBeenCalledTimes(1);
      release();
      await vi.advanceTimersByTimeAsync(60_000);
      expect(check).toHaveBeenCalledTimes(2);
      release();
      await timed.cleanupAll();
    } finally {
      vi.useRealTimers();
    }
  });

  it("MCP_ACTIVE_HEALTH_CHECK=false disables the sweep from the timer path", async () => {
    const prev = process.env.MCP_ACTIVE_HEALTH_CHECK;
    process.env.MCP_ACTIVE_HEALTH_CHECK = "false";
    try {
      const gatedPool = new PoolConstructor();
      const gated = gatedPool as never as typeof internals;
      gated.activeSessions = {};
      gated.idleSessions = {};
      gated.sessionToServers = {};
      gated.creatingIdleSessions = new Set();
      gated.serverParamsCache = {};
      gated.activePingFailures = {};

      const dead = makePingableClient(false);
      gated.activeSessions["session-A"] = { "server-1": dead };

      await (
        gatedPool as never as { checkIdleSessionHealth: () => Promise<void> }
      ).checkIdleSessionHealth();
      await (
        gatedPool as never as { checkIdleSessionHealth: () => Promise<void> }
      ).checkIdleSessionHealth();

      expect(dead.client.ping).not.toHaveBeenCalled();
      expect(dead.cleanup).not.toHaveBeenCalled();
    } finally {
      if (prev === undefined) {
        delete process.env.MCP_ACTIVE_HEALTH_CHECK;
      } else {
        process.env.MCP_ACTIVE_HEALTH_CHECK = prev;
      }
    }
  });
});

describe("McpServerPool idle rebuild", () => {
  it("recreates an idle session for a known server that has none", async () => {
    const pool = new PoolConstructor();
    const createIdleSpy = vi.fn();
    const internals = pool as never as {
      serverParamsCache: Record<string, unknown>;
      createIdleSessionAsync: unknown;
      checkIdleSessionHealth: () => Promise<void>;
    };
    internals.serverParamsCache = {
      "server-1": { uuid: "server-1", name: "backend" },
    };
    internals.createIdleSessionAsync = createIdleSpy;

    await internals.checkIdleSessionHealth();

    expect(createIdleSpy).toHaveBeenCalledWith(
      "server-1",
      internals.serverParamsCache["server-1"],
      undefined,
      expect.any(Function), // counts a failed dial for the refill's backoff
    );
    await pool.cleanupAll();
  });
});

describe("McpServerPool connect-failure stamp — /health/upstream truthfulness", () => {
  // The pool stamps every failed connect attempt and clears the stamp on
  // success; the endpoint reads it via getPoolStatus. Without it a
  // hard-down backend reads `reachable: true` on /health/upstream forever.

  type StampInternals = {
    lastConnectFailureAt: Record<string, number>;
    serverLastSuccessAt: Record<string, number>;
    serverParamsCache: Record<string, unknown>;
    createNewConnection: (
      params: { uuid: string; name: string },
      namespaceUuid?: string,
    ) => Promise<unknown>;
    markServerSuccess: (serverUuid: string) => void;
  };

  let pool: McpServerPool;
  let internals: StampInternals;
  let connectMock: ReturnType<typeof vi.fn>;

  beforeEach(async () => {
    pool = new PoolConstructor();
    internals = pool as never;
    connectMock = (await import("./client"))
      .connectMetaMcpClient as unknown as ReturnType<typeof vi.fn>;
    connectMock.mockReset();
  });

  it("stamps lastConnectFailureAt when connectMetaMcpClient resolves undefined", async () => {
    connectMock.mockResolvedValue(undefined);

    const result = await internals.createNewConnection({
      uuid: "server-down",
      name: "down-backend",
    });

    expect(result).toBeUndefined();
    expect(internals.lastConnectFailureAt["server-down"]).toBeTypeOf("number");
  });

  it("clears the failure stamp on a successful connect", async () => {
    internals.lastConnectFailureAt["server-flap"] = 12345;
    connectMock.mockResolvedValue({ client: {}, cleanup: vi.fn() });

    const result = await internals.createNewConnection({
      uuid: "server-flap",
      name: "flapping-backend",
    });

    expect(result).toBeDefined();
    expect(internals.lastConnectFailureAt["server-flap"]).toBeUndefined();
    expect(internals.serverLastSuccessAt["server-flap"]).toBeTypeOf("number");
  });

  it("exposes failure/success stamps via getPoolStatus", () => {
    internals.lastConnectFailureAt["server-a"] = 111;
    internals.serverLastSuccessAt["server-b"] = 222;

    const status = pool.getPoolStatus();

    expect(status.lastConnectFailureAt).toEqual({ "server-a": 111 });
    expect(status.lastConnectSuccessAt).toEqual({ "server-b": 222 });
    expect(status.pingFailures).toEqual({});
  });

  it("getPoolStatus returns copies, not live references", () => {
    internals.lastConnectFailureAt["server-a"] = 111;

    const status = pool.getPoolStatus();
    const stamps = status.lastConnectFailureAt as Record<string, number>;
    stamps["server-a"] = 999;

    expect(internals.lastConnectFailureAt["server-a"]).toBe(111);
  });
});

// -------------------------------------------------------------------
// Periodic tool-definition sweep (Track A2)
//
// Prod backends deliver tool updates as container replaces that kill the
// process, and the SDK standalone GET stream (the only push channel) dies
// and exhausts its auto-reconnect before the replacement boots — so no
// push notification survives an update. The sweep is the pull signal: it
// re-lists tools over an existing pooled connection and compares the
// full-definition hash (Track A3) against a baseline the SWEEP ITSELF
// owns (`toolsSweepLastHash`), never `toolsSyncCache`. Review findings
// (2026-07-14) on the first cut, which compared against `toolsSyncCache`
// directly:
//   - Finding 1 (high): an idle-only server has zero
//     `listChangedSubscribers`, so the invalidation fan-out reaches no
//     one and `toolsSyncCache` never updates downstream. Comparing
//     against that frozen cache re-detected the SAME already-handled
//     change every ~60s tick, forever — invalidate → health-check timer
//     recreates the idle connection → re-detect — on exactly the
//     Watchtower-replace scenario the sweep targets.
//   - Finding 2 (medium): `tools.impl.sync` overwrites `toolsSyncCache`
//     with the namespace-FILTERED tool set whenever
//     `filterOutOverrideTools` drops a tool, while the sweep always lists
//     the UNFILTERED set — a permanent false-drift mismatch even for
//     servers with active consumers.
// A sweep-owned baseline (seed silently on first observation, update on
// every tick, invalidate only when the new hash differs from the sweep's
// OWN prior observation) makes both impossible: it always compares
// unfiltered-vs-unfiltered, and updating immediately on detection makes
// the invalidate fire exactly once per real change.
// -------------------------------------------------------------------
describe("McpServerPool.sweepToolDefinitions — periodic tools/list drift sweep", () => {
  type RequestableFakeClient = FakeClient & {
    client: { request: ReturnType<typeof vi.fn> };
  };

  type SweepTool = {
    name: string;
    description?: string | null;
    inputSchema?: unknown;
  };

  // A fake ConnectedClient whose tools/list returns `tools` in a single
  // (unpaginated) page. The sweep passes ListToolsResultSchema + a timeout
  // to request(); the mock ignores both and returns the shape directly.
  function makeRequestableClient(tools: SweepTool[]): RequestableFakeClient {
    const fake = makeFakeClient() as RequestableFakeClient;
    fake.client = {
      request: vi.fn().mockResolvedValue({ tools, nextCursor: undefined }),
    };
    return fake;
  }

  const baseline: SweepTool[] = [
    { name: "search", description: "old", inputSchema: { type: "object" } },
  ];
  // Same name + schema, reworded description — the exact drift name-only
  // hashing missed and A3's full-def hash now catches.
  const drifted: SweepTool[] = [
    { name: "search", description: "NEW", inputSchema: { type: "object" } },
  ];

  let pool: McpServerPool;
  let internals: {
    activeSessions: Record<string, Record<string, RequestableFakeClient>>;
    idleSessions: Record<string, RequestableFakeClient>;
    serverParamsCache: Record<string, unknown>;
    toolsSweepInProgress: boolean;
    toolsSweepLastHash: Record<string, string>;
    sweepToolDefinitions: () => Promise<void>;
    announceToolsChanged: (serverUuid: string) => number;
  };

  beforeEach(() => {
    toolsSyncCache.clear();
    pool = new PoolConstructor();
    internals = pool as never;
    internals.activeSessions = {};
    internals.idleSessions = {};
    internals.serverParamsCache = {};
  });

  afterEach(() => {
    vi.restoreAllMocks();
    // Stop the real interval this pool started so it can't fire mid-suite.
    void pool.cleanupAll();
  });

  it("seeds silently on first observation — nothing is announced from the seed tick", async () => {
    // No toolsSyncCache entry either — proves the sweep no longer gates on
    // (or needs) the shared cache to decide whether to re-list a server.
    const client = makeRequestableClient(baseline);
    internals.activeSessions["session-A"] = { "server-1": client };
    const announce = vi.spyOn(internals, "announceToolsChanged");

    await internals.sweepToolDefinitions();

    expect(client.client.request).toHaveBeenCalledTimes(1);
    expect(announce).not.toHaveBeenCalled();
    expect(internals.toolsSweepLastHash["server-1"]).toBeDefined();
  });

  it("fires on the tick where the listed tools actually change, not the seed tick", async () => {
    const client = makeRequestableClient(baseline);
    internals.activeSessions["session-A"] = { "server-1": client };
    const announce = vi.spyOn(internals, "announceToolsChanged");

    await internals.sweepToolDefinitions(); // seed, no fire
    expect(announce).not.toHaveBeenCalled();

    client.client.request = vi
      .fn()
      .mockResolvedValue({ tools: drifted, nextCursor: undefined });
    await internals.sweepToolDefinitions(); // real change → fire

    expect(announce).toHaveBeenCalledTimes(1);
    expect(announce).toHaveBeenCalledWith("server-1");
  });

  it("tells every session about a change once and closes none of their connections", async () => {
    const first = makeRequestableClient(baseline);
    const second = makeRequestableClient(baseline);
    const other = makeRequestableClient(baseline);
    const told = { a: vi.fn(), b: vi.fn(), c: vi.fn(), other: vi.fn() };
    // Two sessions share the first connection, a third holds its own, and a
    // fourth is on another server.
    first.listChangedSubscribers.add(told.a).add(told.b);
    second.listChangedSubscribers.add(told.c);
    other.listChangedSubscribers.add(told.other);
    internals.activeSessions["session-A"] = { "server-1": first };
    internals.activeSessions["session-B"] = { "server-1": first };
    internals.activeSessions["session-C"] = { "server-1": second };
    internals.activeSessions["session-D"] = { "server-2": other };

    await internals.sweepToolDefinitions(); // seed

    first.client.request = vi
      .fn()
      .mockResolvedValue({ tools: drifted, nextCursor: undefined });
    await internals.sweepToolDefinitions();
    await internals.sweepToolDefinitions(); // unchanged since: quiet

    expect(told.a).toHaveBeenCalledTimes(1);
    expect(told.b).toHaveBeenCalledTimes(1);
    expect(told.c).toHaveBeenCalledTimes(1);
    expect(told.other).not.toHaveBeenCalled();
    // A closed connection would cut the calls running on it.
    expect(first.cleanup).not.toHaveBeenCalled();
    expect(second.cleanup).not.toHaveBeenCalled();
    expect(internals.activeSessions["session-C"]["server-1"]).toBe(second);
    // Still subscribed, so the next change reaches them too.
    first.client.request = vi
      .fn()
      .mockResolvedValue({ tools: baseline, nextCursor: undefined });
    await internals.sweepToolDefinitions();
    expect(told.c).toHaveBeenCalledTimes(2);
  });

  it("a subscriber that throws or rejects does not keep the others from hearing", async () => {
    const client = makeRequestableClient(baseline);
    const heard = vi.fn();
    client.listChangedSubscribers
      .add(() => {
        throw new Error("sync");
      })
      .add(() => Promise.reject(new Error("async")))
      .add(heard);
    internals.activeSessions["session-A"] = { "server-1": client };
    await internals.sweepToolDefinitions();
    client.client.request = vi
      .fn()
      .mockResolvedValue({ tools: drifted, nextCursor: undefined });

    await internals.sweepToolDefinitions();

    expect(heard).toHaveBeenCalledTimes(1);
  });

  it("is a no-op across ticks when tools are unchanged", async () => {
    const client = makeRequestableClient(baseline);
    internals.activeSessions["session-A"] = { "server-1": client };
    const announce = vi.spyOn(internals, "announceToolsChanged");

    await internals.sweepToolDefinitions();
    await internals.sweepToolDefinitions();
    await internals.sweepToolDefinitions();

    expect(client.client.request).toHaveBeenCalledTimes(3);
    expect(announce).not.toHaveBeenCalled();
  });

  it("isolates a per-server tools/list failure and still fires for its neighbor's real change", async () => {
    const bad = makeRequestableClient(baseline);
    const good = makeRequestableClient(baseline);
    internals.activeSessions["session-A"] = {
      "server-bad": bad,
      "server-good": good,
    };
    const announce = vi.spyOn(internals, "announceToolsChanged");

    await internals.sweepToolDefinitions(); // both seed

    bad.client.request = vi.fn().mockRejectedValue(new Error("mid-restart"));
    good.client.request = vi
      .fn()
      .mockResolvedValue({ tools: drifted, nextCursor: undefined });

    await expect(internals.sweepToolDefinitions()).resolves.not.toThrow();

    expect(announce).toHaveBeenCalledWith("server-good");
    expect(announce).not.toHaveBeenCalledWith("server-bad");
    // The failed server's baseline is untouched (never re-hashed), not
    // corrupted by the failed attempt.
    expect(internals.toolsSweepLastHash["server-bad"]).toBe(
      toolsSyncCache.hashTools(baseline),
    );
  });

  it("skips an overlapping tick while a sweep is still in flight", async () => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const client = makeRequestableClient(baseline);
    client.client.request = vi.fn().mockImplementation(async () => {
      await gate; // hang until released to hold the first sweep open
      return { tools: baseline, nextCursor: undefined };
    });
    internals.activeSessions["session-A"] = { "server-1": client };

    const first = internals.sweepToolDefinitions(); // starts, hangs on request
    await internals.sweepToolDefinitions(); // second tick → guard skips it

    // The second call returned without issuing its own tools/list.
    expect(client.client.request).toHaveBeenCalledTimes(1);

    release();
    await first;
    expect(client.client.request).toHaveBeenCalledTimes(1);
  });

  it("uses an idle connection when the server has no active slot", async () => {
    const idle = makeRequestableClient(baseline);
    internals.idleSessions["server-1"] = idle;
    const announce = vi.spyOn(internals, "announceToolsChanged");

    await internals.sweepToolDefinitions(); // seed
    expect(announce).not.toHaveBeenCalled();

    idle.client.request = vi
      .fn()
      .mockResolvedValue({ tools: drifted, nextCursor: undefined });
    await internals.sweepToolDefinitions(); // real change → fire

    expect(idle.client.request).toHaveBeenCalledTimes(1);
    expect(announce).toHaveBeenCalledWith("server-1");
  });

  // -----------------------------------------------------------------
  // Review-requested regression coverage (2026-07-14)
  // -----------------------------------------------------------------

  it("(a) multi-tick idle-only, zero subscribers: one real change produces exactly ONE announcement, quiet after", async () => {
    // Idle-only: no active session, and makeFakeClient()'s
    // listChangedSubscribers set is empty — the exact Finding 1 shape.
    // With the OLD toolsSyncCache-compared design this would refire every
    // tick forever because nothing ever updates the shared cache for an
    // idle-only server.
    const idle = makeRequestableClient(baseline);
    internals.idleSessions["server-1"] = idle;
    const announce = vi.spyOn(internals, "announceToolsChanged");

    await internals.sweepToolDefinitions(); // tick 1: seed, no fire
    expect(announce).not.toHaveBeenCalled();

    idle.client.request = vi
      .fn()
      .mockResolvedValue({ tools: drifted, nextCursor: undefined });
    await internals.sweepToolDefinitions(); // tick 2: the one real change
    expect(announce).toHaveBeenCalledTimes(1);

    // Tools stay drifted (unchanged from tick 2's observation) for every
    // subsequent tick — no downstream consumer ever touches toolsSyncCache
    // since there are no subscribers to notify.
    await internals.sweepToolDefinitions(); // tick 3
    await internals.sweepToolDefinitions(); // tick 4
    await internals.sweepToolDefinitions(); // tick 5

    expect(announce).toHaveBeenCalledTimes(1);
  });

  it("(b) baseline independence: a stale/filtered toolsSyncCache entry does not cause the sweep to fire when the listed set is unchanged", async () => {
    // Simulates tools.impl.sync (Finding 2): the shared cache holds a
    // namespace-FILTERED hash that permanently disagrees with the
    // UNFILTERED set the sweep lists. If the sweep compared against
    // toolsSyncCache this would read as permanent drift on every tick.
    const filteredAway: SweepTool[] = []; // e.g. every tool got filtered out
    toolsSyncCache.update("server-1", filteredAway);
    expect(toolsSyncCache.hasChanged("server-1", baseline)).toBe(true); // sanity: shared cache disagrees

    const client = makeRequestableClient(baseline);
    internals.activeSessions["session-A"] = { "server-1": client };
    const announce = vi.spyOn(internals, "announceToolsChanged");

    await internals.sweepToolDefinitions(); // seed
    await internals.sweepToolDefinitions(); // same unfiltered tools again
    await internals.sweepToolDefinitions(); // and again

    expect(client.client.request).toHaveBeenCalledTimes(3);
    expect(announce).not.toHaveBeenCalled();
    // The shared cache's disagreement is untouched by the sweep — proof
    // it never wrote to or read from toolsSyncCache's stateful surface.
    expect(toolsSyncCache.hasChanged("server-1", baseline)).toBe(true);
  });

  it("(c) a non-advancing tools/list cursor trips the pagination guard, and the NEXT tick still runs", async () => {
    const client = makeRequestableClient([]);
    client.client.request = vi.fn().mockResolvedValue({
      tools: [{ name: "stuck", description: "d", inputSchema: {} }],
      nextCursor: "same-cursor", // identical every response: non-advancing
    });
    internals.activeSessions["session-A"] = { "server-1": client };

    await expect(internals.sweepToolDefinitions()).resolves.not.toThrow();

    // First request: cursor=undefined -> nextCursor="same-cursor" (no match
    // yet, page 1). Second request: cursor="same-cursor" -> nextCursor=
    // "same-cursor" again (matches the cursor just sent) -> guard trips,
    // pagination stops. Never loops.
    expect(client.client.request).toHaveBeenCalledTimes(2);
    expect(internals.toolsSweepInProgress).toBe(false);

    // The in-flight guard was released cleanly by the completed (not
    // hung) sweep — a subsequent tick runs too, proving no permanent wedge.
    client.client.request.mockClear();
    await internals.sweepToolDefinitions();
    expect(client.client.request).toHaveBeenCalledTimes(2);
  });

  it("caps pagination at the hard page limit even when the cursor keeps advancing", async () => {
    let page = 0;
    const client = makeRequestableClient([]);
    client.client.request = vi.fn().mockImplementation(async () => {
      page++;
      return { tools: [], nextCursor: `page-${page}` }; // always advances, never terminates on its own
    });
    internals.activeSessions["session-A"] = { "server-1": client };

    await expect(internals.sweepToolDefinitions()).resolves.not.toThrow();

    // TOOLS_SWEEP_MAX_PAGES (50) is the backstop for this shape — the
    // non-advancing-cursor check above can't catch an always-different
    // cursor, so a hard cap is the only thing that stops it.
    expect(client.client.request).toHaveBeenCalledTimes(50);
    expect(internals.toolsSweepInProgress).toBe(false);
  });
});

describe("McpServerPool tool-sweep timer lifecycle", () => {
  it("TOOLS_SWEEP_INTERVAL_SECONDS=0 disables the sweep (no timer)", () => {
    const prev = process.env.TOOLS_SWEEP_INTERVAL_SECONDS;
    process.env.TOOLS_SWEEP_INTERVAL_SECONDS = "0";
    try {
      const gatedPool = new PoolConstructor();
      expect(
        (gatedPool as never as { toolsSweepTimer: unknown }).toolsSweepTimer,
      ).toBeNull();
      void gatedPool.cleanupAll();
    } finally {
      if (prev === undefined) {
        delete process.env.TOOLS_SWEEP_INTERVAL_SECONDS;
      } else {
        process.env.TOOLS_SWEEP_INTERVAL_SECONDS = prev;
      }
    }
  });

  it("schedules a timer at the default interval and clears it on cleanupAll (clean shutdown)", async () => {
    const prev = process.env.TOOLS_SWEEP_INTERVAL_SECONDS;
    delete process.env.TOOLS_SWEEP_INTERVAL_SECONDS; // default 60s
    try {
      const timedPool = new PoolConstructor();
      const timerRef = timedPool as never as { toolsSweepTimer: unknown };
      expect(timerRef.toolsSweepTimer).not.toBeNull();

      await timedPool.cleanupAll();

      expect(timerRef.toolsSweepTimer).toBeNull();
    } finally {
      if (prev !== undefined) {
        process.env.TOOLS_SWEEP_INTERVAL_SECONDS = prev;
      }
    }
  });
});

describe("health checks: a -32601 answer to ping is alive (upstream #337)", () => {
  // `ping` is optional in the MCP spec. A backend that does not implement it
  // answers -32601 "Method not found", which is a reply over a working
  // connection. Before this, the idle check recreated such a backend's idle
  // connection every sweep and the active check cascade-invalidated it every
  // second sweep, forever.

  const methodNotFound = () =>
    new McpError(ErrorCode.MethodNotFound, "Method not found");
  const timedOut = () =>
    new McpError(ErrorCode.RequestTimeout, "Request timed out");

  type PingClient = FakeClient & {
    client: { ping: ReturnType<typeof vi.fn> };
  };

  function makeClientRejectingWith(error: unknown): PingClient {
    const fake = makeFakeClient() as PingClient;
    fake.client = { ping: vi.fn().mockRejectedValue(error) };
    return fake;
  }

  let pool: McpServerPool;
  let internals: {
    activeSessions: Record<string, Record<string, PingClient>>;
    idleSessions: Record<string, PingClient>;
    sessionToServers: Record<string, Set<string>>;
    creatingIdleSessions: Set<string>;
    serverParamsCache: Record<string, unknown>;
    activePingFailures: Record<string, number>;
    checkIdleSessionHealth: () => Promise<void>;
    checkActiveSessionHealth: () => Promise<void>;
  };
  let createIdleSpy: ReturnType<typeof vi.fn>;

  beforeEach(async () => {
    pool = new PoolConstructor();
    internals = pool as never;
    internals.activeSessions = {};
    internals.idleSessions = {};
    internals.sessionToServers = {};
    internals.creatingIdleSessions = new Set();
    internals.serverParamsCache = {
      "server-1": { uuid: "server-1", name: "no-ping-backend" },
    };
    internals.activePingFailures = {};
    createIdleSpy = vi.fn();
    (
      pool as never as { createIdleSessionAsync: unknown }
    ).createIdleSessionAsync = createIdleSpy;
  });

  afterEach(async () => {
    await pool.cleanupAll();
  });

  describe("isPingAnsweredError", () => {
    it("is true only for the numeric -32601 the SDK sets on an error response", () => {
      expect(isPingAnsweredError(methodNotFound())).toBe(true);
      expect(isPingAnsweredError({ code: -32601 })).toBe(true);
    });

    it.each([
      ["a timeout", new McpError(ErrorCode.RequestTimeout, "timed out")],
      [
        "a closed connection",
        new McpError(ErrorCode.ConnectionClosed, "closed"),
      ],
      ["a plain Error naming the method", new Error("Method not found")],
      ["a string code", { code: "-32601" }],
      [
        "a timeout whose text mentions ping",
        new Error("timeout waiting for ping response"),
      ],
      ["null", null],
      ["undefined", undefined],
    ])("is false for %s", (_label, error) => {
      expect(isPingAnsweredError(error)).toBe(false);
    });
  });

  describe("idle check", () => {
    it("keeps an idle connection whose backend answered -32601", async () => {
      const idle = makeClientRejectingWith(methodNotFound());
      internals.idleSessions["server-1"] = idle;

      await internals.checkIdleSessionHealth();
      await internals.checkIdleSessionHealth();

      expect(idle.client.ping).toHaveBeenCalledTimes(2);
      expect(internals.idleSessions["server-1"]).toBe(idle);
      expect(idle.cleanup).not.toHaveBeenCalled();
      expect(createIdleSpy).not.toHaveBeenCalled();
    });

    it("still retires and recreates an idle connection whose ping timed out", async () => {
      const idle = makeClientRejectingWith(timedOut());
      internals.idleSessions["server-1"] = idle;

      await internals.checkIdleSessionHealth();

      expect(internals.idleSessions["server-1"]).toBeUndefined();
      expect(idle.cleanup).toHaveBeenCalledTimes(1);
      expect(createIdleSpy).toHaveBeenCalledWith(
        "server-1",
        internals.serverParamsCache["server-1"],
        undefined,
        expect.any(Function),
      );
    });
  });

  describe("active check", () => {
    it("takes no strike and evicts nothing for a -32601 answer", async () => {
      const active = makeClientRejectingWith(methodNotFound());
      internals.activeSessions["session-A"] = { "server-1": active };
      internals.sessionToServers["session-A"] = new Set(["server-1"]);
      internals.activePingFailures["server-1"] = 1; // a prior strike clears

      await internals.checkActiveSessionHealth();
      await internals.checkActiveSessionHealth();

      expect(active.client.ping).toHaveBeenCalledTimes(2);
      expect(internals.activePingFailures["server-1"]).toBeUndefined();
      expect(active.cleanup).not.toHaveBeenCalled();
      expect(internals.activeSessions["session-A"]["server-1"]).toBe(active);
    });

    it("still counts a dead sibling of an answering connection", async () => {
      const answering = makeClientRejectingWith(methodNotFound());
      const dead = makeClientRejectingWith(timedOut());
      internals.activeSessions["session-A"] = { "server-1": answering };
      internals.activeSessions["session-B"] = { "server-1": dead };
      internals.sessionToServers["session-A"] = new Set(["server-1"]);
      internals.sessionToServers["session-B"] = new Set(["server-1"]);

      await internals.checkActiveSessionHealth();

      expect(internals.activePingFailures["server-1"]).toBe(1);
    });
  });
});

// -------------------------------------------------------------------
// tools/list re-notify probe (tools-list-renotify.ts)
//
// A session whose tools/list left a backend out is owed a list_changed once
// that backend lists again. The pool answers "does it list now" over a real
// pooled connection (without moving its ownership), and every successful
// connect tells the watch to probe at once.
// -------------------------------------------------------------------
describe("McpServerPool.probeServerTools — the re-notify probe", () => {
  type ProbeInternals = {
    idleSessions: Record<string, unknown>;
    activeSessions: Record<string, Record<string, unknown>>;
    sessionTimestamps: Record<string, number>;
    maxConnectionsPerServer: number;
    cleanupAllPromise: Promise<void> | null;
    markServerSuccess: (serverUuid: string) => void;
  };

  const params = { uuid: "server-1", name: "ninja" } as never;

  let pool: McpServerPool;
  let internals: ProbeInternals;
  let connectMock: ReturnType<typeof vi.fn>;

  const fakeConnected = (request: ReturnType<typeof vi.fn>) => ({
    client: { request },
    cleanup: vi.fn(async () => undefined),
    listChangedSubscribers: new Set(),
  });

  beforeEach(async () => {
    pool = new PoolConstructor();
    internals = pool as never;
    connectMock = (await import("./client"))
      .connectMetaMcpClient as unknown as ReturnType<typeof vi.fn>;
    connectMock.mockReset();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    void pool.cleanupAll();
  });

  it("connects an idle session when the slot is empty and answers true once tools/list answers", async () => {
    const request = vi.fn().mockResolvedValue({ tools: [] });
    connectMock.mockResolvedValue(fakeConnected(request));

    await expect(pool.probeServerTools(params, "ns-1")).resolves.toBe(true);

    expect(connectMock).toHaveBeenCalledTimes(1);
    expect(request).toHaveBeenCalledTimes(1);
    expect(request.mock.calls[0][0]).toEqual({
      method: "tools/list",
      params: {},
    });
    // Bounded, so a slow backend cannot hold the probe loop.
    expect(request.mock.calls[0][2]).toEqual({ timeout: 10000 });
    // The connection stays pooled as the idle slot for the re-list to use.
    expect(internals.idleSessions["server-1"]).toBeDefined();
    expect(internals.activeSessions).toEqual({});
  });

  it("reuses an existing idle connection without connecting", async () => {
    const request = vi.fn().mockResolvedValue({ tools: [] });
    internals.idleSessions["server-1"] = fakeConnected(request);

    await expect(pool.probeServerTools(params)).resolves.toBe(true);
    expect(connectMock).not.toHaveBeenCalled();
  });

  it("probes an existing active connection when the per-server cap leaves no idle slot", async () => {
    const request = vi.fn().mockResolvedValue({ tools: [] });
    const active = fakeConnected(request);
    internals.activeSessions["sess-1"] = { "server-1": active };
    internals.sessionTimestamps["sess-1"] = Date.now();
    internals.maxConnectionsPerServer = 1;

    await expect(pool.probeServerTools(params)).resolves.toBe(true);
    expect(connectMock).not.toHaveBeenCalled();
    expect(request).toHaveBeenCalledTimes(1);
    expect(internals.activeSessions["sess-1"]["server-1"]).toBe(active);
    expect(internals.idleSessions["server-1"]).toBeUndefined();
  });

  it("accepts a reply if its idle connection was adopted by a session during the probe", async () => {
    let resolve!: (value: { tools: [] }) => void;
    const request = vi.fn(
      () => new Promise<{ tools: [] }>((res) => (resolve = res)),
    );
    const active = fakeConnected(request);
    internals.idleSessions["server-1"] = active;
    const probing = pool.probeServerTools(params);
    delete internals.idleSessions["server-1"];
    internals.activeSessions["sess-1"] = { "server-1": active };
    resolve({ tools: [] });
    await expect(probing).resolves.toBe(true);
  });

  it("answers false, without throwing, when the connect fails", async () => {
    connectMock.mockResolvedValue(undefined);
    await expect(pool.probeServerTools(params)).resolves.toBe(false);
  });

  it("answers false when tools/list fails over a connection from before a restart", async () => {
    const request = vi
      .fn()
      .mockRejectedValue(new McpError(-32000, "Connection closed"));
    internals.idleSessions["server-1"] = fakeConnected(request);
    await expect(pool.probeServerTools(params)).resolves.toBe(false);
  });

  it.each(["result", "method-not-found"])(
    "does not report recovery from an invalidated connection's late %s",
    async (answer) => {
      let resolve!: (value: { tools: [] }) => void;
      let reject!: (error: unknown) => void;
      const request = vi.fn(
        () =>
          new Promise<{ tools: [] }>((res, rej) => {
            resolve = res;
            reject = rej;
          }),
      );
      internals.idleSessions["server-1"] = fakeConnected(request);
      const probing = pool.probeServerTools(params);
      expect(request).toHaveBeenCalledTimes(1);

      // The backend drops while tools/list is pending. Its old reply must
      // not discharge watchers waiting for the replacement to answer.
      await pool.invalidateServerConnection("sess-1", "server-1");
      if (answer === "result") {
        resolve({ tools: [] });
      } else {
        reject(new McpError(ErrorCode.MethodNotFound, "Method not found"));
      }
      await expect(probing).resolves.toBe(false);
    },
  );

  it("counts a -32601 answer (a backend with no tools) as answering", async () => {
    const request = vi
      .fn()
      .mockRejectedValue(
        new McpError(ErrorCode.MethodNotFound, "Method not found"),
      );
    internals.idleSessions["server-1"] = fakeConnected(request);
    await expect(pool.probeServerTools(params)).resolves.toBe(true);
  });

  it("answers false while the pool is shutting down", async () => {
    internals.cleanupAllPromise = Promise.resolve();
    await expect(pool.probeServerTools(params)).resolves.toBe(false);
    expect(connectMock).not.toHaveBeenCalled();
    internals.cleanupAllPromise = null;
  });

  it("tells the re-notify watch on every successful connect", async () => {
    const { toolsListRenotifyWatch } = await import("./tools-list-renotify");
    const notify = vi.spyOn(toolsListRenotifyWatch, "notifyConnected");
    internals.markServerSuccess("server-9");
    expect(notify).toHaveBeenCalledWith("server-9");
  });
});
