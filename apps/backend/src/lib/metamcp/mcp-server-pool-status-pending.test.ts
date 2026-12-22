/**
 * Test for `McpServerPool.getPoolStatus()`'s `pending` field (Track C2
 * fix-round item A4 — coordinator audit follow-up, 2026-07-14).
 *
 * `/health/upstream`'s `pool.total` previously reported `idle + active`,
 * omitting in-flight creations even though admission reserved capacity for
 * them. The count now includes active connects and detached clients awaiting
 * close, and excludes idle-creation guards that have not reserved a connect.
 * idle + active + pending matches physical admission accounting.
 */

import { beforeEach, describe, expect, it, vi } from "vitest";

// Mirror the heavy-import stubs used across this directory's pool tests so
// importing the module (singleton built at load time) needs no postgres.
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

import type { ServerParameters } from "@repo/zod-types";

import type { ConnectedClient } from "./client";
import { McpServerPool } from "./mcp-server-pool";

// Bypass the private constructor — same cast pattern as the sibling pool
// test files in this directory.
const PoolConstructor = McpServerPool as unknown as new () => McpServerPool;

describe("McpServerPool.getPoolStatus — pending count", () => {
  let pool: McpServerPool;
  let internals: {
    creatingIdleSessions: Set<string>;
    pendingConnections: Record<string, number>;
    activeSessions: Record<string, Record<string, ConnectedClient>>;
    idleSessions: Record<string, ConnectedClient>;
    liveClients: Map<ConnectedClient, string>;
    retiringClients: Map<ConnectedClient, string>;
    serverParamsCache: Record<string, ServerParameters>;
    physicalClients: () => Map<ConnectedClient, string>;
  };

  beforeEach(() => {
    pool = new PoolConstructor();
    internals = pool as unknown as typeof internals;
  });

  it("reports 0 pending with no in-flight idle creations", () => {
    expect(pool.getPoolStatus().pending).toBe(0);
    void pool.cleanupAll();
  });

  it("reports actual connection reservations, independently of idle guards", () => {
    internals.creatingIdleSessions.add("server-1");
    internals.creatingIdleSessions.add("server-2");
    expect(pool.getPoolStatus().pending).toBe(0);
    internals.pendingConnections = { "server-1": 2, "server-3": 1 };
    expect(pool.getPoolStatus().pending).toBe(3);
    expect(pool.getPoolStatus().perServerCounts).toEqual({
      "server-1": 2,
      "server-3": 1,
    });
    internals.pendingConnections = {};
    void pool.cleanupAll();
  });

  it("counts shared, spare, connecting and closing connections per server, in one pass over the pool", () => {
    const connection = (label: string) =>
      ({ label, cleanup: vi.fn() }) as unknown as ConnectedClient;
    const shared = connection("held by two sessions");
    const own = connection("held by one session");
    const spare = connection("spare");
    const unpublished = connection("connected, not handed out yet");
    const closing = connection("closing");
    const lastClosing = connection("the only connection, closing");

    // busy: one connection two sessions share, one a third session holds
    // alone, a spare, one just connected, one closing and two connecting.
    internals.activeSessions = {
      "session-a": { busy: shared, quiet: connection("quiet, session a") },
      "session-b": { busy: shared },
      "session-c": { busy: own },
    };
    internals.idleSessions = { busy: spare, idle: connection("idle spare") };
    internals.liveClients = new Map([
      [shared, "busy"],
      [unpublished, "busy"],
      [closing, "busy"],
      [lastClosing, "leaving"],
    ]);
    internals.retiringClients = new Map([
      [closing, "busy"],
      [lastClosing, "leaving"],
    ]);
    internals.pendingConnections = { busy: 2, starting: 1 };
    // A known server with no connection at all still gets its zero.
    internals.serverParamsCache = { unused: {} as ServerParameters };
    const walks = vi.spyOn(internals, "physicalClients");

    const status = pool.getPoolStatus();

    // shared once + own + spare + unpublished + 2 connecting; not the one
    // that is closing.
    expect(status.perServerCounts).toEqual({
      unused: 0,
      busy: 6,
      leaving: 0,
      idle: 1,
      quiet: 1,
      starting: 1,
    });
    expect(status).toMatchObject({ idle: 2, active: 3, pending: 6 });
    // The listing path asks on every tools/list, so the pool is walked once,
    // not once per server.
    expect(walks).toHaveBeenCalledTimes(1);

    internals.activeSessions = {};
    internals.idleSessions = {};
    internals.liveClients.clear();
    internals.retiringClients.clear();
    internals.pendingConnections = {};
    void pool.cleanupAll();
  });
});
