/** Regression tests for shared backend ownership across pool teardown paths. */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// `mcp-server-pool.ts` instantiates a `connectMetaMcpClient`-driven
// pool at module load time. Stub the heavy imports so the unit test
// doesn't need a postgres or a real upstream MCP.
vi.mock("./client", () => ({
  connectMetaMcpClient: vi.fn(),
}));
vi.mock("../config.service", () => ({
  DEFAULT_MCP_MAX_TOTAL_TIMEOUT_MS: 600_000,
  DEFAULT_MCP_TIMEOUT_MS: 60_000,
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

import logger from "@/utils/logger";

import { type ConnectedClient, connectMetaMcpClient } from "./client";
import {
  McpServerPool,
  SHUTDOWN_PENDING_CONNECT_WAIT_MS,
} from "./mcp-server-pool";

// Bypass the private-constructor discipline once, file-wide, without a
// TS2673 per instantiation. Tests poke internals; the singleton
// accessor would leak state across describes.
const PoolConstructor = McpServerPool as unknown as new (
  defaultIdleCount?: number,
  maxTotalConnections?: number,
  maxConnectionsPerServer?: number,
) => McpServerPool;

type FakeClient = {
  cleanup: ReturnType<typeof vi.fn>;
  closed: boolean;
  listChangedSubscribers: Set<() => void | Promise<void>>;
  finishCalls?: () => Promise<void> | undefined;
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

type Internals = {
  activeSessions: Record<string, Record<string, FakeClient>>;
  idleSessions: Record<string, FakeClient>;
  sessionToServers: Record<string, Set<string>>;
  sessionToNamespace: Record<string, string>;
  sessionTimestamps: Record<string, number>;
  serverParamsCache: Record<string, ServerParameters>;
  createNewConnection: (
    params: ServerParameters,
  ) => Promise<ConnectedClient | undefined>;
  getTotalConnectionCount: () => number;
  countConnectionsForServer: (serverUuid: string) => number;
  activeConnectionsPerNamespace: () => Record<string, number>;
  createIdleSessionAsync: (
    serverUuid: string,
    params: ServerParameters,
  ) => void;
  evictOneForCapacity: (serverUuid: string) => Promise<boolean>;
  checkIdleSessionHealth: () => Promise<void>;
  createIdleSession: (
    serverUuid: string,
    params: ServerParameters,
  ) => Promise<void>;
  creatingIdleSessions: Set<string>;
  idleSessionGenerations: Record<string, number>;
};

function deferred() {
  let resolve!: () => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<void>((done, fail) => {
    resolve = done;
    reject = fail;
  });
  return { promise, resolve, reject };
}

const params: ServerParameters = {
  uuid: "server",
  name: "fixture",
  description: "Synthetic review fixture",
  type: "STREAMABLE_HTTP",
  url: "http://server:3000/mcp",
  created_at: "2026-10-07T00:00:00.000Z",
  status: "ACTIVE",
};

describe("McpServerPool shared connection ownership and teardown", () => {
  let pool: McpServerPool;
  let internals: Internals;

  beforeEach(() => {
    vi.useFakeTimers();
    vi.mocked(connectMetaMcpClient).mockReset();
    pool = new PoolConstructor();
    internals = pool as unknown as Internals;
  });

  afterEach(() => {
    vi.clearAllTimers();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  function session(id: string, clients: Record<string, FakeClient>) {
    internals.activeSessions[id] = clients;
    internals.sessionToServers[id] = new Set(Object.keys(clients));
    internals.sessionToNamespace[id] = "namespace";
    internals.sessionTimestamps[id] = 1;
  }

  it.each(["global", "per-server"] as const)(
    "reserves the %s cap before concurrent active connects yield",
    async (limit) => {
      pool = new PoolConstructor(1, limit === "global" ? 2 : 100, 2);
      internals = pool as unknown as Internals;
      vi.spyOn(internals, "createIdleSessionAsync").mockImplementation(
        () => {},
      );
      const gate = deferred();
      vi.mocked(connectMetaMcpClient).mockImplementation(async () => {
        await gate.promise;
        return makeFakeClient() as unknown as ConnectedClient;
      });
      const requests = Array.from({ length: 20 }, (_, index) =>
        pool.getSession(
          `session-${index}`,
          limit === "global" ? `server-${index}` : "server",
          {
            ...params,
            uuid: limit === "global" ? `server-${index}` : "server",
          },
        ),
      );
      await Promise.resolve();
      expect(connectMetaMcpClient).toHaveBeenCalledTimes(2);
      expect(pool.getPoolStatus().pending).toBe(2);
      expect(internals.getTotalConnectionCount()).toBe(2);
      gate.resolve();
      const results = await Promise.all(requests);
      expect(results.filter(Boolean)).toHaveLength(2);
      expect(internals.getTotalConnectionCount()).toBe(2);
      expect(pool.getPoolStatus().pending).toBe(0);
      await pool.cleanupAll();
    },
  );

  it("keeps an established but unpublished connection reserved", async () => {
    pool = new PoolConstructor(1, 1, 1);
    internals = pool as unknown as Internals;
    const client = makeFakeClient();
    vi.mocked(connectMetaMcpClient).mockResolvedValue(
      client as unknown as ConnectedClient,
    );
    expect(await internals.createNewConnection(params)).toBe(client);
    expect(internals.getTotalConnectionCount()).toBe(1);
    expect(await internals.createNewConnection(params)).toBeUndefined();
    expect(connectMetaMcpClient).toHaveBeenCalledTimes(1);
    await pool.cleanupAll();
    expect(client.cleanup).toHaveBeenCalledTimes(1);
  });

  it("warms the only idle slot without counting its guard as a second reservation", async () => {
    pool = new PoolConstructor(1, 1, 1);
    internals = pool as unknown as Internals;
    const gate = deferred();
    const client = makeFakeClient();
    vi.mocked(connectMetaMcpClient).mockImplementation(async () => {
      await gate.promise;
      return client as unknown as ConnectedClient;
    });
    const creation = internals.createIdleSession("server", params);
    expect(connectMetaMcpClient).toHaveBeenCalledTimes(1);
    expect(pool.getPoolStatus().pending).toBe(1);
    expect(internals.getTotalConnectionCount()).toBe(1);
    gate.resolve();
    await creation;
    expect(internals.idleSessions.server).toBe(client);
    expect(pool.getPoolStatus().pending).toBe(0);
    expect(internals.getTotalConnectionCount()).toBe(1);
    await pool.cleanupAll();
  });

  it.each([false, true])(
    "releases a failed connect reservation, throws=%s",
    async (throws) => {
      pool = new PoolConstructor(1, 1, 1);
      internals = pool as unknown as Internals;
      const error = new Error("fixture connect failure");
      if (throws) vi.mocked(connectMetaMcpClient).mockRejectedValueOnce(error);
      else vi.mocked(connectMetaMcpClient).mockResolvedValueOnce(undefined);
      const failed = internals.createNewConnection(params);
      if (throws) await expect(failed).rejects.toBe(error);
      else await expect(failed).resolves.toBeUndefined();
      expect(internals.getTotalConnectionCount()).toBe(0);
      const client = makeFakeClient();
      vi.mocked(connectMetaMcpClient).mockResolvedValue(
        client as unknown as ConnectedClient,
      );
      expect(await internals.createNewConnection(params)).toBe(client);
      await pool.cleanupAll();
    },
  );

  it("does not lend or replace a connection while capacity eviction is still closing it", async () => {
    pool = new PoolConstructor(1, 1, 50);
    internals = pool as unknown as Internals;
    const gate = deferred();
    const closing = makeFakeClient();
    closing.cleanup.mockImplementation(() => gate.promise);
    internals.idleSessions.server = closing;
    const replacement = makeFakeClient();
    vi.mocked(connectMetaMcpClient).mockResolvedValue(
      replacement as unknown as ConnectedClient,
    );
    const first = internals.createNewConnection({ ...params, uuid: "first" });
    await Promise.resolve();
    expect(internals.getTotalConnectionCount()).toBe(1);
    expect(
      await internals.createNewConnection({ ...params, uuid: "second" }),
    ).toBeUndefined();
    expect(connectMetaMcpClient).not.toHaveBeenCalled();
    gate.resolve();
    expect(await first).toBe(replacement);
    expect(connectMetaMcpClient).toHaveBeenCalledTimes(1);
    await pool.cleanupAll();
  });

  it("retains a failed close against both caps and retries it before admission", async () => {
    pool = new PoolConstructor(1, 1, 1);
    internals = pool as unknown as Internals;
    const closing = makeFakeClient();
    closing.cleanup.mockRejectedValue(new Error("fixture close failed"));
    internals.idleSessions.server = closing;
    const replacement = makeFakeClient();
    vi.mocked(connectMetaMcpClient).mockResolvedValue(
      replacement as unknown as ConnectedClient,
    );
    expect(
      await internals.createNewConnection({ ...params, uuid: "other" }),
    ).toBeUndefined();
    expect(internals.idleSessions.server).toBeUndefined();
    expect(internals.getTotalConnectionCount()).toBe(1);
    expect(internals.countConnectionsForServer("server")).toBe(1);
    expect(pool.getPoolStatus().perServerCounts?.server).toBe(0);
    expect(pool.getPoolStatus().pending).toBe(1);
    expect(await internals.createNewConnection(params)).toBeUndefined();
    expect(connectMetaMcpClient).not.toHaveBeenCalled();
    closing.cleanup.mockImplementation(async () => {
      closing.closed = true;
    });
    expect(
      await internals.createNewConnection({ ...params, uuid: "other" }),
    ).toBe(replacement);
    expect(closing.closed).toBe(true);
    expect(internals.getTotalConnectionCount()).toBe(1);
    await pool.cleanupAll();
  });

  it("counts shared aliases once and admits remaining physical capacity", async () => {
    pool = new PoolConstructor(1, 2, 1);
    internals = pool as unknown as Internals;
    vi.spyOn(internals, "createIdleSessionAsync").mockImplementation(() => {});
    const shared = makeFakeClient();
    for (let index = 0; index < 100; index++)
      session(`borrower-${index}`, { server: shared });
    expect(internals.getTotalConnectionCount()).toBe(1);
    expect(internals.countConnectionsForServer("server")).toBe(1);
    const newClient = makeFakeClient();
    vi.mocked(connectMetaMcpClient).mockResolvedValue(
      newClient as unknown as ConnectedClient,
    );
    expect(
      await pool.getSession("new", "other", { ...params, uuid: "other" }),
    ).toBe(newClient);
    expect(shared.cleanup).not.toHaveBeenCalled();
    expect(pool.getPoolStatus().active).toBe(2);
    expect(internals.getTotalConnectionCount()).toBe(2);
    await pool.cleanupAll();
  });

  it("borrows an existing backend at the global cap even below its per-server cap", async () => {
    pool = new PoolConstructor(1, 2, 50);
    internals = pool as unknown as Internals;
    const shared = makeFakeClient();
    const other = makeFakeClient();
    session("owner", { server: shared });
    session("other-owner", { other });
    expect(await pool.getSession("borrower", "server", params)).toBe(shared);
    expect(connectMetaMcpClient).not.toHaveBeenCalled();
    expect(other.cleanup).not.toHaveBeenCalled();
    expect(internals.getTotalConnectionCount()).toBe(2);
    await pool.cleanupAll();
  });

  it.each([16, 21])(
    "holds production caps during a 500-request burst across %s backends",
    async (servers) => {
      pool = new PoolConstructor(1, 200, 50);
      internals = pool as unknown as Internals;
      vi.spyOn(internals, "createIdleSessionAsync").mockImplementation(
        () => {},
      );
      vi.spyOn(logger, "warn").mockImplementation(() => {});
      const gate = deferred();
      let live = 0;
      let peak = 0;
      vi.mocked(connectMetaMcpClient).mockImplementation(async () => {
        live++;
        peak = Math.max(peak, live);
        await gate.promise;
        const client = makeFakeClient();
        client.cleanup.mockImplementation(async () => {
          live--;
        });
        return client as unknown as ConnectedClient;
      });
      const requests = Array.from({ length: 500 }, (_, index) => {
        const uuid = `backend-${index % servers}`;
        return pool.getSession(`request-${index}`, uuid, { ...params, uuid });
      });
      expect(connectMetaMcpClient).toHaveBeenCalledTimes(200);
      expect(pool.getPoolStatus().pending).toBe(200);
      for (const count of Object.values(
        pool.getPoolStatus().perServerCounts ?? {},
      )) {
        expect(count).toBeLessThanOrEqual(50);
      }
      gate.resolve();
      expect((await Promise.all(requests)).filter(Boolean)).toHaveLength(200);
      expect(peak).toBe(200);
      expect(internals.getTotalConnectionCount()).toBe(200);
      await pool.cleanupAll();
      expect(live).toBe(0);
    },
  );

  it("evicts an exclusive connection instead of removing a shared owner's alias", async () => {
    const shared = makeFakeClient();
    const exclusive = makeFakeClient();
    session("old-owner", { server: shared });
    session("borrower", { server: shared });
    session("newer-owner", { private: exclusive });
    internals.sessionTimestamps["newer-owner"] = 2;
    expect(await internals.evictOneForCapacity("other")).toBe(true);
    expect(exclusive.cleanup).toHaveBeenCalledTimes(1);
    expect(shared.cleanup).not.toHaveBeenCalled();
    expect(internals.activeSessions["old-owner"].server).toBe(shared);
    expect(internals.activeSessions.borrower.server).toBe(shared);
  });

  it("uses distinct clients per namespace when choosing a floor-protected victim", async () => {
    const shared = makeFakeClient();
    const protectedClient = makeFakeClient();
    const surplus = makeFakeClient();
    for (let index = 0; index < 20; index++)
      session(`alias-${index}`, { server: shared });
    session("protected", { private: protectedClient });
    session("surplus", {
      one: surplus,
      two: makeFakeClient(),
      three: makeFakeClient(),
    });
    internals.sessionToNamespace.surplus = "other-namespace";
    internals.sessionTimestamps.surplus = 2;
    expect(internals.activeConnectionsPerNamespace()).toEqual({
      namespace: 2,
      "other-namespace": 3,
    });
    expect(await internals.evictOneForCapacity("new")).toBe(true);
    expect(protectedClient.cleanup).not.toHaveBeenCalled();
    expect(shared.cleanup).not.toHaveBeenCalled();
    expect(surplus.cleanup).toHaveBeenCalledTimes(1);
  });

  it("retries a failed detached close during periodic maintenance", async () => {
    const failed = makeFakeClient();
    failed.cleanup.mockRejectedValueOnce(new Error("fixture retry"));
    session("owner", { server: failed });
    internals.idleSessions.server = makeFakeClient();
    await pool.cleanupSession("owner");
    delete internals.idleSessions.server;
    expect(internals.getTotalConnectionCount()).toBe(1);
    await internals.checkIdleSessionHealth();
    expect(failed.cleanup).toHaveBeenCalledTimes(2);
    expect(internals.getTotalConnectionCount()).toBe(0);
  });

  it("routine idle ping failure does not discard an unrelated pending active connect for that server", async () => {
    const gate = deferred();
    const spawned = makeFakeClient();
    vi.mocked(connectMetaMcpClient).mockImplementation(async () => {
      await gate.promise;
      return spawned as unknown as ConnectedClient;
    });
    vi.spyOn(internals, "createIdleSessionAsync").mockImplementation(() => {});
    const request = pool.getSession("owner", "server", params);
    const idle = {
      ...makeFakeClient(),
      client: {
        ping: vi.fn().mockRejectedValue(new Error("fixture idle failure")),
      },
    };
    internals.idleSessions.server = idle;
    await internals.checkIdleSessionHealth();
    gate.resolve();
    expect(await request).toBe(spawned);
    expect(spawned.cleanup).not.toHaveBeenCalled();
    expect(idle.cleanup).toHaveBeenCalledTimes(1);
    await pool.cleanupAll();
  });

  it("shutdown waits for a detached teardown already in progress", async () => {
    const gate = deferred();
    const closing = makeFakeClient();
    closing.cleanup.mockImplementation(() => gate.promise);
    session("owner", { server: closing });
    internals.idleSessions.server = makeFakeClient();
    const release = pool.cleanupSession("owner");
    let finished = false;
    const shutdown = pool.cleanupAll().then(() => {
      finished = true;
    });
    for (let tick = 0; tick < 20; tick++) await Promise.resolve();
    expect(finished).toBe(false);
    gate.resolve();
    await Promise.all([release, shutdown]);
    expect(closing.cleanup).toHaveBeenCalledTimes(1);
  });

  it.each(["active", "idle", "background idle"] as const)(
    "shutdown waits for a pending %s connect and its disposal",
    async (kind) => {
      const gate = deferred();
      const client = makeFakeClient();
      vi.mocked(connectMetaMcpClient).mockImplementation(async () => {
        await gate.promise;
        return client as unknown as ConnectedClient;
      });
      const creation =
        kind === "active"
          ? pool.getSession("owner", "server", params)
          : kind === "idle"
            ? internals.createIdleSession("server", params)
            : internals.createIdleSessionAsync("server", params);
      let finished = false;
      const shutdown = pool.cleanupAll().then(() => {
        finished = true;
      });
      for (let tick = 0; tick < 20; tick++) await Promise.resolve();
      expect(finished).toBe(false);
      gate.resolve();
      await Promise.all([creation, shutdown]);
      expect(client.cleanup).toHaveBeenCalledTimes(1);
      expect(internals.getTotalConnectionCount()).toBe(0);
    },
  );

  it.each(["active", "idle", "background idle"] as const)(
    "shutdown closes established clients at once and stops waiting for a hung %s connect",
    async (kind) => {
      // A backend that answers `initialize` and then never answers the
      // initialized notification keeps the whole connect pending. Model it as
      // a connect that settles only when the test says so, long after
      // shutdown gave up on it.
      const hung = deferred();
      const late = makeFakeClient();
      vi.mocked(connectMetaMcpClient).mockImplementation(async () => {
        await hung.promise;
        return late as unknown as ConnectedClient;
      });
      const warn = vi.spyOn(logger, "warn").mockImplementation(() => {});
      const active = makeFakeClient();
      const idle = makeFakeClient();
      session("established", { "server-active": active });
      internals.idleSessions["server-idle"] = idle;
      const creation =
        kind === "active"
          ? pool.getSession("owner", "server", params)
          : kind === "idle"
            ? internals.createIdleSession("server", params)
            : internals.createIdleSessionAsync("server", params);
      expect(pool.getPoolStatus().pending).toBe(1);

      let finished = false;
      const shutdown = pool.cleanupAll().then(() => {
        finished = true;
      });
      for (let tick = 0; tick < 20; tick++) await Promise.resolve();
      // Established clients must not queue behind the hung connect.
      expect(active.cleanup).toHaveBeenCalledTimes(1);
      expect(idle.cleanup).toHaveBeenCalledTimes(1);
      expect(finished).toBe(false);

      await vi.advanceTimersByTimeAsync(SHUTDOWN_PENDING_CONNECT_WAIT_MS - 1);
      expect(finished).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      await shutdown;
      expect(finished).toBe(true);
      expect(warn).toHaveBeenCalledWith(
        expect.stringContaining("stopped waiting"),
      );
      // Terminal pool: the abandoned connect no longer reports a reservation.
      expect(pool.getPoolStatus().pending).toBe(0);
      expect(internals.getTotalConnectionCount()).toBe(0);

      // The backend finally answers. Its client is closed, never published.
      hung.resolve();
      await creation;
      for (let tick = 0; tick < 20; tick++) await Promise.resolve();
      expect(late.cleanup).toHaveBeenCalledTimes(1);
      expect(internals.activeSessions.owner?.server).toBeUndefined();
      expect(internals.idleSessions.server).toBeUndefined();
      expect(internals.getTotalConnectionCount()).toBe(0);
      expect(pool.getPoolStatus().pending).toBe(0);
      expect(active.cleanup).toHaveBeenCalledTimes(1);
      expect(idle.cleanup).toHaveBeenCalledTimes(1);
    },
  );

  it("shutdown sweeps a late connect whose own close failed once, and an established client once", async () => {
    const gate = deferred();
    const late = makeFakeClient();
    late.cleanup.mockRejectedValueOnce(new Error("fixture late close failed"));
    vi.mocked(connectMetaMcpClient).mockImplementation(async () => {
      await gate.promise;
      return late as unknown as ConnectedClient;
    });
    const log = vi.spyOn(logger, "error").mockImplementation(() => {});
    const failed = makeFakeClient();
    failed.cleanup.mockRejectedValue(new Error("fixture idle close failed"));
    internals.idleSessions["server-idle"] = failed;
    const creation = internals.createIdleSession("server", params);
    const shutdown = pool.cleanupAll();
    for (let tick = 0; tick < 20; tick++) await Promise.resolve();
    expect(failed.cleanup).toHaveBeenCalledTimes(1);
    gate.resolve();
    await Promise.all([creation, shutdown]);
    expect(late.cleanup).toHaveBeenCalledTimes(2);
    expect(failed.cleanup).toHaveBeenCalledTimes(1);
    expect(internals.getTotalConnectionCount()).toBe(1);
    expect(log).toHaveBeenCalledWith(
      "MCP server pool shutdown has 1 unclosed connections",
    );
  });

  it("keeps the actual getSession cap borrower alive through owner deletion and final release", async () => {
    pool = new PoolConstructor(1, 100, 1);
    internals = pool as unknown as Internals;
    const shared = makeFakeClient();
    internals.idleSessions.server = shared;

    expect(await pool.getSession("owner", "server", params)).toBe(shared);
    expect(await pool.getSession("borrower", "server", params)).toBe(shared);
    await pool.cleanupSession("owner");
    expect(internals.idleSessions.server).toBeUndefined();
    expect(shared.cleanup).not.toHaveBeenCalled();
    expect(await pool.getSession("borrower", "server", params)).toBe(shared);
    await pool.cleanupSession("borrower");
    expect(internals.idleSessions.server).toBe(shared);
  });

  it("a new borrower can take the final released client while another teardown is pending", async () => {
    pool = new PoolConstructor(1, 100, 1);
    internals = pool as unknown as Internals;
    const gate = deferred();
    const slow = makeFakeClient();
    slow.cleanup.mockImplementation(() => gate.promise);
    const shared = makeFakeClient();
    session("owner", { slow, server: shared });
    internals.idleSessions.slow = makeFakeClient();
    const pending = pool.cleanupSession("owner");
    const borrowed = await pool.getSession("borrower", "server", params);
    gate.resolve();
    await pending;
    expect(borrowed).toBe(shared);
    expect(internals.activeSessions.borrower.server).toBe(shared);
    expect(internals.idleSessions.server).toBeUndefined();
    expect(shared.cleanup).not.toHaveBeenCalled();
    expect(shared.closed).toBe(false);
  });

  it.each([false, true])(
    "discards an in-flight connection after DELETE, even if the session id is reused=%s",
    async (reused) => {
      const gate = deferred();
      const spawned = makeFakeClient();
      const original = makeFakeClient();
      session("owner", { server: original });
      vi.spyOn(internals, "createIdleSessionAsync").mockImplementation(
        () => {},
      );
      vi.spyOn(internals, "createNewConnection").mockImplementation(
        async () => {
          await gate.promise;
          return spawned as unknown as ConnectedClient;
        },
      );
      const pending = pool.getSession("owner", "other", {
        ...params,
        uuid: "other",
      });
      await pool.cleanupSession("owner");
      if (reused) {
        expect(await pool.getSession("owner", "server", params)).toBe(original);
      }
      gate.resolve();
      await expect(pending).resolves.toBeUndefined();
      expect(spawned.cleanup).toHaveBeenCalledTimes(1);
      expect(internals.activeSessions.owner?.other).toBeUndefined();
      if (reused) expect(internals.activeSessions.owner.server).toBe(original);
    },
  );

  it.each([
    "DELETE",
    "invalidateIdleSession",
    "invalidateServerConnection",
    "cleanupIdleSession",
    "cleanupAll",
  ] as const)("disposes a connect when %s lands during it", async (event) => {
    vi.spyOn(internals, "createIdleSessionAsync").mockImplementation(() => {});
    const client = makeFakeClient();
    const retried = deferred();
    vi.mocked(connectMetaMcpClient)
      .mockResolvedValue(undefined)
      .mockImplementationOnce(async () => {
        await retried.promise;
        return client as unknown as ConnectedClient;
      });
    const request = pool.getSession("owner", "server", params);
    await vi.waitFor(() =>
      expect(connectMetaMcpClient).toHaveBeenCalledTimes(1),
    );
    const pending =
      event === "DELETE"
        ? pool.cleanupSession("owner")
        : event === "invalidateIdleSession"
          ? pool.invalidateIdleSession("server", params)
          : event === "invalidateServerConnection"
            ? pool.invalidateServerConnection("owner", "server")
            : event === "cleanupIdleSession"
              ? pool.cleanupIdleSession("server")
              : pool.cleanupAll();
    retried.resolve();
    expect(await request).toBeUndefined();
    await pending;
    expect(client.cleanup).toHaveBeenCalledTimes(1);
    expect(internals.activeSessions.owner?.server).toBeUndefined();
    expect(internals.idleSessions.server).toBeUndefined();
  });

  it("capacity eviction preserves all shared owners when no physical slot can be released", async () => {
    const shared = makeFakeClient();
    session("owner", { server: shared });
    session("borrower", { server: shared });
    internals.sessionTimestamps.borrower = 2;

    expect(await internals.evictOneForCapacity("other")).toBe(false);
    expect(internals.activeSessions.owner.server).toBe(shared);
    expect(internals.sessionToServers.owner.has("server")).toBe(true);
    expect(internals.activeSessions.borrower.server).toBe(shared);
    expect(shared.cleanup).not.toHaveBeenCalled();
    await pool.cleanupSession("owner");
    await pool.cleanupSession("borrower");
    expect(internals.idleSessions.server).toBe(shared);
  });

  it("capacity eviction repairs a legacy idle alias without closing its active owner", async () => {
    const shared = makeFakeClient();
    session("owner", { server: shared });
    internals.idleSessions.server = shared;
    expect(await internals.evictOneForCapacity("other")).toBe(false);
    expect(internals.idleSessions.server).toBeUndefined();
    expect(internals.activeSessions.owner.server).toBe(shared);
    expect(shared.cleanup).not.toHaveBeenCalled();
  });

  it("a delayed idle ping failure preserves the promoted active client and its replacement", async () => {
    const gate = deferred();
    const ping = vi
      .fn()
      .mockImplementationOnce(() => gate.promise)
      .mockResolvedValue(undefined);
    const promoted = { ...makeFakeClient(), client: { ping } };
    const replacement = {
      ...makeFakeClient(),
      client: { ping: vi.fn().mockResolvedValue(undefined) },
    };
    internals.idleSessions.server = promoted;
    vi.spyOn(internals, "createIdleSessionAsync").mockImplementation(() => {});

    const health = internals.checkIdleSessionHealth();
    await Promise.resolve();
    await Promise.resolve();
    expect(ping).toHaveBeenCalledTimes(1);
    expect(await pool.getSession("borrower", "server", params)).toBe(promoted);
    internals.idleSessions.server = replacement;
    gate.reject(new Error("fixture delayed ping failure"));
    await health;

    expect(promoted.cleanup).not.toHaveBeenCalled();
    expect(internals.activeSessions.borrower.server).toBe(promoted);
    expect(internals.idleSessions.server).toBe(replacement);
    expect(replacement.cleanup).not.toHaveBeenCalled();
  });

  it.each(["invalidateIdleSession", "cleanupIdleSession"] as const)(
    "%s detaches a closing idle client before yielding and preserves a replacement",
    async (method) => {
      const gate = deferred();
      const closing = makeFakeClient();
      closing.cleanup.mockImplementation(() => gate.promise);
      const replacement = makeFakeClient();
      internals.idleSessions.server = closing;
      const pending =
        method === "invalidateIdleSession"
          ? pool.invalidateIdleSession("server", params)
          : pool.cleanupIdleSession("server");
      expect(internals.idleSessions.server).toBeUndefined();
      internals.idleSessions.server = replacement;
      gate.resolve();
      await pending;
      expect(internals.idleSessions.server).toBe(replacement);
      expect(closing.cleanup).toHaveBeenCalledTimes(1);
      expect(replacement.cleanup).not.toHaveBeenCalled();
    },
  );

  it("concurrent shutdown closes once and refuses to lend a closing idle client", async () => {
    const started = deferred();
    const gate = deferred();
    const shared = makeFakeClient();
    shared.cleanup.mockImplementation(() => {
      started.resolve();
      return gate.promise;
    });
    session("owner", { server: shared });
    session("borrower", { server: shared });
    const pending = Promise.all([pool.cleanupAll(), pool.cleanupAll()]);
    await started.promise;
    const late = await pool.getSession("late", "server", params);
    gate.resolve();
    await pending;
    expect(late).toBeUndefined();
    expect(shared.cleanup).toHaveBeenCalledTimes(1);
    expect(internals.activeSessions).toEqual({});
    expect(internals.idleSessions).toEqual({});
  });

  it("shutdown disposes an idle creation resolving after the teardown snapshot", async () => {
    const started = deferred();
    const closeGate = deferred();
    const connectGate = deferred();
    const closing = makeFakeClient();
    const spawned = makeFakeClient();
    closing.cleanup.mockImplementation(() => {
      started.resolve();
      return closeGate.promise;
    });
    vi.spyOn(internals, "createNewConnection").mockImplementation(async () => {
      await connectGate.promise;
      return spawned as unknown as ConnectedClient;
    });
    const creation = internals.createIdleSession("other", {
      ...params,
      uuid: "other",
    });
    internals.idleSessions.server = closing;
    const shutdown = pool.cleanupAll();
    await started.promise;
    connectGate.resolve();
    await creation;
    closeGate.resolve();
    await shutdown;
    expect(spawned.cleanup).toHaveBeenCalledTimes(1);
    expect(internals.idleSessions).toEqual({});
  });

  it("shutdown logs a failed idle close while continuing other teardowns", async () => {
    const error = new Error("fixture shutdown close failed");
    const failed = makeFakeClient();
    failed.cleanup.mockRejectedValue(error);
    const healthy = makeFakeClient();
    const log = vi.spyOn(logger, "error").mockImplementation(() => {});
    internals.idleSessions.failed = failed;
    internals.idleSessions.healthy = healthy;
    await pool.cleanupAll();
    expect(log).toHaveBeenCalledWith(
      "Error cleaning up idle session failed during shutdown:",
      error,
    );
    expect(healthy.cleanup).toHaveBeenCalledTimes(1);
    expect(internals.idleSessions).toEqual({});
  });

  it("invalidateServerConnection detaches every shared alias before closing once and preserves replacements", async () => {
    const gate = deferred();
    const shared = makeFakeClient();
    const replacement = makeFakeClient();
    session("owner", { server: shared });
    session("borrower", { server: shared });
    internals.idleSessions.server = shared;
    const detachedAtCleanup: boolean[] = [];
    shared.cleanup.mockImplementation(() => {
      detachedAtCleanup.push(
        internals.activeSessions.owner.server !== shared &&
          internals.activeSessions.borrower.server !== shared &&
          internals.idleSessions.server !== shared,
      );
      return gate.promise;
    });

    const pending = pool.invalidateServerConnection("owner", "server");
    expect(internals.activeSessions.owner.server).toBeUndefined();
    expect(internals.activeSessions.borrower.server).toBeUndefined();
    expect(internals.idleSessions.server).toBeUndefined();
    internals.activeSessions.borrower.server = replacement;
    internals.idleSessions.server = replacement;
    gate.resolve();
    await pending;
    expect(shared.cleanup).toHaveBeenCalledTimes(1);
    expect(detachedAtCleanup).toEqual([true]);
    expect(internals.activeSessions.borrower.server).toBe(replacement);
    expect(internals.idleSessions.server).toBe(replacement);
    expect(replacement.cleanup).not.toHaveBeenCalled();
  });

  it.each([
    "invalidateIdleSession",
    "cleanupIdleSession",
    "invalidateServerConnection",
  ] as const)(
    "%s invalidates a pending idle creation before slow teardown",
    async (method) => {
      const connectGate = deferred();
      const closeGate = deferred();
      const closing = makeFakeClient();
      const spawned = makeFakeClient();
      vi.spyOn(internals, "createNewConnection")
        .mockImplementationOnce(async () => {
          await connectGate.promise;
          return spawned as unknown as ConnectedClient;
        })
        .mockResolvedValue(undefined);
      const creation = internals.createIdleSession("server", params);
      // A final public release may fill idle while its replacement connect is pending.
      internals.idleSessions.server = closing;
      closing.cleanup.mockImplementation(() => closeGate.promise);
      const pending =
        method === "invalidateIdleSession"
          ? pool.invalidateIdleSession("server", params)
          : method === "cleanupIdleSession"
            ? pool.cleanupIdleSession("server")
            : pool.invalidateServerConnection("owner", "server");
      connectGate.resolve();
      await creation;
      expect(spawned.cleanup).toHaveBeenCalledTimes(1);
      expect(internals.idleSessions.server).toBeUndefined();
      closeGate.resolve();
      await pending;
    },
  );

  it.each(["invalidateIdleSession", "cleanupIdleSession"] as const)(
    "%s removes a legacy idle alias without closing an active owner",
    async (method) => {
      const shared = makeFakeClient();
      session("owner", { server: shared });
      internals.idleSessions.server = shared;
      vi.spyOn(internals, "createNewConnection").mockResolvedValue(undefined);
      if (method === "invalidateIdleSession")
        await pool.invalidateIdleSession("server", params);
      else await pool.cleanupIdleSession("server");
      expect(internals.idleSessions.server).toBeUndefined();
      expect(internals.activeSessions.owner.server).toBe(shared);
      expect(shared.cleanup).not.toHaveBeenCalled();
    },
  );

  it("does not close a borrower when another session is deleted with idle occupied", async () => {
    const shared = makeFakeClient();
    const idle = makeFakeClient();
    session("owner", { server: shared });
    session("borrower", { server: shared });
    internals.idleSessions.server = idle;

    await pool.cleanupSession("owner");

    expect(shared.cleanup).not.toHaveBeenCalled();
    expect(shared.closed).toBe(false);
    expect(internals.activeSessions.borrower.server).toBe(shared);
    expect(internals.idleSessions.server).toBe(idle);
    expect(internals.activeSessions.owner).toBeUndefined();
    expect(internals.sessionToServers.owner).toBeUndefined();
    expect(internals.sessionToNamespace.owner).toBeUndefined();
    expect(internals.sessionTimestamps.owner).toBeUndefined();
  });

  it("does not publish a still-borrowed client into an empty idle slot", async () => {
    const shared = makeFakeClient();
    session("owner", { server: shared });
    session("borrower", { server: shared });
    await pool.cleanupSession("owner");
    expect(internals.idleSessions.server).toBeUndefined();
    expect(shared.cleanup).not.toHaveBeenCalled();
  });

  it("recycles the client only after its last owner releases it", async () => {
    const shared = makeFakeClient();
    session("owner", { server: shared });
    session("borrower", { server: shared });
    await pool.cleanupSession("owner");
    await pool.cleanupSession("borrower");
    expect(internals.idleSessions.server).toBe(shared);
    expect(shared.cleanup).not.toHaveBeenCalled();
    expect(internals.activeSessions).toEqual({});
  });

  it("destroys the final released client once when another idle client exists", async () => {
    const shared = makeFakeClient();
    session("owner", { server: shared });
    session("borrower", { server: shared });
    internals.idleSessions.server = makeFakeClient();
    await Promise.all([
      pool.cleanupSession("owner"),
      pool.cleanupSession("borrower"),
    ]);
    expect(shared.cleanup).toHaveBeenCalledTimes(1);
    expect(internals.activeSessions).toEqual({});
  });

  it("does not close a connection already retained by the idle pool", async () => {
    const shared = makeFakeClient();
    session("owner", { server: shared });
    internals.idleSessions.server = shared;
    await pool.cleanupSession("owner");
    expect(shared.cleanup).not.toHaveBeenCalled();
    expect(internals.idleSessions.server).toBe(shared);
  });

  it("removes a legacy idle alias while another active borrower remains", async () => {
    const shared = makeFakeClient();
    session("owner", { server: shared });
    session("borrower", { server: shared });
    internals.idleSessions.server = shared;
    await pool.cleanupSession("owner");
    expect(internals.idleSessions.server).toBeUndefined();
    expect(shared.cleanup).not.toHaveBeenCalled();
    await pool.cleanupSession("borrower");
    expect(internals.idleSessions.server).toBe(shared);
  });

  it("detaches a session before slow teardown so repeated DELETE cannot close twice", async () => {
    const gate = deferred();
    const active = makeFakeClient();
    active.cleanup.mockImplementation(() => gate.promise);
    session("owner", { server: active });
    internals.idleSessions.server = makeFakeClient();
    const first = pool.cleanupSession("owner");
    const second = pool.cleanupSession("owner");
    gate.resolve();
    await Promise.all([first, second]);
    expect(active.cleanup).toHaveBeenCalledTimes(1);
  });

  it.each([false, true])(
    "settles concurrent final releases once despite earlier slow clients, idle=%s",
    async (occupied) => {
      const gate = deferred();
      const slowA = makeFakeClient();
      const slowB = makeFakeClient();
      slowA.cleanup.mockImplementation(() => gate.promise);
      slowB.cleanup.mockImplementation(() => gate.promise);
      const shared = makeFakeClient();
      session("owner", { slowA, shared });
      session("borrower", { slowB, shared });
      internals.idleSessions.slowA = makeFakeClient();
      internals.idleSessions.slowB = makeFakeClient();
      if (occupied) internals.idleSessions.shared = makeFakeClient();
      const pending = Promise.all([
        pool.cleanupSession("owner"),
        pool.cleanupSession("borrower"),
      ]);
      gate.resolve();
      await pending;
      expect(internals.activeSessions).toEqual({});
      if (occupied) expect(shared.cleanup).toHaveBeenCalledTimes(1);
      else {
        expect(shared.cleanup).not.toHaveBeenCalled();
        expect(internals.idleSessions.shared).toBe(shared);
      }
    },
  );

  it("keeps unrelated owners and idle clients while disposing a private connection", async () => {
    const privateClient = makeFakeClient();
    const other = makeFakeClient();
    session("owner", { server: privateClient });
    session("unrelated", { neighbor: other });
    internals.idleSessions.server = makeFakeClient();
    await pool.cleanupSession("owner");
    expect(privateClient.cleanup).toHaveBeenCalledTimes(1);
    expect(internals.activeSessions.unrelated.neighbor).toBe(other);
    expect(other.cleanup).not.toHaveBeenCalled();
  });

  it("isolates failed teardown while removing every released session control", async () => {
    const failed = makeFakeClient();
    failed.cleanup.mockRejectedValue(new Error("fixture close failed"));
    const healthy = makeFakeClient();
    session("owner", { failed, healthy });
    internals.idleSessions.failed = makeFakeClient();
    internals.idleSessions.healthy = makeFakeClient();
    await pool.cleanupSession("owner");
    expect(healthy.cleanup).toHaveBeenCalledTimes(1);
    expect(internals.activeSessions.owner).toBeUndefined();
    expect(internals.sessionToServers.owner).toBeUndefined();
  });

  it("continues ownership decisions after a synchronous teardown failure", async () => {
    const failed = makeFakeClient();
    failed.cleanup.mockImplementation(() => {
      throw new Error("fixture synchronous close failure");
    });
    const healthy = makeFakeClient();
    session("owner", { failed, healthy });
    internals.idleSessions.failed = makeFakeClient();
    internals.idleSessions.healthy = makeFakeClient();
    await pool.cleanupSession("owner");
    expect(failed.cleanup).toHaveBeenCalledTimes(1);
    expect(healthy.cleanup).toHaveBeenCalledTimes(1);
    expect(internals.activeSessions.owner).toBeUndefined();
  });

  it("shutdown destroys a shared connection exactly once after all owners release it", async () => {
    const shared = makeFakeClient();
    session("owner", { server: shared });
    session("borrower", { server: shared });
    await pool.cleanupAll();
    expect(shared.cleanup).toHaveBeenCalledTimes(1);
    expect(internals.activeSessions).toEqual({});
    expect(internals.idleSessions).toEqual({});
  });
});

/**
 * MCP_SHARE_BACKEND_CONNECTIONS at the pool: which connection a new session is
 * lent, and which it must never be. The two sessions' traffic on one
 * connection is covered end to end in metamcp-proxy.shared-connections.test.ts.
 */
describe("McpServerPool sharing connections between sessions", () => {
  type LiveClient = FakeClient & { client: { ping: ReturnType<typeof vi.fn> } };
  type SharingInternals = Internals & {
    checkActiveSessionHealth: () => Promise<void>;
    cleanupExpiredSessions: () => Promise<void>;
  };
  const saved = process.env.MCP_SHARE_BACKEND_CONNECTIONS;
  let opened: LiveClient[];
  let pool: McpServerPool;
  let internals: SharingInternals;

  beforeEach(() => {
    vi.useFakeTimers();
    opened = [];
    vi.mocked(connectMetaMcpClient)
      .mockReset()
      .mockImplementation(async () => {
        const client: LiveClient = Object.assign(makeFakeClient(), {
          client: { ping: vi.fn().mockResolvedValue({}) },
        });
        opened.push(client);
        return client as unknown as ConnectedClient;
      });
    process.env.MCP_SHARE_BACKEND_CONNECTIONS = "true";
    pool = new PoolConstructor(1, 400, 50);
    internals = pool as unknown as SharingInternals;
  });

  afterEach(async () => {
    vi.useRealTimers();
    await pool.cleanupAll();
    vi.restoreAllMocks();
    if (saved === undefined) delete process.env.MCP_SHARE_BACKEND_CONNECTIONS;
    else process.env.MCP_SHARE_BACKEND_CONNECTIONS = saved;
  });

  const get = (sessionId: string, given: Partial<ServerParameters> = {}) =>
    pool.getSession(sessionId, "server", { ...params, ...given });
  /** Lets the background spare finish connecting. */
  const settle = () => vi.advanceTimersByTimeAsync(0);

  it("holds one connection and one spare however many sessions come", async () => {
    const first = await get("s0");
    await settle();
    for (let i = 1; i < 20; i++) expect(await get(`s${i}`)).toBe(first);

    expect(opened).toHaveLength(2);
    expect(pool.getPoolStatus()).toMatchObject({
      idle: 1,
      active: 1,
      pending: 0,
      perServerCounts: { server: 2 },
    });
    // Each session is an owner: only the last one to leave gives it up.
    for (let i = 0; i < 19; i++) await pool.cleanupSession(`s${i}`);
    expect(opened[0].cleanup).not.toHaveBeenCalled();
    await pool.cleanupSession("s19");
    expect(opened[0].cleanup).toHaveBeenCalledTimes(1);
    expect(opened[1].cleanup).not.toHaveBeenCalled();
  });

  it("gives every session a connection when many arrive before any is open, and lends to the ones after them", async () => {
    const together = await Promise.all(
      Array.from({ length: 30 }, (_, i) => get(`s${i}`)),
    );
    await settle();

    expect(together.every(Boolean)).toBe(true);
    // No more than without sharing: one each, and the spare.
    expect(opened.length).toBeLessThanOrEqual(31);
    const before = opened.length;
    const later = await Promise.all(
      Array.from({ length: 30 }, (_, i) => get(`later${i}`)),
    );
    expect(opened).toHaveLength(before);
    expect(new Set(later)).toEqual(new Set([together[0]]));
  });

  it("lets the extra connections of a rush close, even while sessions keep coming", async () => {
    await Promise.all(Array.from({ length: 5 }, (_, i) => get(`s${i}`)));
    await settle();
    expect(pool.getPoolStatus().active).toBe(5);

    // One session arrives, then the longest idle one leaves, five times over.
    for (let i = 0; i < 5; i++) {
      await vi.advanceTimersByTimeAsync(1_000);
      await get(`new${i}`);
      await pool.cleanupSession(`s${i}`);
    }

    expect(pool.getPoolStatus()).toMatchObject({ idle: 1, active: 1 });
  });

  it("passes over a connection that missed its last health check for the next one, until it answers again", async () => {
    const [first, second] = await Promise.all([get("first"), get("second")]);
    expect(second).not.toBe(first);

    const stalled = first as unknown as LiveClient;
    // Asked twice in one check, silent both times.
    stalled.client.ping
      .mockRejectedValueOnce(new Error("timed out"))
      .mockRejectedValueOnce(new Error("timed out"));
    await internals.checkActiveSessionHealth();
    expect(await get("while-stalled")).toBe(second);
    expect(await get("first")).toBe(first);
    expect(stalled.cleanup).not.toHaveBeenCalled();

    await internals.checkActiveSessionHealth();
    expect(await get("after-it-answered")).toBe(first);
    expect(stalled.client.ping).toHaveBeenCalledTimes(3);
  });

  it("never lends a connection that is being closed", async () => {
    const first = await get("first");
    expect(await get("second")).toBe(first);
    const closing = deferred();
    opened[0].cleanup.mockImplementation(() => closing.promise);

    const invalidation = pool.invalidateServerConnection("first", "server");
    const next = await get("third");
    expect(next).toBeDefined();
    expect(next).not.toBe(first);
    expect(await get("second")).toBe(next);

    closing.resolve();
    await invalidation;
    expect(opened[0].cleanup).toHaveBeenCalledTimes(1);
  });

  it.each<[string, Partial<ServerParameters>]>([
    ["address", { url: "http://elsewhere:3000/mcp" }],
    ["name", { name: "renamed" }],
    ["bearer", { bearerToken: "enc:v1:other" }],
    ["headers", { headers: { "X-Tenant": "two" } }],
    [
      "OAuth token",
      { oauth_tokens: { access_token: "new", token_type: "Bearer" } },
    ],
  ])(
    "does not lend a connection opened before the server's %s changed",
    async (_what, change) => {
      const before = await get("before");
      const after = await get("after", change);
      await settle();

      // A spare opened with the old settings may still be taken, as without
      // sharing; the connection already in use is not handed on.
      expect(after).not.toBe(before);
      expect(await get("before")).toBe(before);
    },
  );

  it("still lends after a save that changed nothing about the connection", async () => {
    const before = await get("before");
    await settle();
    await pool.invalidateIdleSession("server", {
      ...params,
      description: "Edited",
      headers: {},
    });

    expect(await get("after", { description: "Edited", headers: {} })).toBe(
      before,
    );
  });

  it("an expired session only gives up its own hold", async () => {
    const { configService } = await import("../config.service");
    vi.mocked(configService.getSessionLifetime).mockResolvedValueOnce(60_000);
    const shared = await get("idle-too-long");
    expect(await get("in-use")).toBe(shared);
    internals.sessionTimestamps["idle-too-long"] = Date.now() - 120_000;

    await internals.cleanupExpiredSessions();

    expect(pool.getActiveSessionIds()).toEqual(["in-use"]);
    expect(await get("in-use")).toBe(shared);
    expect(opened[0].cleanup).not.toHaveBeenCalled();
  });
});

describe("McpServerPool giving up a connection with calls running on it", () => {
  type Opened = FakeClient & {
    /** End the call(s) running on this connection. */
    endCalls: () => void;
    drop: () => void;
  };
  let pool: McpServerPool;
  let internals: Internals;
  let opened: Opened[];

  /** Every connection opened from here on has a call running on it. */
  function start(maxTotal = 100, maxPerServer = 5) {
    pool = new PoolConstructor(1, maxTotal, maxPerServer);
    internals = pool as unknown as Internals;
    // No spares, so `opened` holds exactly what the sessions were given.
    vi.spyOn(internals, "createIdleSessionAsync").mockImplementation(() => {});
  }

  beforeEach(() => {
    vi.useFakeTimers();
    opened = [];
    vi.mocked(connectMetaMcpClient).mockReset();
    vi.mocked(connectMetaMcpClient).mockImplementation(
      async (_params, onTransportDrop) => {
        const calls = deferred();
        const client: Opened = Object.assign(makeFakeClient(), {
          finishCalls: () => calls.promise,
          endCalls: calls.resolve,
          drop: () => onTransportDrop?.("error", new Error("terminated")),
        });
        opened.push(client);
        return client as unknown as ConnectedClient;
      },
    );
    start();
  });

  afterEach(async () => {
    for (const client of opened) client.endCalls();
    await pool.cleanupAll();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  const get = (id: string, server = "server") =>
    pool.getSession(id, server, { ...params, uuid: server });
  const settle = () => vi.advanceTimersByTimeAsync(0);

  it("tells its sessions at once, does not hold up the caller, and closes it once after the last call", async () => {
    const first = await get("a");
    const told = vi.fn();
    opened[0].listChangedSubscribers.add(told);

    await pool.invalidateServerConnection("a", "server");
    expect(told).toHaveBeenCalledTimes(1);
    expect(opened[0].cleanup).not.toHaveBeenCalled();
    expect(await get("a")).not.toBe(first);
    expect(await get("b")).not.toBe(first);

    // The minute check retries closes that failed. This is not one.
    await internals.checkIdleSessionHealth();
    expect(opened[0].cleanup).not.toHaveBeenCalled();

    opened[0].endCalls();
    await settle();
    expect(opened[0].cleanup).toHaveBeenCalledTimes(1);
    expect(internals.countConnectionsForServer("server")).toBe(2);
  });

  it("closes one whose call never ends at the longest time a call may take", async () => {
    // The total cap (60 s here) plus one request timeout (60 s): the cap is
    // only checked when progress arrives.
    await get("a");
    await pool.invalidateServerConnection("a", "server");

    await vi.advanceTimersByTimeAsync(119_999);
    expect(opened[0].cleanup).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(opened[0].cleanup).toHaveBeenCalledTimes(1);
  });

  it("uses the default limit when the setting cannot be read", async () => {
    const { configService } = await import("../config.service");
    vi.mocked(configService.getMcpMaxTotalTimeout).mockRejectedValueOnce(
      new Error("database is down"),
    );
    vi.spyOn(logger, "warn").mockImplementation(() => undefined);
    await get("a");
    await pool.invalidateServerConnection("a", "server");

    await vi.advanceTimersByTimeAsync(659_999);
    expect(opened[0].cleanup).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(opened[0].cleanup).toHaveBeenCalledTimes(1);
  });

  it("does not wait for a setting that never arrives", async () => {
    const { configService } = await import("../config.service");
    vi.mocked(configService.getMcpMaxTotalTimeout).mockReturnValue(
      new Promise(() => {}),
    );
    await get("a");
    await get("b", "other");
    await pool.invalidateServerConnection("a", "server");
    await pool.invalidateServerConnection("b", "other");

    opened[0].endCalls();
    await settle();
    expect(opened[0].cleanup).toHaveBeenCalledTimes(1);

    await vi.advanceTimersByTimeAsync(660_000);
    expect(opened[1].cleanup).toHaveBeenCalledTimes(1);
    vi.mocked(configService.getMcpMaxTotalTimeout).mockResolvedValue(60_000);
  });

  it("ignores a drop it reports later, but not one of the connection that replaced it", async () => {
    await get("a");
    opened[0].drop();
    await settle();
    const replacement = await get("a");
    expect(replacement).toBe(opened[1]);

    opened[0].drop();
    await settle();
    expect(await get("a")).toBe(replacement);

    // Closed by now, and still not to be listened to.
    opened[0].endCalls();
    await settle();
    opened[0].drop();
    await settle();
    expect(await get("a")).toBe(replacement);

    opened[1].drop();
    await settle();
    expect(await get("a")).toBe(opened[2]);
  });

  it("does not lose a drop that arrives before the connection is handed to its session", async () => {
    vi.mocked(connectMetaMcpClient).mockImplementationOnce(
      async (_params, onTransportDrop) => {
        const client = makeFakeClient();
        opened.push(client as Opened);
        client.finishCalls = undefined;
        (client as Opened).endCalls = () => undefined;
        onTransportDrop?.("error", new Error("terminated"));
        return client as unknown as ConnectedClient;
      },
    );

    expect(await get("a")).toBeUndefined();
    expect(opened[0].cleanup).toHaveBeenCalledTimes(1);
    expect(await get("a")).toBe(opened[1]);
  });

  it("makes room at the per-server cap for a caller who would be refused", async () => {
    const warn = vi.spyOn(logger, "warn").mockImplementation(() => undefined);
    start(100, 2);
    await get("a");
    await get("b");
    await pool.invalidateServerConnection("a", "server");

    // Both places are taken by calls. The first caller gets the older one's.
    expect(await get("a")).toBe(opened[2]);
    expect(opened[0].cleanup).toHaveBeenCalledTimes(1);
    // From then on there is one to borrow, so no other call is cut.
    expect(await get("b")).toBe(opened[2]);
    expect(await get("c")).toBe(opened[2]);
    expect(opened[1].cleanup).not.toHaveBeenCalled();
    expect(warn.mock.calls.flat().join()).toContain(
      "closing a given-up connection for server server",
    );
  });

  it("does not make room for a spare", async () => {
    start(100, 1);
    await get("a");
    await pool.invalidateServerConnection("a", "server");

    await internals.createIdleSession("server", params);
    expect(opened).toHaveLength(1);
    expect(opened[0].cleanup).not.toHaveBeenCalled();
  });

  it("does not make room for a spare at the total cap either", async () => {
    start(2);
    await get("a");
    await pool.invalidateServerConnection("a", "server");
    // From here on a new connection brings its spare, as in production.
    vi.mocked(internals.createIdleSessionAsync).mockRestore();

    expect(await get("a")).toBe(opened[1]);
    await settle();
    await internals.createIdleSession("server", params);
    expect(opened).toHaveLength(2);
    expect(opened[0].cleanup).not.toHaveBeenCalled();

    // With its place free again, the spare is opened.
    opened[0].endCalls();
    await settle();
    await internals.createIdleSession("server", params);
    expect(opened).toHaveLength(3);
  });

  it("goes before another server's connection at the total cap, and after a spare", async () => {
    vi.spyOn(logger, "warn").mockImplementation(() => undefined);
    start(3);
    await get("a");
    await get("b", "other");
    await internals.createIdleSession("third", { ...params, uuid: "third" });
    await pool.invalidateServerConnection("a", "server");
    const [givenUp, inUse, spare] = opened;

    expect(await get("a")).toBeDefined();
    expect(spare.cleanup).toHaveBeenCalledTimes(1);
    expect(givenUp.cleanup).not.toHaveBeenCalled();

    expect(await get("c", "fourth")).toBeDefined();
    expect(givenUp.cleanup).toHaveBeenCalledTimes(1);
    expect(inUse.cleanup).not.toHaveBeenCalled();
  });

  it("counts against capacity but not as a way to reach the server", async () => {
    await get("a");
    await pool.invalidateServerConnection("a", "server");

    expect(internals.getTotalConnectionCount()).toBe(1);
    expect(pool.getPoolStatus()).toMatchObject({
      idle: 0,
      active: 0,
      pending: 1,
      perServerCounts: { server: 0 },
    });
  });

  it("is closed at once, and once, by a shutdown", async () => {
    await get("a");
    await pool.invalidateServerConnection("a", "server");

    await pool.cleanupAll();
    expect(opened[0].cleanup).toHaveBeenCalledTimes(1);
    expect(internals.getTotalConnectionCount()).toBe(0);
    // Closing it ends its calls, which must not start a second close.
    opened[0].endCalls();
    await settle();
    expect(opened[0].cleanup).toHaveBeenCalledTimes(1);
  });
});
