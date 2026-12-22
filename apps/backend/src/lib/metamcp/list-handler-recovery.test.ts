import { inspect } from "node:util";

import { StreamableHTTPError } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { ServerParameters } from "@repo/zod-types";
import { describe, expect, it, vi } from "vitest";

import logger from "@/utils/logger";

// The last describe drives the real pool; only its connects are faked.
vi.mock("./client", () => ({ connectMetaMcpClient: vi.fn() }));
vi.mock("../config.service", () => ({ configService: {} }));
vi.mock("../../db/repositories/mcp-servers.repo", () => ({
  mcpServersRepository: {},
}));

import { ConnectedClient, connectMetaMcpClient } from "./client";
import {
  RecoverySessionPool,
  requestWithSessionRecovery,
} from "./list-handler-recovery";
import { McpServerPool } from "./mcp-server-pool";

// The exact envelope shape the backend produces when its session died
// (matches session-error.test.ts fixtures). isRecoverableBackendError
// must classify it as recoverable.
const sessionLostError = () =>
  new Error(
    'Error POSTing to endpoint (HTTP 404): {"jsonrpc":"2.0","id":"server-error","error":{"code":-32600,"message":"Session not found"}}',
  );

const transportLostError = () => new Error("Not connected");

const makeSession = (label: string): ConnectedClient =>
  ({ label }) as unknown as ConnectedClient;

const params = { uuid: "server-1", name: "test-server" } as ServerParameters;

const makePool = (freshSession: ConnectedClient | undefined) => {
  const pool: RecoverySessionPool = {
    // The failed client still holds its slot unless a test says otherwise.
    isPooledClient: vi.fn().mockReturnValue(true),
    invalidateServerConnection: vi.fn().mockResolvedValue(undefined),
    getSession: vi.fn().mockResolvedValue(freshSession),
  };
  return pool;
};

const baseOpts = (pool: RecoverySessionPool, session: ConnectedClient) => ({
  pool,
  sessionId: "session-abc",
  serverUuid: "server-1",
  params,
  namespaceUuid: "ns-1",
  operation: "tools/list",
  serverName: "test-server",
  session,
});

describe("requestWithSessionRecovery", () => {
  it("returns the first attempt's result without touching the pool", async () => {
    const session = makeSession("stale");
    const pool = makePool(undefined);
    const attempt = vi.fn().mockResolvedValue(["tool-a"]);

    const result = await requestWithSessionRecovery({
      ...baseOpts(pool, session),
      attempt,
    });

    expect(result).toEqual(["tool-a"]);
    expect(attempt).toHaveBeenCalledTimes(1);
    expect(attempt).toHaveBeenCalledWith(session);
    expect(pool.invalidateServerConnection).not.toHaveBeenCalled();
    expect(pool.getSession).not.toHaveBeenCalled();
  });

  it("invalidates, re-acquires, and retries once on a session-lost envelope", async () => {
    const stale = makeSession("stale");
    const fresh = makeSession("fresh");
    const pool = makePool(fresh);
    const attempt = vi
      .fn()
      .mockRejectedValueOnce(sessionLostError())
      .mockResolvedValueOnce(["tool-b"]);
    const onFreshSession = vi.fn();

    const result = await requestWithSessionRecovery({
      ...baseOpts(pool, stale),
      attempt,
      onFreshSession,
    });

    expect(result).toEqual(["tool-b"]);
    expect(pool.invalidateServerConnection).toHaveBeenCalledWith(
      "session-abc",
      "server-1",
    );
    expect(pool.getSession).toHaveBeenCalledWith(
      "session-abc",
      "server-1",
      params,
      "ns-1",
    );
    expect(onFreshSession).toHaveBeenCalledWith(fresh);
    expect(attempt).toHaveBeenNthCalledWith(1, stale);
    expect(attempt).toHaveBeenNthCalledWith(2, fresh);
  });

  it("recovers from the SDK transport-lost envelope too", async () => {
    const stale = makeSession("stale");
    const fresh = makeSession("fresh");
    const pool = makePool(fresh);
    const attempt = vi
      .fn()
      .mockRejectedValueOnce(transportLostError())
      .mockResolvedValueOnce("ok");

    await expect(
      requestWithSessionRecovery({ ...baseOpts(pool, stale), attempt }),
    ).resolves.toBe("ok");
    expect(pool.invalidateServerConnection).toHaveBeenCalledTimes(1);
  });

  it("rethrows non-recoverable errors without invalidating the pool", async () => {
    const session = makeSession("stale");
    const pool = makePool(undefined);
    const boom = new Error("schema validation failed");
    const attempt = vi.fn().mockRejectedValue(boom);

    await expect(
      requestWithSessionRecovery({ ...baseOpts(pool, session), attempt }),
    ).rejects.toBe(boom);
    expect(pool.invalidateServerConnection).not.toHaveBeenCalled();
    expect(attempt).toHaveBeenCalledTimes(1);
  });

  it("throws a re-init error when no fresh session can be established", async () => {
    const session = makeSession("stale");
    const pool = makePool(undefined);
    const attempt = vi.fn().mockRejectedValue(sessionLostError());

    await expect(
      requestWithSessionRecovery({ ...baseOpts(pool, session), attempt }),
    ).rejects.toThrow(
      /Failed to re-initialize session for server server-1 .* tools\/list/,
    );
    expect(attempt).toHaveBeenCalledTimes(1);
  });

  it("propagates the retry's failure when the fresh session also fails", async () => {
    const stale = makeSession("stale");
    const fresh = makeSession("fresh");
    const pool = makePool(fresh);
    const secondFailure = new Error("backend exploded after reconnect");
    const attempt = vi
      .fn()
      .mockRejectedValueOnce(sessionLostError())
      .mockRejectedValueOnce(secondFailure);

    await expect(
      requestWithSessionRecovery({ ...baseOpts(pool, stale), attempt }),
    ).rejects.toBe(secondFailure);
    expect(attempt).toHaveBeenCalledTimes(2);
  });
});

describe("requestWithSessionRecovery does not recover a backend refusal", () => {
  // A transport-shaped refusal is an answer to this request, even if the
  // body quotes the substring markers used by the lost-connection detectors.
  const BODY_SECRET = "backend-body-text-that-must-not-be-logged";
  const refusals = [401, 403].flatMap((status) => [
    {
      status,
      via: "Streamable HTTP",
      error: new StreamableHTTPError(
        status,
        `Error POSTing to endpoint: Not connected ${BODY_SECRET}`,
      ),
    },
    {
      status,
      via: "a wrapped Streamable HTTP error",
      error: new Error("request failed", {
        cause: new StreamableHTTPError(
          status,
          `Error POSTing to endpoint: HTTP 404 Session not found ${BODY_SECRET}`,
        ),
      }),
    },
  ]);

  it.each(refusals)(
    "does not invalidate or retry HTTP $status via $via, or report a lost connection",
    async ({ error }) => {
      const warn = vi.spyOn(logger, "warn").mockImplementation(() => undefined);
      const pool = makePool(makeSession("fresh"));
      const onFreshSession = vi.fn();
      const attempt = vi
        .fn()
        .mockRejectedValueOnce(error)
        .mockResolvedValueOnce(["tool-a"]);

      await expect(
        requestWithSessionRecovery({
          ...baseOpts(pool, makeSession("stale")),
          attempt,
          onFreshSession,
        }),
      ).rejects.toBe(error);

      expect(attempt).toHaveBeenCalledTimes(1);
      expect(pool.invalidateServerConnection).not.toHaveBeenCalled();
      expect(pool.getSession).not.toHaveBeenCalled();
      expect(onFreshSession).not.toHaveBeenCalled();
      expect(warn).not.toHaveBeenCalled();
      warn.mockRestore();
    },
  );

  it("keeps the diagnostic text for a non-refusal envelope (negative control)", async () => {
    const warn = vi.spyOn(logger, "warn").mockImplementation(() => undefined);
    const attempt = vi
      .fn()
      .mockRejectedValueOnce(sessionLostError())
      .mockResolvedValueOnce(["tool-a"]);

    await requestWithSessionRecovery({
      ...baseOpts(makePool(makeSession("fresh")), makeSession("stale")),
      attempt,
    });

    expect(inspect(warn.mock.calls)).toContain("Session not found");
    warn.mockRestore();
  });
});

describe("requestWithSessionRecovery over a connection two sessions held", () => {
  it("does not close the connection one session already replaced when the other's listing fails late", async () => {
    const opened: ConnectedClient[] = [];
    vi.mocked(connectMetaMcpClient).mockImplementation(async () => {
      const connection = {
        cleanup: vi.fn().mockResolvedValue(undefined),
        listChangedSubscribers: new Set(),
      } as unknown as ConnectedClient;
      opened.push(connection);
      return connection;
    });
    // One connection per server, so the second session is lent the first's.
    const pool = new (McpServerPool as unknown as new (
      idle: number,
      total: number,
      perServer: number,
    ) => McpServerPool)(1, 100, 1);
    const invalidate = vi.spyOn(pool, "invalidateServerConnection");
    const acquire = (sessionId: string) =>
      pool.getSession(
        sessionId,
        params.uuid,
        params,
      ) as Promise<ConnectedClient>;
    const dead = await acquire("session-a");
    expect(await acquire("session-b")).toBe(dead);

    // The backend restarted: a listing over the old connection fails, over any
    // other it answers. B's failure arrives only after A has recovered.
    let failLate: () => void = () => undefined;
    const late = new Promise<void>((resolve) => {
      failLate = resolve;
    });
    const listFor = (sessionId: string) =>
      requestWithSessionRecovery({
        ...baseOpts(pool, dead),
        sessionId,
        attempt: async (connection) => {
          if (connection !== dead) return ["tool-a"];
          if (sessionId === "session-b") await late;
          throw sessionLostError();
        },
      });
    const listingB = listFor("session-b");
    await expect(listFor("session-a")).resolves.toEqual(["tool-a"]);
    const replacement = await acquire("session-a");
    failLate();

    await expect(listingB).resolves.toEqual(["tool-a"]);
    expect(invalidate).toHaveBeenCalledTimes(1);
    expect(replacement.cleanup).not.toHaveBeenCalled();
    expect(await acquire("session-a")).toBe(replacement);
    expect(await acquire("session-b")).toBe(replacement);
    expect(opened).toEqual([dead, replacement]);
    await pool.cleanupAll();
  });
});
