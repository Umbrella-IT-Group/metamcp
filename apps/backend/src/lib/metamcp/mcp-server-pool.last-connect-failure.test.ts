/**
 * The pool's "last connect failed" record: the time of a server's most recent
 * failed connect and a short scrubbed reason, for the servers page.
 *
 * It is an indicator and gates nothing, so the claims are: a failed connect
 * sets it; the next successful connect clears it; a failure never touches the
 * error tracker (the thing that DOES gate a server: Error Status, the circuit
 * breaker); and the reason carries no secret. In memory only, so a gateway
 * restart clears it (accepted; the servers-page hint and UMBRELLA_FORK.md say
 * so).
 *
 * Oracle: the connect-failure stamp's lifecycle (mcp-server-pool.test.ts, the
 * /health/upstream truthfulness block): set by the connect result, cleared by
 * the next success. The reason rides with that stamp.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("./client", () => ({ connectMetaMcpClient: vi.fn() }));
vi.mock("../config.service", () => ({
  configService: {
    getSessionLifetime: vi.fn().mockResolvedValue(null),
    getMaxConnections: vi.fn().mockResolvedValue(100),
    getMaxConnectionsPerServer: vi.fn().mockResolvedValue(5),
    getMcpTimeout: vi.fn().mockResolvedValue(60000),
    getMcpMaxTotalTimeout: vi.fn().mockResolvedValue(600000),
    getMcpResetTimeoutOnProgress: vi.fn().mockResolvedValue(true),
    getMaxAttempts: vi.fn().mockResolvedValue(3),
  },
}));
vi.mock("../../db/repositories/mcp-servers.repo", () => ({
  mcpServersRepository: {},
}));
vi.mock("./server-error-tracker", () => ({
  serverErrorTracker: {
    recordServerCrash: vi.fn(),
    resetServerAttempts: vi.fn(),
    markSuccess: vi.fn(),
    getServerAttempts: vi.fn().mockReturnValue(0),
    isServerInErrorState: vi.fn().mockResolvedValue(false),
    resetServerErrorState: vi.fn(),
  },
}));

import { connectMetaMcpClient } from "./client";
import { McpServerPool } from "./mcp-server-pool";
import { serverErrorTracker } from "./server-error-tracker";

const PoolConstructor = McpServerPool as unknown as new () => McpServerPool;
const connectMock = vi.mocked(connectMetaMcpClient);

type Internals = {
  serverParamsCache: Record<string, unknown>;
  createNewConnection: (params: {
    uuid: string;
    name: string;
  }) => Promise<unknown>;
};

const SERVER = { uuid: "srv-1", name: "wordpress-staging" };

let pool: McpServerPool;
let internals: Internals;

/** A connect that fails: reports each attempt's reason, then gives up. */
const failWith = (...reasons: string[]) =>
  connectMock.mockImplementation(async (_params, _crash, _drop, deps) => {
    for (const reason of reasons) deps?.onConnectAttemptFailed?.({ reason });
    return undefined;
  });

beforeEach(() => {
  connectMock.mockReset();
  vi.mocked(serverErrorTracker.recordServerCrash).mockClear();
  vi.mocked(serverErrorTracker.resetServerErrorState).mockClear();
  pool = new PoolConstructor();
  internals = pool as never;
});

afterEach(() => {
  vi.restoreAllMocks();
  void pool.cleanupAll();
});

describe("last connect failure", () => {
  it("is set by a failed connect, with the failure time and the reason", async () => {
    failWith("getaddrinfo ENOTFOUND stage.example.org");
    const before = Date.now();

    await internals.createNewConnection(SERVER);

    const failure = pool.getLastConnectFailures()[SERVER.uuid];
    expect(failure?.reason).toBe("getaddrinfo ENOTFOUND stage.example.org");
    expect(failure?.at).toBeGreaterThanOrEqual(before);
    expect(failure?.at).toBeLessThanOrEqual(Date.now());
  });

  it("keeps the reason of the LAST attempt of a connect that retried", async () => {
    failWith("first reason", "second reason", "third reason");

    await internals.createNewConnection(SERVER);

    expect(pool.getLastConnectFailures()[SERVER.uuid]?.reason).toBe(
      "third reason",
    );
  });

  it("says so in fixed text when the connect gave no reason", async () => {
    connectMock.mockResolvedValue(undefined);

    await internals.createNewConnection(SERVER);

    expect(pool.getLastConnectFailures()[SERVER.uuid]?.reason).toBe(
      "No connection was established (see the connection log)",
    );
  });

  it("is cleared by the next successful connect", async () => {
    failWith("connect ECONNREFUSED 172.18.0.13:3000");
    await internals.createNewConnection(SERVER);
    expect(pool.getLastConnectFailures()[SERVER.uuid]).toBeDefined();
    connectMock.mockResolvedValue({ client: {}, cleanup: vi.fn() } as never);

    await internals.createNewConnection(SERVER);

    expect(pool.getLastConnectFailures()).toEqual({});
  });

  it("stays after a later failure but moves to the newer time and reason", async () => {
    failWith("old reason");
    await internals.createNewConnection(SERVER);
    const first = pool.getLastConnectFailures()[SERVER.uuid];
    failWith("newer reason");

    await internals.createNewConnection(SERVER);

    const second = pool.getLastConnectFailures()[SERVER.uuid];
    expect(second?.reason).toBe("newer reason");
    expect(second?.at).toBeGreaterThanOrEqual(first?.at ?? Infinity);
  });

  it("gates nothing: no crash count, no error-state change, no pooled state", async () => {
    failWith("getaddrinfo ENOTFOUND stage.example.org");

    await internals.createNewConnection(SERVER);

    expect(serverErrorTracker.recordServerCrash).not.toHaveBeenCalled();
    expect(serverErrorTracker.resetServerErrorState).not.toHaveBeenCalled();
    expect(internals.serverParamsCache).toEqual({});
  });

  it("scrubs the reason: no URL path, query, user info, header or token", async () => {
    failWith(
      "fetch failed for https://svc:hunter2@gw.example.org/t/pathtoken123/mcp?api_key=QUERYSECRET Authorization: Bearer headersecret999",
    );

    await internals.createNewConnection(SERVER);

    const reason = pool.getLastConnectFailures()[SERVER.uuid]?.reason ?? "";
    expect(reason).toContain("https://gw.example.org");
    for (const leaked of [
      "svc",
      "hunter2",
      "pathtoken123",
      "QUERYSECRET",
      "headersecret999",
    ]) {
      expect(reason).not.toContain(leaked);
    }
  });

  it("is handed out as a copy, not the live record", async () => {
    failWith("a reason");
    await internals.createNewConnection(SERVER);

    const handedOut = pool.getLastConnectFailures();
    const entry = handedOut[SERVER.uuid];
    if (!entry) throw new Error("expected a failure record");
    entry.reason = "changed by the caller";
    delete handedOut[SERVER.uuid];

    expect(pool.getLastConnectFailures()[SERVER.uuid]?.reason).toBe("a reason");
  });
});
