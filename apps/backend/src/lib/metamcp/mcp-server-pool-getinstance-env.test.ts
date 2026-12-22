/**
 * Regression test for `McpServerPool.getInstance()` honoring
 * MAX_TOTAL_CONNECTIONS / MAX_CONNECTIONS_PER_SERVER (JOB-1, fix-pool-cap-env).
 *
 * This is the test `mcp-server-pool-config.test.ts` (in the base branch,
 * PR #73) explicitly says it is NOT: those tests build the pool via the raw
 * private constructor, a path prod never runs. Prod builds the singleton
 * through `getInstance()` — confirmed by independent audit to hardcode
 * `100`/`5` and bypass the constructor's env-parse defaults entirely since
 * commit 806c2b2. THIS file exercises `getInstance()` itself, the actual
 * prod path, proving the two real outages it traces to are fixed:
 *   - a MAX_TOTAL_CONNECTIONS=400 cap raise — never took effect; pool
 *     silently kept enforcing 100.
 *   - a MAX_CONNECTIONS_PER_SERVER=50 raise — never took effect; pool
 *     silently kept enforcing 5.
 *
 * `getInstance()` is a singleton, so honoring env across independent test
 * cases needs `McpServerPool.resetInstanceForTests()` (new, test-only) to
 * clear the cached instance between runs — otherwise every test after the
 * first would just get back the first test's already-constructed pool.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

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

import logger from "@/utils/logger";

import { type ConnectedClient, connectMetaMcpClient } from "./client";
import { McpServerPool } from "./mcp-server-pool";

describe("McpServerPool.getInstance — honors MAX_TOTAL_CONNECTIONS / MAX_CONNECTIONS_PER_SERVER", () => {
  const savedPerServer = process.env.MAX_CONNECTIONS_PER_SERVER;
  const savedTotal = process.env.MAX_TOTAL_CONNECTIONS;

  beforeEach(() => {
    delete process.env.MAX_CONNECTIONS_PER_SERVER;
    delete process.env.MAX_TOTAL_CONNECTIONS;
    // Defensive — no test in this file should leave a singleton behind, but
    // a prior failing run elsewhere in the same worker could have.
    McpServerPool.resetInstanceForTests();
  });

  afterEach(() => {
    // Stop the real intervals the singleton started, THEN clear the
    // reference — resetInstanceForTests() only clears the pointer, it
    // doesn't tear down timers/sessions (documented on the method itself).
    void McpServerPool.getInstance().cleanupAll();
    McpServerPool.resetInstanceForTests();
    if (savedPerServer === undefined) {
      delete process.env.MAX_CONNECTIONS_PER_SERVER;
    } else {
      process.env.MAX_CONNECTIONS_PER_SERVER = savedPerServer;
    }
    if (savedTotal === undefined) {
      delete process.env.MAX_TOTAL_CONNECTIONS;
    } else {
      process.env.MAX_TOTAL_CONNECTIONS = savedTotal;
    }
  });

  it("THE regression: getInstance() reflects env when called with no arguments (the real prod call shape)", () => {
    process.env.MAX_TOTAL_CONNECTIONS = "400";
    process.env.MAX_CONNECTIONS_PER_SERVER = "50";

    // Zero-arg call — exactly how `export const mcpServerPool =
    // McpServerPool.getInstance();` calls it in this file, module-load time.
    const pool = McpServerPool.getInstance();

    expect(pool.getPoolConfig()).toEqual({
      maxConnectionsPerServer: 50,
      maxTotalConnections: 400,
    });
  });

  it("defaults to 100/5 through getInstance() when env is unset (unchanged behavior)", () => {
    const pool = McpServerPool.getInstance();
    expect(pool.getPoolConfig()).toEqual({
      maxConnectionsPerServer: 5,
      maxTotalConnections: 100,
    });
  });

  it("explicit arguments to getInstance() still win over env (the override path tests rely on)", () => {
    process.env.MAX_TOTAL_CONNECTIONS = "999";
    process.env.MAX_CONNECTIONS_PER_SERVER = "999";

    const pool = McpServerPool.getInstance(1, 77, 9);

    expect(pool.getPoolConfig()).toEqual({
      maxConnectionsPerServer: 9,
      maxTotalConnections: 77,
    });
  });

  it("resetInstanceForTests() actually clears the cache — the next getInstance() constructs a new instance", () => {
    const first = McpServerPool.getInstance();
    // Without a reset, getInstance() must return the SAME cached object —
    // proving the singleton pattern itself is untouched by this fix.
    expect(McpServerPool.getInstance()).toBe(first);

    void first.cleanupAll();
    McpServerPool.resetInstanceForTests();

    process.env.MAX_TOTAL_CONNECTIONS = "250";
    const second = McpServerPool.getInstance();
    expect(second).not.toBe(first);
    expect(second.getPoolConfig().maxTotalConnections).toBe(250);
  });

  it.each([["production"], [undefined]])(
    "resetInstanceForTests() refuses when NODE_ENV is %s and keeps the live pool",
    (nodeEnv) => {
      const live = McpServerPool.getInstance();
      const saved = process.env.NODE_ENV;
      if (nodeEnv === undefined) {
        delete process.env.NODE_ENV;
      } else {
        process.env.NODE_ENV = nodeEnv;
      }
      try {
        expect(() => McpServerPool.resetInstanceForTests()).toThrow(
          /test-only/,
        );
      } finally {
        // Assigning undefined to process.env stores the string "undefined".
        if (saved === undefined) {
          delete process.env.NODE_ENV;
        } else {
          process.env.NODE_ENV = saved;
        }
      }
      expect(McpServerPool.getInstance()).toBe(live);
    },
  );
});

describe("McpServerPool.getInstance: MCP_SHARE_BACKEND_CONNECTIONS", () => {
  const NAMES = [
    "MCP_SHARE_BACKEND_CONNECTIONS",
    "MCP_ACTIVE_HEALTH_CHECK",
  ] as const;
  const saved = NAMES.map((name) => [name, process.env[name]] as const);
  const params = {
    uuid: "server",
    name: "fixture",
    type: "STREAMABLE_HTTP",
    url: "http://server:3000/mcp",
  } as ServerParameters;

  beforeEach(() => {
    for (const name of NAMES) delete process.env[name];
    McpServerPool.resetInstanceForTests();
    vi.mocked(connectMetaMcpClient).mockImplementation(
      async () =>
        ({
          cleanup: vi.fn(async () => {}),
          listChangedSubscribers: new Set(),
        }) as unknown as ConnectedClient,
    );
  });

  afterEach(async () => {
    await McpServerPool.getInstance().cleanupAll();
    McpServerPool.resetInstanceForTests();
    vi.mocked(connectMetaMcpClient).mockReset();
    vi.restoreAllMocks();
    for (const [name, value] of saved) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  });

  /** Whether a second session is given the first one's connection. */
  const shares = async () => {
    const pool = McpServerPool.getInstance();
    const first = await pool.getSession("first", "server", params);
    const second = await pool.getSession("second", "server", params);
    expect(first).toBeDefined();
    expect(second).toBeDefined();
    return first === second;
  };

  it.each([undefined, "", "  ", "false", "0", "off", "No", "disabled"])(
    "is off, silently, for %j",
    async (value) => {
      if (value !== undefined) {
        process.env.MCP_SHARE_BACKEND_CONNECTIONS = value;
      }
      const warn = vi.spyOn(logger, "warn");
      expect(await shares()).toBe(false);
      expect(warn).not.toHaveBeenCalled();
    },
  );

  it.each(["true", "1", "on", " YES ", "enabled"])(
    "is on for %j",
    async (value) => {
      process.env.MCP_SHARE_BACKEND_CONNECTIONS = value;
      expect(await shares()).toBe(true);
    },
  );

  it("is off, with a warning, for a value it does not know", async () => {
    process.env.MCP_SHARE_BACKEND_CONNECTIONS = "ture";
    const warn = vi.spyOn(logger, "warn").mockImplementation(() => {});
    expect(await shares()).toBe(false);
    expect(warn).toHaveBeenCalledWith(
      "MCP_SHARE_BACKEND_CONNECTIONS=ture invalid; falling back to default false.",
    );
  });

  it("stays off, with a warning, while the active health check is off", async () => {
    process.env.MCP_SHARE_BACKEND_CONNECTIONS = "true";
    process.env.MCP_ACTIVE_HEALTH_CHECK = "false";
    const warn = vi.spyOn(logger, "warn").mockImplementation(() => {});
    expect(await shares()).toBe(false);
    expect(warn).toHaveBeenCalledWith(
      expect.stringContaining("MCP_ACTIVE_HEALTH_CHECK=false"),
    );
  });

  it("is read once: a later change of the variable needs a restart", async () => {
    process.env.MCP_SHARE_BACKEND_CONNECTIONS = "true";
    McpServerPool.getInstance();
    process.env.MCP_SHARE_BACKEND_CONNECTIONS = "false";
    expect(await shares()).toBe(true);
  });
});
