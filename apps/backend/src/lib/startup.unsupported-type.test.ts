/**
 * Boot with rows an earlier version saved as STDIO or SSE: they are not handed
 * to the pool to warm, not changed in the database, and each is named in one
 * warning. The conversion helper is the real one, since it holds the gate.
 */
import { randomUUID } from "node:crypto";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { loggerMock, repo, namespacesRepo, pools } = vi.hoisted(() => ({
  loggerMock: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
  repo: {
    findAll: vi.fn(),
    // Tripwires for "the rows are kept as they are".
    update: vi.fn(),
    deleteByUuid: vi.fn(),
  },
  namespacesRepo: { findAll: vi.fn() },
  pools: {
    ensureIdleSessions: vi.fn(),
    ensureIdleServers: vi.fn(),
  },
}));

vi.mock("@/utils/logger", () => ({ default: loggerMock }));
vi.mock("../db/repositories", () => ({
  mcpServersRepository: repo,
  namespacesRepository: namespacesRepo,
}));
vi.mock("./bootstrap.service", () => ({
  initializeEnvironmentConfiguration: vi.fn(),
}));
vi.mock("./metamcp", () => ({
  metaMcpServerPool: { ensureIdleServers: pools.ensureIdleServers },
  mcpServerPool: { ensureIdleSessions: pools.ensureIdleSessions },
}));
vi.mock("../db/repositories/oauth-sessions.repo", () => ({
  oauthSessionsRepository: { findByMcpServerUuid: vi.fn() },
}));

import { initializeIdleServers } from "./startup";

const dbRow = (
  uuid: string,
  name: string,
  type: string,
  url: string | null,
) => ({
  uuid,
  name,
  type,
  url,
  headers: {},
  bearerToken: null,
  created_at: new Date("2026-11-11T00:00:00.000Z"),
  user_id: null,
});

const HTTP_UUID = "11111111-0000-4000-8000-000000000002";

// Fresh uuids per call: the helper names each unsupported server once per
// process, and every case here is a boot of its own.
const rows = () => [
  dbRow(randomUUID(), "stdio-one", "STDIO", null),
  dbRow(HTTP_UUID, "http-one", "STREAMABLE_HTTP", "https://http-one.invalid/"),
  dbRow(randomUUID(), "sse-one", "SSE", "https://sse-one.invalid/sse"),
];

const unsupportedWarnings = () =>
  loggerMock.warn.mock.calls
    .map((call) => String(call[0]))
    .filter((line) => line.includes("no longer supported"));

// startup.ts reports through console.log; keep the test output quiet.
let consoleLog: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  vi.clearAllMocks();
  consoleLog = vi.spyOn(console, "log").mockImplementation(() => {});
  repo.findAll.mockImplementation(async () => rows());
  namespacesRepo.findAll.mockResolvedValue([{ uuid: "ns-1" }]);
  pools.ensureIdleSessions.mockResolvedValue(undefined);
  pools.ensureIdleServers.mockResolvedValue(undefined);
});

afterEach(() => {
  consoleLog.mockRestore();
});

describe("initializeIdleServers with rows stored as STDIO or SSE", () => {
  it("warms only the Streamable HTTP server", async () => {
    await initializeIdleServers();

    expect(pools.ensureIdleSessions).toHaveBeenCalledTimes(1);
    expect(Object.keys(pools.ensureIdleSessions.mock.calls[0][0])).toEqual([
      HTTP_UUID,
    ]);
  });

  it("names each skipped server in one warning, however often it is read", async () => {
    const stored = rows();
    repo.findAll.mockResolvedValue(stored);

    await initializeIdleServers();
    await initializeIdleServers();

    const warnings = unsupportedWarnings();
    expect(warnings).toHaveLength(2);
    expect(warnings[0]).toContain(`stdio-one (${stored[0].uuid})`);
    expect(warnings[0]).toContain("STDIO");
    expect(warnings[1]).toContain(`sse-one (${stored[2].uuid})`);
    expect(warnings[1]).toContain("SSE");
  });

  it("leaves the stored rows unchanged", async () => {
    await initializeIdleServers();

    expect(repo.update).not.toHaveBeenCalled();
    expect(repo.deleteByUuid).not.toHaveBeenCalled();
  });

  it("still warms the namespaces", async () => {
    await initializeIdleServers();

    expect(pools.ensureIdleServers).toHaveBeenCalledWith(["ns-1"], false);
  });

  it("starts when every stored server is unsupported", async () => {
    repo.findAll.mockImplementation(async () =>
      rows().filter((row) => row.type !== "STREAMABLE_HTTP"),
    );

    await initializeIdleServers();

    expect(pools.ensureIdleSessions).not.toHaveBeenCalled();
    expect(pools.ensureIdleServers).toHaveBeenCalledWith(["ns-1"], false);
  });
});
