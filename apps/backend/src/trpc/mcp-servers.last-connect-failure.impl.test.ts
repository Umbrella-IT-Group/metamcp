/**
 * The servers list carries a "last connect failed" indicator from the
 * connection pool's memory. It is display only:
 *
 *  - a server whose latest connect failed gets `last_connect_failure` (the
 *    time, ISO 8601, and the pool's scrubbed reason);
 *  - the reason is connection detail, so only an administrator signed in
 *    (`full`) sees it; the time shows at every level;
 *  - a server with no failure on record is serialized exactly as before (no
 *    new key), and a failing server differs from a healthy one only by the new
 *    key: `error_status` and every other field are untouched;
 *  - listing reads the pool and tells it nothing: no reconnect, no
 *    invalidation, no error-tracker call.
 *
 * Oracle: the existing `list` contract (mcp-servers.admin-plane-scope.impl
 * test, "the listings") plus the owner's direction on the issue: a separate
 * indicator that gates nothing.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

// The `../db/repositories` barrel reaches db/index, which needs a live
// DATABASE_URL: stub it so the unit test needs no postgres.
vi.mock("../db/repositories", () => ({
  mcpServersRepository: {
    findAllAccessibleToUser: vi.fn(),
    findAll: vi.fn(),
  },
  namespaceMappingsRepository: { findNamespacesByServerUuid: vi.fn() },
}));

vi.mock("../lib/metamcp/mcp-server-pool", () => ({
  mcpServerPool: {
    getLastConnectFailures: vi.fn(() => ({})),
    invalidateServerConnection: vi.fn(),
    invalidateIdleSession: vi.fn(),
    ensureIdleSessionForNewServer: vi.fn(),
  },
}));
vi.mock("../lib/metamcp/metamcp-middleware/tool-overrides.functional", () => ({
  clearOverrideCache: vi.fn(),
}));
vi.mock("../lib/metamcp/metamcp-server-pool", () => ({
  metaMcpServerPool: {
    invalidateIdleServers: vi.fn(),
    invalidateOpenApiSessions: vi.fn(),
  },
}));
vi.mock("../lib/metamcp/server-error-tracker", () => ({
  serverErrorTracker: { resetServerErrorState: vi.fn() },
}));
vi.mock("../lib/metamcp/utils", () => ({ convertDbServerToParams: vi.fn() }));

import { mcpServersRepository } from "../db/repositories";
import { mcpServerPool } from "../lib/metamcp/mcp-server-pool";
import { serverErrorTracker } from "../lib/metamcp/server-error-tracker";
import { mcpServersImplementations } from "./mcp-servers.impl";

const FAILING = "11111111-1111-4111-8111-111111111111";
const HEALTHY = "22222222-2222-4222-8222-222222222222";
const FAILED_AT = Date.parse("2026-12-14T09:30:00.000Z");
const REASON = "getaddrinfo ENOTFOUND stage.example.org";

const row = (uuid: string, overrides: Record<string, unknown> = {}) =>
  ({
    uuid,
    name: `server-${uuid.slice(0, 4)}`,
    description: null,
    type: "STREAMABLE_HTTP",
    command: null,
    args: [],
    env: {},
    url: "https://stage.example.org/mcp",
    bearerToken: null,
    headers: {},
    error_status: "NONE",
    created_at: new Date("2026-11-01T00:00:00Z"),
    user_id: null,
    ...overrides,
  }) as never;

const failures = (record: Record<string, { at: number; reason: string }>) =>
  vi.mocked(mcpServerPool.getLastConnectFailures).mockReturnValue(record);

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(mcpServersRepository.findAllAccessibleToUser).mockResolvedValue([
    row(FAILING),
    row(HEALTHY),
  ]);
  vi.mocked(mcpServerPool.getLastConnectFailures).mockReturnValue({});
});

const byUuid = async (level: "full" | "names_only" | "redacted") => {
  const result = await mcpServersImplementations.list("user-1", level);
  expect(result.success).toBe(true);
  return Object.fromEntries(result.data.map((s) => [s.uuid, s]));
};

describe("mcpServers.list last_connect_failure", () => {
  it("is set for a server whose latest connect failed, with an ISO time and the reason", async () => {
    failures({ [FAILING]: { at: FAILED_AT, reason: REASON } });

    const servers = await byUuid("full");

    expect(servers[FAILING]?.last_connect_failure).toEqual({
      at: "2026-12-14T09:30:00.000Z",
      reason: REASON,
    });
  });

  it("is absent once the pool no longer holds a failure (the next successful connect cleared it)", async () => {
    failures({ [FAILING]: { at: FAILED_AT, reason: REASON } });
    expect((await byUuid("full"))[FAILING]?.last_connect_failure).toBeDefined();

    failures({});

    const servers = await byUuid("full");
    expect(servers[FAILING]).not.toHaveProperty("last_connect_failure");
  });

  it.each(["names_only", "redacted"] as const)(
    "shows the time but not the reason at the %s level",
    async (level) => {
      failures({ [FAILING]: { at: FAILED_AT, reason: REASON } });

      const servers = await byUuid(level);

      expect(servers[FAILING]?.last_connect_failure).toEqual({
        at: "2026-12-14T09:30:00.000Z",
        reason: null,
      });
      expect(JSON.stringify(servers)).not.toContain("ENOTFOUND");
    },
  );

  it("changes nothing else about the row: same fields, same error_status", async () => {
    const before = await byUuid("full");
    failures({ [FAILING]: { at: FAILED_AT, reason: REASON } });

    const after = await byUuid("full");

    const { last_connect_failure: added, ...rest } = after[FAILING] ?? {};
    expect(added).toBeDefined();
    expect(rest).toEqual(before[FAILING]);
    expect(after[FAILING]?.error_status).toBe("NONE");
    // The healthy neighbour is untouched, with no new key at all.
    expect(after[HEALTHY]).toEqual(before[HEALTHY]);
    expect(after[HEALTHY]).not.toHaveProperty("last_connect_failure");
  });

  it("only reads the pool: nothing is reconnected, invalidated or counted as an error", async () => {
    failures({ [FAILING]: { at: FAILED_AT, reason: REASON } });

    await byUuid("full");

    expect(mcpServerPool.invalidateServerConnection).not.toHaveBeenCalled();
    expect(mcpServerPool.invalidateIdleSession).not.toHaveBeenCalled();
    expect(mcpServerPool.ensureIdleSessionForNewServer).not.toHaveBeenCalled();
    expect(serverErrorTracker.resetServerErrorState).not.toHaveBeenCalled();
  });
});
