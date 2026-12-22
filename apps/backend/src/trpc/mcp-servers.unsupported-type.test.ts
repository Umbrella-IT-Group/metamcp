/**
 * Only Streamable HTTP servers can be stored: `mcpServers.create`, `.update`
 * and `.bulkImport` refuse a STDIO or SSE one, and `.reconnect` refuses a row
 * saved as one by an earlier version.
 *
 * Driven over HTTP through `fetchRequestHandler` with the REAL `@repo/trpc`
 * router, its input schemas and the real implementations, so three things are
 * proven together rather than inferred from a helper's return value:
 *  - the caller gets HTTP 400 with code BAD_REQUEST, not `success: false`
 *    inside an HTTP 200 (each method has a broad catch that would do that to
 *    a throw inside it);
 *  - bulk import's schema normalization (no type, empty type, `std`, any case
 *    of `stdio`) cannot carry a stdio entry past the gate;
 *  - nothing happens on a refusal: no repository read or write, no conversion
 *    to connect parameters, no pool call and no audit row.
 *
 * Only the layer under the implementations is replaced: repositories, pools,
 * the conversion helper and the audit sink.
 */

import { createMcpServersRouter } from "@repo/trpc";
import { UNSUPPORTED_MCP_SERVER_TYPE_MESSAGE } from "@repo/zod-types";
import { fetchRequestHandler } from "@trpc/server/adapters/fetch";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/utils/logger", () => ({
  default: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
}));

const { repo, mappings, pool, metaPool, convert } = vi.hoisted(() => ({
  repo: {
    create: vi.fn(),
    updateReportingChange: vi.fn(),
    findByUuid: vi.fn(),
    bulkCreate: vi.fn(),
  },
  mappings: { findNamespacesByServerUuid: vi.fn() },
  pool: {
    ensureIdleSessionForNewServer: vi.fn(),
    invalidateIdleSession: vi.fn(),
    invalidateServerConnection: vi.fn(),
  },
  metaPool: {
    invalidateIdleServers: vi.fn(),
    invalidateOpenApiSessions: vi.fn(),
  },
  convert: vi.fn(),
}));

vi.mock("../db/repositories", () => ({
  mcpServersRepository: repo,
  namespaceMappingsRepository: mappings,
}));
vi.mock("../lib/metamcp/mcp-server-pool", () => ({ mcpServerPool: pool }));
vi.mock("../lib/metamcp/metamcp-server-pool", () => ({
  metaMcpServerPool: metaPool,
}));
vi.mock("../lib/metamcp/metamcp-middleware/tool-overrides.functional", () => ({
  clearOverrideCache: vi.fn(),
}));
vi.mock("../lib/metamcp/utils", () => ({ convertDbServerToParams: convert }));

const { setAuditSinkForTesting } = await import("@/lib/audit/audit-emitter");
const { mcpServersImplementations } = await import("./mcp-servers.impl");

const adminCtx = {
  user: { id: "admin-1", role: "admin", email: "admin@example.invalid" },
  session: { id: "s-admin" },
  audit: {
    actor_ip: "203.0.113.7",
    actor_user_agent: "vitest",
    request_id: "req-unsupported-type",
  },
};

const SERVER_UUID = "44444444-4444-4444-8444-444444444444";

const row = (overrides: Record<string, unknown> = {}) => ({
  uuid: SERVER_UUID,
  name: "backend",
  description: null,
  type: "STREAMABLE_HTTP",
  url: "https://backend.example.invalid/mcp",
  bearerToken: null,
  headers: {},
  created_at: new Date("2026-11-11T00:00:00.000Z"),
  user_id: null,
  ...overrides,
});

const stdioRow = () => row({ type: "STDIO", url: null });
const sseRow = () =>
  row({ type: "SSE", url: "https://sse.example.invalid/sse" });

type TrpcHttpBody = {
  result?: { data: Record<string, unknown> };
  error?: { message: string; data: { code: string; httpStatus: number } };
};

/** POST a mutation through the real HTTP pipeline, as the dashboard does. */
async function mutate(path: string, input: unknown) {
  const response = await fetchRequestHandler({
    endpoint: "/trpc",
    req: new Request(`http://test.invalid/trpc/${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(input),
    }),
    router: createMcpServersRouter(mcpServersImplementations),
    createContext: () => adminCtx as never,
    onError: () => {
      // Deliberate refusals; tRPC would otherwise print each to the console.
    },
  });
  return {
    status: response.status,
    body: (await response.json()) as TrpcHttpBody,
  };
}

let auditRows: Array<{ action: string }>;
const flush = () => new Promise((resolve) => setTimeout(resolve, 0));

beforeEach(() => {
  vi.clearAllMocks();
  repo.create.mockImplementation(async (input: Record<string, unknown>) =>
    row({ ...input, uuid: SERVER_UUID }),
  );
  // The update path writes through updateReportingChange, which also says
  // whether the destination or credentials changed. false keeps these cases
  // about the type gate alone, with no pooled-connection retirement.
  repo.updateReportingChange.mockImplementation(
    async (input: Record<string, unknown>) => ({
      server: row({ ...input }),
      // TEST-EDIT (SPEC): the locked write also reports the row as it was, for the audit row's before-state.
      previous: row(),
      destinationOrCredentialChanged: false,
      ownershipChanged: false,
    }),
  );
  repo.findByUuid.mockResolvedValue(row());
  repo.bulkCreate.mockImplementation(
    async (servers: Array<Record<string, unknown>>) =>
      servers.map((server, index) =>
        row({ ...server, uuid: `5555555${index}-5555-4555-8555-555555555555` }),
      ),
  );
  mappings.findNamespacesByServerUuid.mockResolvedValue([]);
  pool.ensureIdleSessionForNewServer.mockResolvedValue(undefined);
  pool.invalidateIdleSession.mockResolvedValue(undefined);
  metaPool.invalidateIdleServers.mockResolvedValue(undefined);
  metaPool.invalidateOpenApiSessions.mockResolvedValue(undefined);
  convert.mockResolvedValue(null);

  auditRows = [];
  setAuditSinkForTesting(async (event) => {
    auditRows.push(event as { action: string });
  });
});

afterEach(() => {
  setAuditSinkForTesting(undefined);
});

/** The refusal reached the client as a real HTTP 400 BAD_REQUEST. */
function expectBadRequest(result: Awaited<ReturnType<typeof mutate>>) {
  expect(result.status).toBe(400);
  expect(result.body.result).toBeUndefined();
  expect(result.body.error?.data.code).toBe("BAD_REQUEST");
  expect(result.body.error?.data.httpStatus).toBe(400);
  expect(result.body.error?.message).toContain(
    UNSUPPORTED_MCP_SERVER_TYPE_MESSAGE,
  );
}

/** Nothing was read, written, converted, pooled or audited. */
async function expectNoSideEffects() {
  await flush();
  expect(repo.create).not.toHaveBeenCalled();
  expect(repo.updateReportingChange).not.toHaveBeenCalled();
  expect(repo.findByUuid).not.toHaveBeenCalled();
  expect(repo.bulkCreate).not.toHaveBeenCalled();
  expect(convert).not.toHaveBeenCalled();
  expect(pool.ensureIdleSessionForNewServer).not.toHaveBeenCalled();
  expect(pool.invalidateIdleSession).not.toHaveBeenCalled();
  expect(metaPool.invalidateIdleServers).not.toHaveBeenCalled();
  expect(metaPool.invalidateOpenApiSessions).not.toHaveBeenCalled();
  expect(mappings.findNamespacesByServerUuid).not.toHaveBeenCalled();
  expect(auditRows).toEqual([]);
}

const STDIO_CREATE = { name: "local-tool", type: "STDIO", command: "npx" };
const HTTP_CREATE = {
  name: "backend",
  type: "STREAMABLE_HTTP",
  url: "https://backend.example.invalid/mcp",
};
const SSE_CREATE = {
  name: "sse-backend",
  type: "SSE",
  url: "https://sse.example.invalid/sse",
};

const UNSUPPORTED = [
  ["STDIO", STDIO_CREATE],
  ["SSE", SSE_CREATE],
] as const;

describe("mcpServers.create", () => {
  it.each(UNSUPPORTED)(
    "refuses a %s server with HTTP 400 and no side effects",
    async (_type, input) => {
      const result = await mutate("create", input);

      expectBadRequest(result);
      await expectNoSideEffects();
    },
  );

  it.each([
    ["an explicit type", HTTP_CREATE],
    ["no type", { name: HTTP_CREATE.name, url: HTTP_CREATE.url }],
  ])("creates a Streamable HTTP server given %s", async (_label, input) => {
    const result = await mutate("create", input);
    await flush();

    expect(result.status).toBe(200);
    expect(result.body.result?.data).toMatchObject({ success: true });
    expect(repo.create).toHaveBeenCalledTimes(1);
    expect(repo.create.mock.calls[0][0]).toMatchObject({
      type: "STREAMABLE_HTTP",
    });
    expect(auditRows.map((r) => r.action)).toEqual(["mcpserver.create"]);
  });
});

describe("mcpServers.update", () => {
  it.each(UNSUPPORTED)(
    "refuses a change to %s with HTTP 400 and no side effects",
    async (_type, input) => {
      const result = await mutate("update", { uuid: SERVER_UUID, ...input });

      expectBadRequest(result);
      // Not even the existence read: the answer does not depend on the row.
      await expectNoSideEffects();
    },
  );

  it.each([
    ["STDIO", stdioRow, STDIO_CREATE],
    ["SSE", sseRow, SSE_CREATE],
  ])(
    "refuses a full edit that keeps a stored %s server's type",
    async (_type, stored, input) => {
      repo.findByUuid.mockResolvedValue(stored());

      const result = await mutate("update", {
        uuid: SERVER_UUID,
        ...input,
        description: "edited",
      });

      expectBadRequest(result);
      await expectNoSideEffects();
    },
  );

  it.each([
    ["STDIO", stdioRow],
    ["SSE", sseRow],
  ])(
    "lets a stored %s server be switched to Streamable HTTP",
    async (_type, stored) => {
      repo.findByUuid.mockResolvedValue(stored());

      const result = await mutate("update", {
        uuid: SERVER_UUID,
        ...HTTP_CREATE,
      });
      await flush();

      expect(result.status).toBe(200);
      expect(result.body.result?.data).toMatchObject({ success: true });
      expect(repo.updateReportingChange).toHaveBeenCalledTimes(1);
      expect(repo.updateReportingChange.mock.calls[0][0]).toMatchObject({
        type: "STREAMABLE_HTTP",
        url: HTTP_CREATE.url,
      });
    },
  );

  it("updates a Streamable HTTP server", async () => {
    const result = await mutate("update", {
      uuid: SERVER_UUID,
      ...HTTP_CREATE,
    });
    await flush();

    expect(result.status).toBe(200);
    expect(result.body.result?.data).toMatchObject({ success: true });
    expect(repo.updateReportingChange).toHaveBeenCalledTimes(1);
    expect(auditRows.map((r) => r.action)).toEqual(["mcpserver.update"]);
  });
});

describe("mcpServers.bulkImport", () => {
  const HTTP_ENTRY = {
    type: "streamable_http",
    url: "https://backend.example.invalid/mcp",
  };

  it.each([
    ["an explicit STDIO type", { type: "STDIO", command: "npx" }],
    ["lower-case stdio", { type: "stdio", command: "npx" }],
    ["the std alias", { type: "std", command: "npx" }],
    ["the Std alias", { type: "Std", command: "npx" }],
    ["an empty type with a command", { type: "", command: "npx" }],
    ["a command and no type", { command: "npx" }],
    ["an SSE type", { type: "sse", url: "https://sse.example.invalid/sse" }],
    ["an unknown type", { type: "websocket", url: "https://x.invalid/ws" }],
  ])(
    "refuses the WHOLE import when one entry has %s, writing nothing",
    async (_label, refusedEntry) => {
      const result = await mutate("bulkImport", {
        mcpServers: { "http-one": HTTP_ENTRY, "local-tool": refusedEntry },
      });

      expectBadRequest(result);
      expect(result.body.error?.message).toContain("Nothing was imported");
      expect(result.body.error?.message).toContain('"local-tool"');
      expect(result.body.error?.message).not.toContain('"http-one"');
      // Zero rows reach bulkCreate: the allowed HTTP entry is not imported
      // either, so an import is never half applied.
      await expectNoSideEffects();
    },
  );

  it("bounds the names it lists in the refusal", async () => {
    const longName = "x".repeat(500);
    const mcpServers: Record<string, unknown> = {
      [longName]: { command: "npx" },
    };
    for (let i = 0; i < 14; i++) {
      mcpServers[`local-${i}`] = { command: "npx" };
    }

    const result = await mutate("bulkImport", { mcpServers });

    expectBadRequest(result);
    const message = result.body.error?.message ?? "";
    expect(message).toContain(`"${"x".repeat(64)}"`);
    expect(message).not.toContain("x".repeat(65));
    expect(message).toContain("and 5 more");
    expect(repo.bulkCreate).not.toHaveBeenCalled();
  });

  it("imports Streamable HTTP entries, with and without a type", async () => {
    const result = await mutate("bulkImport", {
      mcpServers: {
        "http-one": HTTP_ENTRY,
        "untyped-one": { url: "https://untyped.example.invalid/mcp" },
      },
    });
    await flush();

    expect(result.status).toBe(200);
    expect(result.body.result?.data).toMatchObject({
      success: true,
      imported: 2,
    });
    expect(repo.bulkCreate).toHaveBeenCalledTimes(1);
    expect(
      repo.bulkCreate.mock.calls[0][0].map(
        (server: { name: string; type: string }) => [server.name, server.type],
      ),
    ).toEqual([
      ["http-one", "STREAMABLE_HTTP"],
      ["untyped-one", "STREAMABLE_HTTP"],
    ]);
    expect(auditRows.map((r) => r.action)).toEqual(["mcpserver.bulk_import"]);
  });
});

describe("mcpServers.reconnect", () => {
  it.each([
    ["STDIO", stdioRow],
    ["SSE", sseRow],
  ])(
    "answers a stored %s server with the reason, and connects nothing",
    async (_type, stored) => {
      repo.findByUuid.mockResolvedValue(stored());

      const result = await mutate("reconnect", { uuid: SERVER_UUID });

      expect(result.status).toBe(200);
      expect(result.body.result?.data).toMatchObject({
        success: false,
        message: UNSUPPORTED_MCP_SERVER_TYPE_MESSAGE,
      });
      expect(convert).not.toHaveBeenCalled();
      expect(pool.invalidateServerConnection).not.toHaveBeenCalled();
      expect(pool.ensureIdleSessionForNewServer).not.toHaveBeenCalled();
    },
  );
});
