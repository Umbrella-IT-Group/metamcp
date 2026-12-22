/**
 * The tool-status filter, driven end to end through `createServer`.
 *
 * A real SDK consumer `Client` talks to the gateway's own `Server`; the
 * backend is an SDK `Server` over `InMemoryTransport` that counts what it ran.
 * The filter is the REAL one, composed where `createServer` composes it, and
 * reads an in-memory stand-in for its tables (see
 * metamcp-middleware/tool-mapping-db.fixtures).
 *
 * What it pins:
 *   - an INACTIVE tool is refused and the backend runs nothing;
 *   - an ACTIVE tool runs, and the filter judges the very name the caller sent;
 *   - tools/list omits INACTIVE tools.
 *
 * And, for the per-namespace `allowlist` tool policy (migration 0040), through
 * the same real chain:
 *   - tools/list serves only ACTIVE rows;
 *   - an allowlisted (ACTIVE) tool runs, an INACTIVE tool and a tool with no
 *     row are refused, and the backend runs nothing;
 *   - the tools/call reconnect-window fallback is never reached for a tool the
 *     policy refuses, and still recovers an allowlisted one.
 */
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import {
  CallToolRequestSchema,
  CallToolResultSchema,
  ListToolsRequestSchema,
  ListToolsResultSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { ConnectedClient } from "./client";
import type {
  FakeQuery,
  FakeToolMappingState,
} from "./metamcp-middleware/tool-mapping-db.fixtures";

const { state, queries, getSessionMock, findServersMock, warmupMock } =
  vi.hoisted(() => ({
    state: {
      servers: [],
      mappings: [],
      mounts: [],
      namespaces: [],
    } as FakeToolMappingState,
    queries: [] as FakeQuery[],
    getSessionMock: vi.fn(),
    findServersMock: vi.fn(),
    warmupMock: vi.fn(),
  }));

vi.mock("@/utils/logger", () => ({
  default: { error: vi.fn(), warn: vi.fn(), info: vi.fn(), debug: vi.fn() },
}));

vi.mock("drizzle-orm", async (importOriginal) => ({
  ...(await importOriginal<typeof import("drizzle-orm")>()),
  ...(await import("./metamcp-middleware/tool-mapping-db.fixtures"))
    .drizzleConditionStubs,
}));
vi.mock(
  "../../db/schema",
  async () =>
    (await import("./metamcp-middleware/tool-mapping-db.fixtures"))
      .toolMappingSchemaStub,
);
vi.mock("../../db", async () => ({
  db: (
    await import("./metamcp-middleware/tool-mapping-db.fixtures")
  ).createToolMappingDb(state, queries),
}));
vi.mock("../../db/repositories/namespaces.repo", () => ({
  namespacesRepository: { findServersForNamespaceToolName: findServersMock },
}));
vi.mock("../../db/repositories/oauth-sessions.repo", () => ({
  oauthSessionsRepository: {},
}));
vi.mock("../../trpc/tools.impl", () => ({
  toolsImplementations: { sync: vi.fn().mockResolvedValue(undefined) },
}));

vi.mock("../config.service", () => ({
  configService: {
    getMcpResetTimeoutOnProgress: async () => false,
    getMcpTimeout: async () => 5_000,
    getMcpMaxTotalTimeout: async () => 60_000,
    getMcpToolCallReconnectWarmupTimeout: async () => 0,
  },
}));

vi.mock("./fetch-metamcp", () => {
  const getMcpServers = vi.fn(async () => ({
    "server-ninja": { name: "ninja" },
  }));
  return {
    getMcpServers,
    // tools/list reads the routable set (and the unsupported servers, none
    // here) through getNamespaceListingServers. Derived from getMcpServers so
    // a case that sets the routable set drives the listing too.
    getNamespaceListingServers: vi.fn(async () => ({
      routable: await getMcpServers(),
      unsupported: {},
    })),
    getNamespaceServerStates: vi.fn(async () => []),
  };
});

vi.mock("./mcp-server-pool", () => ({
  mcpServerPool: {
    getSession: getSessionMock,
    invalidateServerConnection: vi.fn(),
    cleanupSession: vi.fn(),
    // tools/list only: a warm pool, so it does not try to warm one up.
    getPoolStatus: () => ({ idle: 1, active: 1 }),
  },
}));
vi.mock("./cold-connect-broker-fallback", () => ({
  resolveColdConnectBrokerFallback: () => undefined,
}));
vi.mock("./tool-call-warmup", () => ({
  acquireSessionWithBoundedWarmup: warmupMock,
}));

import { getMcpServers } from "./fetch-metamcp";
import { setAuditRecorderForTesting } from "./metamcp-middleware/auditing.functional";
import { clearFilterCache } from "./metamcp-middleware/filter-tools.functional";
import { createServer } from "./metamcp-proxy";

const NS = "ns-1";
const SERVER = { uuid: "server-ninja", name: "ninja" };

/**
 * The namespace's curation. Two tools are ACTIVE, two INACTIVE, and one has no
 * mapping row at all (active by default).
 */
const CURATION: FakeToolMappingState = {
  servers: [SERVER],
  mounts: [{ namespaceUuid: NS, serverUuid: SERVER.uuid }],
  namespaces: [{ uuid: NS, toolPolicy: "allow_all" }],
  mappings: [
    {
      namespaceUuid: NS,
      serverUuid: SERVER.uuid,
      toolName: "list_things",
      status: "ACTIVE",
    },
    {
      namespaceUuid: NS,
      serverUuid: SERVER.uuid,
      toolName: "delete_things",
      status: "INACTIVE",
    },
    {
      namespaceUuid: NS,
      serverUuid: SERVER.uuid,
      toolName: "plain_read",
      status: "ACTIVE",
    },
    {
      namespaceUuid: NS,
      serverUuid: SERVER.uuid,
      toolName: "plain_write",
      status: "INACTIVE",
    },
  ],
};

const BACKEND_TOOLS = [
  "list_things",
  "delete_things",
  "plain_read",
  "plain_write",
  "unmapped",
];

const INACTIVE = "Tool has been marked as inactive in this namespace";
const NOT_ALLOWLISTED = "Tool is not on this namespace's allowlist";

const cleanups: Array<() => Promise<unknown>> = [];

/** The backend's tools/call log: every name it was asked to run. */
let ran: string[];

async function backend(
  label?: string,
  toolNames: string[] = BACKEND_TOOLS,
): Promise<ConnectedClient> {
  const server = new Server(
    { name: "ninja", version: "1.0.0" },
    { capabilities: { tools: {} } },
  );
  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: toolNames.map((name) => ({
      name,
      inputSchema: { type: "object" as const },
    })),
  }));
  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    ran.push(request.params.name);
    return {
      content: [
        {
          type: "text",
          text: `ran ${request.params.name}${label ? ` on ${label}` : ""}`,
        },
      ],
    };
  });
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await server.connect(serverSide);
  const client = new Client({ name: "metamcp", version: "1.0.0" });
  await client.connect(clientSide);
  cleanups.push(() => client.close());
  return {
    client,
    cleanup: () => client.close(),
    listChangedSubscribers: new Set(),
  } as unknown as ConnectedClient;
}

async function connectConsumer(): Promise<Client> {
  const { server } = await createServer(NS, "sess-1");
  const [consumerSide, gatewaySide] = InMemoryTransport.createLinkedPair();
  await server.connect(gatewaySide);
  const consumer = new Client({ name: "consumer", version: "1.0.0" });
  await consumer.connect(consumerSide);
  cleanups.push(() => consumer.close());
  return consumer;
}

const call = (consumer: Client, name: string) =>
  consumer.request(
    { method: "tools/call", params: { name, arguments: {} } },
    CallToolResultSchema,
    { timeout: 10_000 },
  );

const textOf = (result: { content: Array<{ type: string; text?: string }> }) =>
  result.content[0]?.text;

/** The tool names the filter asked the status of, in order. */
const statusLookups = () =>
  queries
    .filter((q) => q.table === "mappings" && "ntm.namespace_uuid" in q.where)
    .filter((q) => "tools.name" in q.where)
    .map((q) => q.where["tools.name"]);

/** The same curation under `policy`. */
const usePolicy = (policy: "allow_all" | "allowlist") => {
  state.namespaces = [{ uuid: NS, toolPolicy: policy }];
};

beforeEach(async () => {
  clearFilterCache();
  state.servers = CURATION.servers;
  state.mappings = CURATION.mappings;
  state.mounts = CURATION.mounts;
  state.namespaces = CURATION.namespaces;
  queries.length = 0;
  ran = [];
  setAuditRecorderForTesting(null);
  getSessionMock.mockReset();
  getSessionMock.mockResolvedValue(await backend());
  vi.mocked(getMcpServers).mockResolvedValue({
    [SERVER.uuid]: { name: SERVER.name },
  } as never);
  findServersMock.mockReset();
  findServersMock.mockResolvedValue([]);
  warmupMock.mockReset();
  warmupMock.mockResolvedValue(undefined);
});

afterEach(async () => {
  setAuditRecorderForTesting(undefined);
  clearFilterCache();
  while (cleanups.length > 0) {
    await cleanups
      .pop()?.()
      .catch(() => undefined);
  }
});

describe("tools/call: judged by the name the caller sent", () => {
  it("runs an ACTIVE tool, and the filter judged the name as sent", async () => {
    const result = await call(await connectConsumer(), "ninja__plain_read");

    expect(textOf(result)).toBe("ran plain_read");
    expect(ran).toEqual(["plain_read"]);
    expect(statusLookups()).toEqual(["plain_read"]);
  });

  it("refuses an INACTIVE tool with the same text as before", async () => {
    const result = await call(await connectConsumer(), "ninja__plain_write");

    expect(result.isError).toBe(true);
    expect(textOf(result)).toBe(
      `Access denied to tool "ninja__plain_write": ${INACTIVE}`,
    );
    expect(ran).toEqual([]);
  });

  it("runs a tool with no mapping row (active by default)", async () => {
    const result = await call(await connectConsumer(), "ninja__unmapped");

    expect(textOf(result)).toBe("ran unmapped");
    expect(ran).toEqual(["unmapped"]);
  });

  it("refuses a server prefix that does not resolve (fail closed)", async () => {
    const result = await call(await connectConsumer(), "gone__lookup");

    expect(result.isError).toBe(true);
    expect(textOf(result)).toBe(
      'Access denied to tool "gone__lookup": server could not be resolved',
    );
    expect(ran).toEqual([]);
  });
});

describe("tools/list", () => {
  it("lists ACTIVE tools and omits INACTIVE ones", async () => {
    const consumer = await connectConsumer();

    const { tools } = await consumer.request(
      { method: "tools/list", params: {} },
      ListToolsResultSchema,
    );

    expect(tools.map((tool) => tool.name).sort()).toEqual([
      "ninja__list_things",
      "ninja__plain_read",
      "ninja__unmapped",
    ]);
  });
});

describe("allowlist policy: only ACTIVE rows are served", () => {
  beforeEach(() => usePolicy("allowlist"));

  it("does not list an unreviewed tool under another server's allowed name", async () => {
    // API forms reject '__' in server names, but the database CHECK permits
    // it. A stored name must not borrow the parent prefix's ACTIVE row.
    const nested = { uuid: "server-nested", name: "ninja__nested" };
    state.servers = [SERVER, nested];
    state.mounts = [
      { namespaceUuid: NS, serverUuid: SERVER.uuid },
      { namespaceUuid: NS, serverUuid: nested.uuid },
    ];
    state.mappings = [
      {
        namespaceUuid: NS,
        serverUuid: SERVER.uuid,
        toolName: "nested__plain_read",
        status: "ACTIVE",
      },
    ];
    vi.mocked(getMcpServers).mockResolvedValue({
      [SERVER.uuid]: { name: SERVER.name },
      [nested.uuid]: { name: nested.name },
    } as never);
    const normalBackend = await backend("normal", []);
    const nestedBackend = await backend("nested", ["plain_read"]);
    getSessionMock.mockImplementation(async (_sessionId, uuid) =>
      uuid === nested.uuid ? nestedBackend : normalBackend,
    );

    const consumer = await connectConsumer();
    const { tools } = await consumer.request(
      { method: "tools/list", params: {} },
      ListToolsResultSchema,
    );
    expect(tools).toEqual([]);
  });

  it.each(["call", "list"])(
    "a same-named replacement uses the current server on tools/%s",
    async (operation) => {
      const consumer = await connectConsumer();
      await consumer.request(
        { method: "tools/list", params: {} },
        ListToolsResultSchema,
      );

      const replacement = { uuid: "server-replacement", name: SERVER.name };
      state.servers = [SERVER, replacement];
      state.mounts = [{ namespaceUuid: NS, serverUuid: replacement.uuid }];
      state.mappings = CURATION.mappings.map((mapping) => ({
        ...mapping,
        serverUuid: replacement.uuid,
      }));
      clearFilterCache(NS);
      vi.mocked(getMcpServers).mockResolvedValue({
        [replacement.uuid]: { name: replacement.name },
      } as never);
      getSessionMock.mockResolvedValue(await backend("replacement"));

      if (operation === "call") {
        const result = await call(consumer, "ninja__plain_read");
        expect(textOf(result)).toBe("ran plain_read on replacement");
        expect(ran).toEqual(["plain_read"]);
      } else {
        const { tools } = await consumer.request(
          { method: "tools/list", params: {} },
          ListToolsResultSchema,
        );
        expect(tools.map((tool) => tool.name).sort()).toEqual([
          "ninja__list_things",
          "ninja__plain_read",
        ]);
        expect(ran).toEqual([]);
      }
      expect(getSessionMock).toHaveBeenLastCalledWith(
        "sess-1",
        replacement.uuid,
        expect.anything(),
        NS,
      );
    },
  );

  it("tools/list serves only ACTIVE rows", async () => {
    const consumer = await connectConsumer();

    const { tools } = await consumer.request(
      { method: "tools/list", params: {} },
      ListToolsResultSchema,
    );

    // `unmapped` has no row, so the allowlist hides it.
    expect(tools.map((tool) => tool.name).sort()).toEqual([
      "ninja__list_things",
      "ninja__plain_read",
    ]);
  });

  it("runs an allowlisted tool", async () => {
    const result = await call(await connectConsumer(), "ninja__list_things");

    expect(textOf(result)).toBe("ran list_things");
    expect(ran).toEqual(["list_things"]);
  });

  it("refuses an INACTIVE tool", async () => {
    const result = await call(await connectConsumer(), "ninja__delete_things");

    expect(result.isError).toBe(true);
    expect(textOf(result)).toBe(
      `Access denied to tool "ninja__delete_things": ${INACTIVE}`,
    );
    expect(ran).toEqual([]);
  });

  it("refuses a tool with no row, which allow_all would have run", async () => {
    const result = await call(await connectConsumer(), "ninja__unmapped");

    expect(result.isError).toBe(true);
    expect(textOf(result)).toBe(
      `Access denied to tool "ninja__unmapped": ${NOT_ALLOWLISTED}`,
    );
    expect(ran).toEqual([]);
  });

  it("switching back to allow_all serves the no-row tool again (the rollback)", async () => {
    const consumer = await connectConsumer();
    expect((await call(consumer, "ninja__unmapped")).isError).toBe(true);

    usePolicy("allow_all");
    clearFilterCache(NS); // what namespaces.setToolPolicy does after writing

    expect(textOf(await call(consumer, "ninja__unmapped"))).toBe(
      "ran unmapped",
    );
  });
});

describe("tools/call reconnect-window fallback under the allowlist policy", () => {
  beforeEach(() => usePolicy("allowlist"));

  /**
   * The reconnect window: no live session for the owning server, so the
   * dynamic-find loop finds nothing and the handler falls back to
   * findServersForNamespaceToolName plus a bounded warm-up.
   */
  const inReconnectWindow = async () => {
    const warmed = await backend();
    getSessionMock.mockReset();
    getSessionMock.mockResolvedValue(undefined);
    warmupMock.mockResolvedValue(warmed);
    findServersMock.mockResolvedValue([
      { serverUuid: SERVER.uuid, serverName: SERVER.name },
    ]);
  };

  it("never reaches the fallback for a tool the policy refuses", async () => {
    const consumer = await connectConsumer();
    await inReconnectWindow();

    const result = await call(consumer, "ninja__unmapped");

    expect(textOf(result)).toBe(
      `Access denied to tool "ninja__unmapped": ${NOT_ALLOWLISTED}`,
    );
    // Refused by the filter before the routing handler ran: no fallback
    // lookup, no warm-up, nothing executed.
    expect(findServersMock).not.toHaveBeenCalled();
    expect(warmupMock).not.toHaveBeenCalled();
    expect(ran).toEqual([]);
  });

  it("still recovers an allowlisted tool", async () => {
    const consumer = await connectConsumer();
    await inReconnectWindow();

    const result = await call(consumer, "ninja__list_things");

    expect(textOf(result)).toBe("ran list_things");
    // The fallback looked up the tool name in this namespace.
    expect(findServersMock).toHaveBeenCalledWith(NS, "list_things");
    expect(warmupMock).toHaveBeenCalledTimes(1);
  });
});

describe("tools/call with no mapping row under allow_all (the zero-rows gap)", () => {
  /**
   * The reconnect window again, but in the namespace shape that hit it in
   * production: the tool has no mapping row, so the row-based fallback finds
   * nothing to warm. The real filter allows the call (no row, `allow_all`) and
   * binds that policy, so routing warms the prefix's server itself.
   */
  const inReconnectWindowWithNoRow = async (warmed?: ConnectedClient) => {
    getSessionMock.mockReset();
    getSessionMock.mockResolvedValue(undefined);
    warmupMock.mockResolvedValue(warmed);
    findServersMock.mockResolvedValue([]);
  };

  it("recovers a row-less tool through the prefix's server", async () => {
    const consumer = await connectConsumer();
    await inReconnectWindowWithNoRow(await backend());

    const result = await call(consumer, "ninja__unmapped");

    expect(textOf(result)).toBe("ran unmapped");
    expect(findServersMock).toHaveBeenCalledWith(NS, "unmapped");
    expect(warmupMock).toHaveBeenCalledTimes(1);
    expect(warmupMock.mock.calls[0]?.[0]).toMatchObject({
      serverUuid: SERVER.uuid,
    });
  });

  it("answers backend unavailable, not Unknown tool, when the warm-up comes back empty", async () => {
    const consumer = await connectConsumer();
    await inReconnectWindowWithNoRow(undefined);

    await expect(call(consumer, "ninja__unmapped")).rejects.toThrow(
      'Backend "ninja" is unavailable (no_session): tool "ninja__unmapped" was not run. Retry the call.',
    );
    expect(ran).toEqual([]);
  });

  it("does not warm anything for a row-less tool under allowlist (the filter refuses it first)", async () => {
    usePolicy("allowlist");
    const consumer = await connectConsumer();
    await inReconnectWindowWithNoRow(await backend());

    const result = await call(consumer, "ninja__unmapped");

    expect(textOf(result)).toBe(
      `Access denied to tool "ninja__unmapped": ${NOT_ALLOWLISTED}`,
    );
    expect(warmupMock).not.toHaveBeenCalled();
    expect(ran).toEqual([]);
  });
});
