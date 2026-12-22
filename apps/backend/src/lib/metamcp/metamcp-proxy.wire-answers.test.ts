/**
 * The two answers every client depends on, as they leave the proxy: the
 * `initialize` result and the `tools/list` result, serialized and compared as
 * strings, so a changed key, a changed key order, a changed tool order or a
 * changed schema all fail. Driven through a real `createServer`, the real
 * middleware chain over the in-memory table stand-in and in-memory SDK
 * backends.
 *
 * The expected values are literals on purpose: a client caches this list (and
 * a prompt prefix built from it), so a change here has to be a decision.
 */
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import {
  type JSONRPCMessage,
  LATEST_PROTOCOL_VERSION,
  ListToolsRequestSchema,
  type Tool,
} from "@modelcontextprotocol/sdk/types.js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { ConnectedClient } from "./client";
import type {
  FakeQuery,
  FakeToolMappingState,
} from "./metamcp-middleware/tool-mapping-db.fixtures";

const { state, queries, getSessionMock } = vi.hoisted(() => ({
  state: {
    servers: [],
    mappings: [],
    mounts: [],
    namespaces: [],
  } as FakeToolMappingState,
  queries: [] as FakeQuery[],
  getSessionMock: vi.fn(),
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
  namespacesRepository: {
    findServersForNamespaceToolName: vi.fn().mockResolvedValue([]),
  },
}));
vi.mock("../../db/repositories/oauth-sessions.repo", () => ({
  oauthSessionsRepository: {},
}));
vi.mock("../../trpc/tools.impl", () => ({
  toolsImplementations: {
    sync: vi.fn().mockResolvedValue(undefined),
    syncFromListing: vi.fn().mockResolvedValue(undefined),
  },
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
  const paramsFor = (serverUuid: string) => ({
    uuid: serverUuid,
    name: state.servers.find((s) => s.uuid === serverUuid)?.name ?? "",
    type: "STREAMABLE_HTTP",
  });
  const getMcpServers = vi.fn(async (namespaceUuid: string) =>
    Object.fromEntries(
      state.mounts
        .filter((mount) => mount.namespaceUuid === namespaceUuid)
        .map((mount) => [mount.serverUuid, paramsFor(mount.serverUuid)]),
    ),
  );
  return {
    getMcpServers,
    getNamespaceListingServers: vi.fn(async (namespaceUuid: string) => ({
      routable: await getMcpServers(namespaceUuid),
      unsupported: {},
    })),
    getNamespaceServerStates: vi.fn(async (namespaceUuid: string) =>
      state.mounts
        .filter((mount) => mount.namespaceUuid === namespaceUuid)
        .map((mount) => ({
          uuid: mount.serverUuid,
          name: paramsFor(mount.serverUuid).name,
          mountStatus: "ACTIVE",
          type: "STREAMABLE_HTTP",
        })),
    ),
  };
});
vi.mock("./mcp-server-pool", () => ({
  mcpServerPool: {
    getSession: getSessionMock,
    invalidateServerConnection: vi.fn(),
    cleanupSession: vi.fn().mockResolvedValue(undefined),
    isPooledClient: vi.fn(),
    // A warm pool, so tools/list does not try to warm one up.
    getPoolStatus: () => ({ idle: 1, active: 1 }),
  },
}));
vi.mock("./cold-connect-broker-fallback", () => ({
  resolveColdConnectBrokerFallback: () => undefined,
}));

import { setAuditRecorderForTesting } from "./metamcp-middleware/auditing.functional";
import { clearFilterCache } from "./metamcp-middleware/filter-tools.functional";
import { clearOverrideCache } from "./metamcp-middleware/tool-overrides.functional";
import { createServer } from "./metamcp-proxy";

const NS = "ns-wire";
// Mounted in this order, which is not the order the listing comes out in.
const ZETA = { uuid: "server-zeta", name: "zeta" };
const ALPHA = { uuid: "server-alpha", name: "alpha" };

/** Everything a listed tool can carry, an output schema included. */
const BACKEND_TOOLS: Record<string, Tool[]> = {
  [ZETA.uuid]: [
    {
      name: "read",
      title: "Read things",
      description: "Read things",
      inputSchema: {
        type: "object",
        properties: { query: { type: "string" } },
        required: ["query"],
      },
      outputSchema: {
        type: "object",
        properties: { count: { type: "number" } },
        required: ["count"],
      },
      annotations: { readOnlyHint: true },
    },
  ],
  [ALPHA.uuid]: [
    { name: "write", inputSchema: { type: "object" } },
    { name: "delete", inputSchema: { type: "object" } },
  ],
};

const cleanups: Array<() => Promise<unknown>> = [];

async function backend(serverUuid: string): Promise<ConnectedClient> {
  const server = new Server(
    { name: serverUuid, version: "1.0.0" },
    { capabilities: { tools: {} } },
  );
  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: BACKEND_TOOLS[serverUuid],
  }));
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

beforeEach(async () => {
  clearFilterCache();
  clearOverrideCache();
  state.servers = [ZETA, ALPHA];
  state.mounts = [ZETA, ALPHA].map((server) => ({
    namespaceUuid: NS,
    serverUuid: server.uuid,
    status: "ACTIVE",
  }));
  state.namespaces = [{ uuid: NS, toolPolicy: "allow_all" }];
  state.mappings = [];
  state.failOn = undefined;
  queries.length = 0;
  setAuditRecorderForTesting(null);
  const backends = new Map([
    [ZETA.uuid, await backend(ZETA.uuid)],
    [ALPHA.uuid, await backend(ALPHA.uuid)],
  ]);
  getSessionMock.mockReset();
  getSessionMock.mockImplementation(async (_sid: string, serverUuid: string) =>
    backends.get(serverUuid),
  );
});

afterEach(async () => {
  setAuditRecorderForTesting(undefined);
  clearFilterCache();
  clearOverrideCache();
  while (cleanups.length > 0) {
    await cleanups
      .pop()?.()
      .catch(() => undefined);
  }
});

/** A connected consumer and every result the gateway sent it, serialized. */
async function connectRecorded() {
  const { server, cleanup } = await createServer(NS, "session-wire");
  const [consumerSide, gatewaySide] = InMemoryTransport.createLinkedPair();
  const results: string[] = [];
  const send = gatewaySide.send.bind(gatewaySide);
  gatewaySide.send = async (message: JSONRPCMessage, options) => {
    if ("result" in message) results.push(JSON.stringify(message.result));
    return send(message, options);
  };
  await server.connect(gatewaySide);
  const consumer = new Client({ name: "consumer", version: "1.0.0" });
  await consumer.connect(consumerSide);
  cleanups.push(async () => {
    await consumer.close();
    await cleanup();
  });
  return { consumer, results };
}

describe("what a client receives", () => {
  it("answers initialize with the fixed server info, the fixed capabilities and nothing else", async () => {
    const { results } = await connectRecorded();

    expect(results).toEqual([
      JSON.stringify({
        protocolVersion: LATEST_PROTOCOL_VERSION,
        capabilities: {
          prompts: {},
          resources: {},
          tools: { listChanged: true },
        },
        serverInfo: { name: `metamcp-unified-${NS}`, version: "1.0.0" },
      }),
    ]);
  });

  it("answers tools/list with every tool, in name order, with its schemas whole", async () => {
    const { consumer, results } = await connectRecorded();

    await consumer.listTools();

    expect(results[1]).toBe(
      JSON.stringify({
        tools: [
          { name: "alpha__delete", inputSchema: { type: "object" } },
          { name: "alpha__write", inputSchema: { type: "object" } },
          {
            name: "zeta__read",
            title: "Read things",
            description: "Read things",
            inputSchema: {
              type: "object",
              properties: { query: { type: "string" } },
              required: ["query"],
            },
            outputSchema: {
              type: "object",
              properties: { count: { type: "number" } },
              required: ["count"],
            },
            annotations: { readOnlyHint: true },
          },
        ],
      }),
    );
  });
});
