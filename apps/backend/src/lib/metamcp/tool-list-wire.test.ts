/**
 * What clients receive for a namespace's tools, byte for byte, on all three
 * doors: tools/list and tools/call on /mcp (the proxy from `createServer`),
 * the REST tool list the OpenAPI bridge builds, and `openapi.json` plus the
 * REST tool routes over real HTTP.
 *
 * The part worth pinning is which titles are NOT sent. A tool with a mapping
 * row in the namespace loses `title` and `annotations.title`; a tool with no
 * row keeps `title` and loses `annotations.title`; an annotations object left
 * empty is dropped; and when two mounted servers share a name, neither is
 * touched. Clients have been seeing exactly this, so a change here changes what
 * every one of them is told.
 *
 * The listing and filter middlewares are REAL and read one in-memory stand-in
 * for their tables (metamcp-middleware/tool-mapping-db.fixtures). The backends
 * are SDK `Server`s over `InMemoryTransport`.
 */
import type { AddressInfo } from "node:net";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import {
  CallToolRequestSchema,
  CallToolResultSchema,
  ListToolsRequestSchema,
  ListToolsResultSchema,
  type Tool,
} from "@modelcontextprotocol/sdk/types.js";
import express from "express";
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";

import type { ConnectedClient } from "./client";
import type { FakeToolMappingState } from "./metamcp-middleware/tool-mapping-db.fixtures";

const { state, getSessionMock } = vi.hoisted(() => ({
  state: {
    servers: [],
    mappings: [],
    mounts: [],
    namespaces: [],
  } as FakeToolMappingState,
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
vi.mock("../../db/index", async () => ({
  db: (
    await import("./metamcp-middleware/tool-mapping-db.fixtures")
  ).createToolMappingDb(state),
  pool: {},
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
  const routable = {
    "server-ninja": { name: "ninja" },
    "server-twin": { name: "twin" },
  };
  return {
    getMcpServers: vi.fn(async () => routable),
    getNamespaceListingServers: vi.fn(async () => ({
      routable,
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
    getPoolStatus: () => ({ idle: 1, active: 1 }),
  },
}));
vi.mock("./cold-connect-broker-fallback", () => ({
  resolveColdConnectBrokerFallback: () => undefined,
}));
vi.mock("./tool-call-warmup", () => ({
  acquireSessionWithBoundedWarmup: vi.fn().mockResolvedValue(undefined),
}));
vi.mock("./metamcp-server-pool", () => ({
  metaMcpServerPool: { getOpenApiServer: async () => ({}) },
}));
vi.mock("./consumer-identity-resolver", () => ({
  resolveClientIdentity: async () => undefined,
}));
vi.mock("../../middleware/lookup-endpoint-middleware", () => ({
  lookupEndpoint: (
    req: express.Request,
    _res: express.Response,
    next: express.NextFunction,
  ) => {
    Object.assign(req, {
      endpointName: req.params.endpoint_name,
      namespaceUuid: "ns-wire",
    });
    next();
  },
}));
vi.mock("../../middleware/api-key-oauth.middleware", () => ({
  authenticateApiKey: (
    _req: express.Request,
    _res: express.Response,
    next: express.NextFunction,
  ) => next(),
}));

import { createMiddlewareEnabledHandlers } from "../../routers/public-metamcp/openapi/handlers";
import openApiRouter from "../../routers/public-metamcp/openapi/routes";
import { generateOpenApiSchema } from "../../routers/public-metamcp/openapi/schema-generator";
import { setAuditRecorderForTesting } from "./metamcp-middleware/auditing.functional";
import { clearFilterCache } from "./metamcp-middleware/filter-tools.functional";
import { createServer } from "./metamcp-proxy";

const NS = "ns-wire";
const INACTIVE = "Tool has been marked as inactive in this namespace";

const input = {
  type: "object" as const,
  properties: { q: { type: "string" } },
};
const empty = { type: "object" as const };

const HINTS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

const BACKEND_TOOLS: Record<string, Tool[]> = {
  "server-ninja": [
    {
      name: "titled",
      title: "Titled tool",
      description: "Reads a thing",
      inputSchema: input,
      outputSchema: empty,
      annotations: { title: "Titled annotation", ...HINTS },
      _meta: { "example.org/tag": "kept" },
    },
    {
      name: "annotated_title_only",
      title: "Only a title",
      description: "",
      inputSchema: empty,
      annotations: { title: "The only annotation" },
    },
    {
      name: "annotations_empty",
      inputSchema: empty,
      annotations: {},
    },
    { name: "bare", inputSchema: empty },
    {
      name: "unmapped",
      title: "Unmapped title",
      description: "No mapping row",
      inputSchema: empty,
      annotations: { title: "Unmapped annotation", readOnlyHint: true },
    },
    {
      name: "disabled",
      title: "Disabled title",
      description: "Switched off",
      inputSchema: empty,
      annotations: { title: "Disabled annotation", destructiveHint: true },
    },
  ],
  "server-twin": [
    {
      name: "titled",
      title: "Twin title",
      description: "Same-named servers",
      inputSchema: empty,
      annotations: { title: "Twin annotation", readOnlyHint: true },
    },
  ],
};

/** The listing every door must produce, in byte-wise name order. */
const LISTED = [
  {
    name: "ninja__annotated_title_only",
    description: "",
    inputSchema: empty,
  },
  { name: "ninja__annotations_empty", inputSchema: empty },
  { name: "ninja__bare", inputSchema: empty },
  {
    name: "ninja__titled",
    description: "Reads a thing",
    inputSchema: input,
    outputSchema: empty,
    annotations: HINTS,
    _meta: { "example.org/tag": "kept" },
  },
  {
    name: "ninja__unmapped",
    title: "Unmapped title",
    description: "No mapping row",
    inputSchema: empty,
    annotations: { readOnlyHint: true },
  },
  {
    name: "twin__titled",
    title: "Twin title",
    description: "Same-named servers",
    inputSchema: empty,
    annotations: { title: "Twin annotation", readOnlyHint: true },
  },
];

const mapping = (
  serverUuid: string,
  toolName: string,
  status: "ACTIVE" | "INACTIVE" = "ACTIVE",
) => ({ namespaceUuid: NS, serverUuid, toolName, status });

const cleanups: Array<() => Promise<unknown>> = [];
let ran: string[];

async function backend(uuid: string): Promise<ConnectedClient> {
  const server = new Server(
    { name: uuid, version: "1.0.0" },
    { capabilities: { tools: {} } },
  );
  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: BACKEND_TOOLS[uuid],
  }));
  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    ran.push(request.params.name);
    return {
      content: [{ type: "text", text: `ran ${request.params.name}` }],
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

/** A consumer on /mcp, with every message the gateway sends it kept as text. */
async function connectConsumer() {
  const { server } = await createServer(NS, "sess-wire");
  const [consumerSide, gatewaySide] = InMemoryTransport.createLinkedPair();
  const sent: string[] = [];
  const send = gatewaySide.send.bind(gatewaySide);
  gatewaySide.send = async (message, options) => {
    sent.push(JSON.stringify(message));
    return send(message, options);
  };
  await server.connect(gatewaySide);
  const consumer = new Client({ name: "consumer", version: "1.0.0" });
  await consumer.connect(consumerSide);
  cleanups.push(() => consumer.close());
  return { consumer, sent };
}

let base: string;
let http: ReturnType<express.Express["listen"]>;

beforeAll(async () => {
  const app = express();
  app.use(openApiRouter);
  await new Promise<void>((resolve) => {
    http = app.listen(0, "127.0.0.1", () => resolve());
  });
  base = `http://127.0.0.1:${(http.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((resolve) => http.close(() => resolve()));
});

beforeEach(() => {
  state.servers = [
    { uuid: "server-ninja", name: "ninja" },
    { uuid: "server-twin", name: "twin" },
    { uuid: "server-twin-off", name: "twin" },
  ];
  state.mounts = [
    { namespaceUuid: NS, serverUuid: "server-ninja" },
    { namespaceUuid: NS, serverUuid: "server-twin" },
    { namespaceUuid: NS, serverUuid: "server-twin-off", status: "INACTIVE" },
  ];
  state.namespaces = [{ uuid: NS, toolPolicy: "allow_all" }];
  state.mappings = [
    mapping("server-ninja", "titled"),
    mapping("server-ninja", "annotated_title_only"),
    mapping("server-ninja", "annotations_empty"),
    mapping("server-ninja", "bare"),
    mapping("server-ninja", "disabled", "INACTIVE"),
    mapping("server-twin", "titled"),
  ];
  ran = [];
  clearFilterCache();
  setAuditRecorderForTesting(null);
  getSessionMock.mockReset();
  getSessionMock.mockImplementation(async (_sessionId, uuid: string) =>
    backend(uuid),
  );
});

afterEach(async () => {
  setAuditRecorderForTesting(undefined);
  while (cleanups.length > 0) {
    await cleanups
      .pop()?.()
      .catch(() => undefined);
  }
});

describe("the tool list each door sends", () => {
  it("tools/list on /mcp", async () => {
    const { consumer, sent } = await connectConsumer();

    await consumer.request(
      { method: "tools/list", params: {} },
      ListToolsResultSchema,
    );

    const result = sent
      .map((text) => JSON.parse(text) as { result?: { tools?: unknown } })
      .find((message) => message.result?.tools)?.result;
    expect(JSON.stringify(result)).toBe(JSON.stringify({ tools: LISTED }));
  });

  it("the REST tool list", async () => {
    const { handlerContext, listToolsWithMiddleware } =
      createMiddlewareEnabledHandlers(`openapi_${NS}`, NS);

    const result = await listToolsWithMiddleware(
      { method: "tools/list", params: {} },
      handlerContext,
    );

    expect(JSON.stringify(result)).toBe(JSON.stringify({ tools: LISTED }));
  });

  it("openapi.json", async () => {
    const response = await fetch(`${base}/wire/api/openapi.json`);

    expect(response.status).toBe(200);
    // The generator reads name, description and input schema, so the document
    // built from LISTED is the whole document, byte for byte.
    expect(await response.text()).toBe(
      JSON.stringify(await generateOpenApiSchema(LISTED, "wire")),
    );
  });
});

describe("what a call by each name gets", () => {
  const CALLS: Array<[string, { text: string; isError?: true }, string[]]> = [
    ["ninja__titled", { text: "ran titled" }, ["titled"]],
    ["ninja__unmapped", { text: "ran unmapped" }, ["unmapped"]],
    ["twin__titled", { text: "ran titled" }, ["titled"]],
    [
      "ninja__disabled",
      {
        text: `Access denied to tool "ninja__disabled": ${INACTIVE}`,
        isError: true,
      },
      [],
    ],
  ];

  it.each(CALLS)("/mcp %s", async (name, expected, backendRan) => {
    const { consumer } = await connectConsumer();

    const result = await consumer.request(
      { method: "tools/call", params: { name, arguments: {} } },
      CallToolResultSchema,
    );

    expect(result).toEqual({
      content: [{ type: "text", text: expected.text }],
      ...(expected.isError ? { isError: true } : {}),
    });
    expect(ran).toEqual(backendRan);
  });

  const post = async (name: string) => {
    const response = await fetch(`${base}/wire/api/${name}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
    });
    return {
      response,
      body: (await response.json()) as Record<string, unknown>,
    };
  };

  it.each(CALLS)("REST %s", async (name, expected, backendRan) => {
    const { response, body } = await post(name);

    if (expected.isError) {
      expect(response.status).toBe(403);
      expect(body).toMatchObject({
        error: "Tool access denied",
        message: expected.text,
      });
    } else {
      expect(response.status).toBe(200);
      expect(body).toEqual({
        content: [{ type: "text", text: expected.text }],
      });
    }
    expect(ran).toEqual(backendRan);
  });

  // No backend lists this name. /mcp probes and says so; the bridge routes by
  // prefix alone and lets the backend answer.
  it("/mcp refuses a name no backend lists", async () => {
    const { consumer } = await connectConsumer();

    await expect(
      consumer.request(
        {
          method: "tools/call",
          params: { name: "ninja__renamed", arguments: {} },
        },
        CallToolResultSchema,
      ),
    ).rejects.toThrow("Unknown tool: ninja__renamed");
    expect(ran).toEqual([]);
  });

  it("REST sends a name no backend lists to the prefix's server", async () => {
    const { response, body } = await post("ninja__renamed");

    expect(response.status).toBe(200);
    expect(body).toEqual({
      content: [{ type: "text", text: "ran renamed" }],
    });
    expect(ran).toEqual(["renamed"]);
  });
});
