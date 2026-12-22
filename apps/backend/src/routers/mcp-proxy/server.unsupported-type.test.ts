/**
 * The admin MCP proxy opens Streamable HTTP servers only. A row an earlier
 * version saved as STDIO or SSE is refused with the constant HTTP 400 body, and
 * the routes that used to start one do not exist. Driven over real HTTP
 * through the real router; the upstream transport is a stand-in that answers
 * `initialize`.
 */
import type { Server as HttpServer } from "node:http";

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

const { loggerMock, remote, findAllAccessibleToUserMock } = vi.hoisted(() => ({
  loggerMock: { error: vi.fn(), warn: vi.fn(), info: vi.fn(), debug: vi.fn() },
  remote: { started: 0, headers: undefined as unknown },
  findAllAccessibleToUserMock: vi.fn(),
}));

vi.mock("@/utils/logger", () => ({ default: loggerMock }));

/**
 * A transport that answers every request it is sent: `initialize` with a
 * server identity, anything else with `{}`.
 */
const echoSend = function (
  this: { onmessage?: (message: unknown) => void },
  message: { id?: unknown; method?: string },
) {
  if (message.id === undefined || message.method === undefined) return;
  const result =
    message.method === "initialize"
      ? {
          protocolVersion: "2025-06-18",
          capabilities: {},
          serverInfo: { name: "upstream-echo", version: "0.0.0" },
        }
      : {};
  queueMicrotask(() =>
    this.onmessage?.({ jsonrpc: "2.0", id: message.id, result }),
  );
};

const RemoteStandIn = class {
  onmessage?: (message: unknown) => void;
  onclose?: () => void;
  onerror?: (error: Error) => void;
  sessionId = "upstream-session";
  constructor(_url: URL, options: { requestInit: { headers: unknown } }) {
    remote.headers = options.requestInit.headers;
  }
  async start() {
    remote.started += 1;
  }
  async close() {
    this.onclose?.();
  }
  async send(message: { id?: unknown; method?: string }) {
    echoSend.call(this, message);
  }
  async terminateSession() {}
};

vi.mock("@modelcontextprotocol/sdk/client/streamableHttp.js", () => ({
  StreamableHTTPClientTransport: RemoteStandIn,
}));
// The destination guard has its own suites; here it lets the stand-ins through.
vi.mock("@/lib/metamcp/url-guard", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/metamcp/url-guard")>()),
  assertPublicMcpUrl: vi.fn(async (url: string) => ({ url: new URL(url) })),
  createGuardedFetch: vi.fn(() => fetch),
}));
vi.mock("../../db/repositories", () => ({
  mcpServersRepository: {
    findAllAccessibleToUser: findAllAccessibleToUserMock,
    findByUuid: vi.fn(async () => {
      throw new Error("findByUuid must not be reached on this path");
    }),
    findAll: vi.fn(async () => {
      throw new Error("findAll must not be reached on this path");
    }),
  },
  oauthSessionsRepository: { findByMcpServerUuid: vi.fn(async () => null) },
}));
vi.mock("../../lib/metamcp/client", () => ({
  POOL_GUARD_OPTIONS: {},
  transformDockerUrl: (url: string) => url,
}));

const { default: serverRouter } = await import("./server");

const SERVER_UUID = "cccccccc-1111-4111-8111-cccccccccccc";
const PROTOCOL_VERSION = "2025-06-18";

const SERVER_URL = "https://upstream.example.test/mcp";

const storedRow = (type: string, url: string | null) => ({
  uuid: SERVER_UUID,
  name: "stored-server",
  type,
  url,
  headers: { "X-Stored": "stored-value" },
  bearerToken: null,
  user_id: null,
});

const INITIALIZE = JSON.stringify({
  jsonrpc: "2.0",
  id: 1,
  method: "initialize",
  params: {
    protocolVersion: PROTOCOL_VERSION,
    capabilities: {},
    clientInfo: { name: "inspector", version: "0.0.0" },
  },
});

let httpServer: HttpServer;
let baseUrl = "";
const open: AbortController[] = [];

/** Call a route the way the Inspector does, with a stream it can abort. */
async function call(
  method: string,
  path: string,
  query: Record<string, string>,
): Promise<Response> {
  const controller = new AbortController();
  open.push(controller);
  const search = new URLSearchParams(query).toString();
  return fetch(`${baseUrl}/mcp-proxy/server${path}?${search}`, {
    method,
    signal: controller.signal,
    ...(method === "POST"
      ? {
          headers: {
            "content-type": "application/json",
            accept: "application/json, text/event-stream",
          },
          body: INITIALIZE,
        }
      : {}),
  });
}

beforeAll(async () => {
  const app = express();
  // The parent router's admin-session gate, reduced to the user it leaves.
  app.use((req, _res, next) => {
    Object.assign(req, { user: { id: "admin-1", role: "admin" } });
    next();
  });
  app.use("/mcp-proxy/server", serverRouter);
  await new Promise<void>((resolve) => {
    httpServer = app.listen(0, "127.0.0.1", resolve);
  });
  const address = httpServer.address();
  if (typeof address === "object" && address) {
    baseUrl = `http://127.0.0.1:${address.port}`;
  }
});

afterAll(async () => {
  httpServer.closeAllConnections();
  await new Promise<void>((resolve) => httpServer.close(() => resolve()));
});

beforeEach(() => {
  vi.clearAllMocks();
  remote.started = 0;
  remote.headers = undefined;
});

afterEach(() => {
  for (const controller of open.splice(0)) controller.abort();
});

describe("a stored server of a type no longer supported", () => {
  it.each([
    ["STDIO", null],
    ["STDIO", SERVER_URL],
    ["SSE", SERVER_URL],
  ])(
    "is refused when it is opened by uuid (%s, url %s), and the log says why",
    async (type, url) => {
      findAllAccessibleToUserMock.mockResolvedValue([storedRow(type, url)]);

      const response = await call("POST", "/mcp", {
        mcpServerUuid: SERVER_UUID,
      });

      expect(response.status).toBe(400);
      expect(await response.json()).toEqual({
        jsonrpc: "2.0",
        error: {
          code: -32000,
          message: expect.stringContaining(
            "its connection type is not supported",
          ),
        },
        id: null,
      });
      expect(remote.started).toBe(0);
      const warnings = loggerMock.warn.mock.calls.map(([line]) => String(line));
      expect(warnings).toEqual([
        expect.stringContaining(`stored-server (${SERVER_UUID})`),
      ]);
      expect(warnings[0]).toContain(`stored as ${type}`);
    },
  );

  it("lends no stored headers to a connection opened by its url", async () => {
    findAllAccessibleToUserMock.mockResolvedValue([
      storedRow("SSE", SERVER_URL),
    ]);

    const response = await call("POST", "/mcp", { url: SERVER_URL });

    expect(response.status).toBe(200);
    expect(remote.headers).not.toHaveProperty("X-Stored");
  });
});

describe("a Streamable HTTP server", () => {
  it.each([
    ["by uuid", { mcpServerUuid: SERVER_UUID }],
    ["by url", { url: SERVER_URL }],
  ])("is proxied %s, with its stored headers", async (_label, query) => {
    findAllAccessibleToUserMock.mockResolvedValue([
      storedRow("STREAMABLE_HTTP", SERVER_URL),
    ]);

    const response = await call("POST", "/mcp", query as never);

    expect(response.status).toBe(200);
    expect(response.headers.get("mcp-session-id")).toBeTruthy();
    expect(remote.started).toBe(1);
    expect(remote.headers).toHaveProperty("X-Stored", "stored-value");
  });
});

describe("the routes that started stdio and SSE servers", () => {
  it.each([
    ["GET", "/stdio"],
    ["GET", "/sse"],
    ["POST", "/message"],
  ])("%s %s does not exist", async (method, path) => {
    const response = await call(method, path, { mcpServerUuid: SERVER_UUID });

    expect(response.status).toBe(404);
    expect(findAllAccessibleToUserMock).not.toHaveBeenCalled();
    expect(remote.started).toBe(0);
  });
});
