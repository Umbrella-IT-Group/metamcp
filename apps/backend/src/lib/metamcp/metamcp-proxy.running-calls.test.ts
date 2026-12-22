/**
 * A running tool call and somebody else's trouble with the same tool server,
 * over real HTTP: real consumer `Client`s, the real proxy, the real
 * `McpServerPool`, the production connect and a tool server built on the SDK's
 * Streamable HTTP transport, all in this process. Only the database is faked.
 *
 * What it pins: whatever goes wrong with one caller's request, or with a
 * request the gateway makes for itself, a call that is still being worked on
 * returns its answer, the tool runs once, and every session's next call works.
 * A call that can no longer be answered still fails at once.
 */
import { randomUUID } from "node:crypto";
import {
  createServer as createHttpServer,
  type IncomingMessage,
  type Server as HttpServer,
  type ServerResponse,
} from "node:http";
import type { AddressInfo } from "node:net";

import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import {
  CallToolRequestSchema,
  CallToolResultSchema,
  ListToolsRequestSchema,
  ListToolsResultSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { connectGateway } from "./tool-call-harness.test-util";

const h = vi.hoisted(() => ({
  pool: undefined as unknown,
  url: "",
  maxTotalTimeout: 600_000,
}));

vi.mock("@/utils/logger", () => ({
  default: { error: vi.fn(), warn: vi.fn(), info: vi.fn(), debug: vi.fn() },
}));
vi.mock("../../db", () => ({ db: {} }));
vi.mock("../../db/schema", () => ({}));
vi.mock("../../db/repositories/index", () => ({ mcpServersRepository: {} }));
vi.mock("../../db/repositories/namespaces.repo", () => ({
  namespacesRepository: {
    findServersForNamespaceToolName: vi.fn().mockResolvedValue([]),
  },
}));
vi.mock("../../db/repositories/oauth-sessions.repo", () => ({
  oauthSessionsRepository: {},
}));
vi.mock("../../db/repositories/mcp-servers.repo", () => ({
  mcpServersRepository: { findByUuid: vi.fn(async () => undefined) },
}));
vi.mock("../../trpc/tools.impl", () => ({
  toolsImplementations: { syncFromListing: vi.fn(async () => undefined) },
}));
vi.mock("../config.service", () => ({
  DEFAULT_MCP_MAX_TOTAL_TIMEOUT_MS: 600_000,
  configService: {
    getSessionLifetime: async () => null,
    getMcpResetTimeoutOnProgress: async () => true,
    getMcpTimeout: async () => 600_000,
    getMcpMaxTotalTimeout: async () => h.maxTotalTimeout,
    getMcpMaxAttempts: async () => 1,
    getMcpToolCallReconnectWarmupTimeout: async () => 0,
  },
}));
vi.mock("./fetch-metamcp", () => {
  const routable = () => ({
    "server-ninja": {
      uuid: "server-ninja",
      name: "ninja",
      description: "",
      type: "STREAMABLE_HTTP",
      url: h.url,
      created_at: "2026-12-21T00:00:00.000Z",
      status: "ACTIVE",
    },
  });
  return {
    getMcpServers: vi.fn(async () => routable()),
    getNamespaceListingServers: vi.fn(async () => ({
      routable: routable(),
      unsupported: {},
    })),
    getNamespaceServerStates: vi.fn(async () => []),
  };
});
// The proxy uses the pool singleton; each test gives it a pool of its own.
vi.mock("./mcp-server-pool", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./mcp-server-pool")>();
  return {
    ...actual,
    get mcpServerPool() {
      return h.pool;
    },
  };
});
vi.mock("./metamcp-middleware/auditing.functional", () => ({
  createAuditingMiddleware: () => (next: unknown) => next,
}));
vi.mock("./metamcp-middleware/filter-tools.functional", () => ({
  createFilterCallToolMiddleware: () => (next: unknown) => next,
  createFilterListToolsMiddleware: () => (next: unknown) => next,
}));
vi.mock("./metamcp-middleware/tool-overrides.functional", () => ({
  createToolOverridesCallToolMiddleware: () => (next: unknown) => next,
  createToolOverridesListToolsMiddleware: () => (next: unknown) => next,
  mapOverrideNameToOriginal: vi.fn(async (name: string) => name),
}));

import { metamcpLogStore } from "./log-store";
import { McpServerPool } from "./mcp-server-pool";
import { createServer } from "./metamcp-proxy";
import { toolsSyncCache } from "./tools-sync-cache";

const PoolConstructor = McpServerPool as unknown as new () => McpServerPool;
const SERVER = "server-ninja";
const TOOL = "ninja__work";

type Fault = (req: IncomingMessage, res: ServerResponse) => void;
interface Peer {
  transport: StreamableHTTPServerTransport;
  server: Server;
}

const refuse =
  (status: number, body: string): Fault =>
  (_req, res) =>
    void res.writeHead(status, { "content-type": "text/plain" }).end(body);

/** One tool server, with the troubles the tests need. */
class ToolServer {
  readonly peers = new Map<string, Peer>();
  /** How often the tool ran, by the `id` argument of the call. */
  readonly runs = new Map<string, number>();
  /** Session ids the gateway ended, in order. */
  readonly ended: string[] = [];
  /** GET streams refused because their session was forgotten. */
  refusedStreams = 0;
  /** What happens, once, to the call with this `id` instead of running it. */
  readonly faults = new Map<string, Fault>();
  private readonly held = new Map<string, () => void>();
  /** The open answer to each running call, by `id`. */
  readonly answers = new Map<string, ServerResponse>();
  private http: HttpServer | undefined;

  async start(): Promise<string> {
    const http = createHttpServer((req, res) => void this.handle(req, res));
    this.http = http;
    await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
    return `http://127.0.0.1:${(http.address() as AddressInfo).port}/mcp`;
  }

  async stop(): Promise<void> {
    this.http?.closeAllConnections();
    await new Promise((resolve) => this.http?.close(resolve));
  }

  /** Let the running call with this `id` return. */
  finish(id: string): void {
    this.held.get(id)?.();
  }

  /**
   * What a replaced tool server does to its old sessions: it knows none of
   * them any more and their listening streams end, while a call it is still
   * working on gets its answer.
   */
  forgetSessions(): void {
    const peers = [...this.peers.values()];
    this.peers.clear();
    for (const peer of peers) peer.transport.closeStandaloneSSEStream();
  }

  private async handle(req: IncomingMessage, res: ServerResponse) {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    const text = Buffer.concat(chunks).toString();
    const body = text ? JSON.parse(text) : undefined;
    const id = body?.params?.arguments?.id as string | undefined;
    const fault = id === undefined ? undefined : this.faults.get(id);
    if (id !== undefined && fault) {
      this.faults.delete(id);
      return fault(req, res);
    }
    if (id !== undefined) this.answers.set(id, res);

    const sessionId = req.headers["mcp-session-id"] as string | undefined;
    if (req.method === "DELETE" && sessionId) this.ended.push(sessionId);
    if (sessionId === undefined) {
      const peer = await this.open();
      return peer.transport.handleRequest(req, res, body);
    }
    const peer = this.peers.get(sessionId);
    if (!peer) {
      if (req.method === "GET") this.refusedStreams += 1;
      return refuse(404, "Session not found")(req, res);
    }
    return peer.transport.handleRequest(req, res, body);
  }

  private async open(): Promise<Peer> {
    const server = new Server(
      { name: "ninja", version: "1.0.0" },
      { capabilities: { tools: {} } },
    );
    server.setRequestHandler(ListToolsRequestSchema, async () => ({
      tools: [{ name: "work", inputSchema: { type: "object" } }],
    }));
    server.setRequestHandler(CallToolRequestSchema, async (request) => {
      const { id, hold } = request.params.arguments as {
        id: string;
        hold?: boolean;
      };
      this.runs.set(id, (this.runs.get(id) ?? 0) + 1);
      if (hold) await new Promise<void>((done) => this.held.set(id, done));
      return { content: [{ type: "text", text: id }] };
    });
    const transport: StreamableHTTPServerTransport =
      new StreamableHTTPServerTransport({
        sessionIdGenerator: () => randomUUID(),
        onsessioninitialized: (id) =>
          void this.peers.set(id, { transport, server }),
      });
    await server.connect(transport);
    return { transport, server };
  }
}

let backend: ToolServer;
let pool: McpServerPool;
const closers: Array<() => Promise<unknown>> = [];

async function consumer(sessionId: string): Promise<Client> {
  const made = await connectGateway(
    (namespaceUuid, id) => createServer(namespaceUuid, id),
    { sessionId },
  );
  closers.push(made.close);
  const { tools } = await made.consumer.request(
    { method: "tools/list", params: {} },
    ListToolsResultSchema,
  );
  expect(tools.map((t) => t.name)).toEqual([TOOL]);
  return made.consumer;
}

const call = (client: Client, id: string, hold = false) =>
  client.request(
    { method: "tools/call", params: { name: TOOL, arguments: { id, hold } } },
    CallToolResultSchema,
    { timeout: 10_000_000 },
  );

const answer = (id: string) => ({ content: [{ type: "text", text: id }] });
const outcome = (running: Promise<unknown>) =>
  running.then(
    (result) => result,
    (error: unknown) => error,
  );

/** The MCP session id of the connection a client session holds. */
const connectionOf = (sessionId: string) =>
  (
    pool.getSessionConnections(sessionId)?.[SERVER]?.client.transport as
      | { sessionId?: string }
      | undefined
  )?.sessionId;

/** Two sessions that listed, and a call of session B the server works on. */
async function withRunningCall() {
  const a = await consumer("session-a");
  const b = await consumer("session-b");
  const running = outcome(call(b, "slow", true));
  await vi.waitFor(() => expect(backend.runs.get("slow")).toBe(1));
  return { a, b, running, oldConnection: connectionOf("session-b") as string };
}

const ENV = [
  "MCP_SHARE_BACKEND_CONNECTIONS",
  "TOOLS_SWEEP_INTERVAL_SECONDS",
  "MCP_TOOLS_LIST_RENOTIFY",
] as const;
const savedEnv = Object.fromEntries(ENV.map((k) => [k, process.env[k]]));

const usePool = (share: boolean) => {
  process.env.MCP_SHARE_BACKEND_CONNECTIONS = String(share);
  pool = new PoolConstructor();
  h.pool = pool;
};

beforeEach(async () => {
  process.env.TOOLS_SWEEP_INTERVAL_SECONDS = "0";
  process.env.MCP_TOOLS_LIST_RENOTIFY = "off";
  toolsSyncCache.clear();
  h.maxTotalTimeout = 600_000;
  backend = new ToolServer();
  h.url = await backend.start();
});

afterEach(async () => {
  for (const close of closers.splice(0)) await close().catch(() => undefined);
  await pool.cleanupAll();
  await backend.stop();
  for (const key of ENV) {
    if (savedEnv[key] === undefined) delete process.env[key];
    else process.env[key] = savedEnv[key];
  }
});

describe.each([
  ["each session on its own connection", false],
  ["both sessions on one connection", true],
] as const)("a running call, %s", (_name, share) => {
  beforeEach(() => usePool(share));

  /** The running call answers, once, and both sessions work afterwards. */
  async function expectSurvived(
    { a, b, running }: Awaited<ReturnType<typeof withRunningCall>>,
    trouble: string,
  ) {
    expect(await call(a, "next-a"), `A after ${trouble}`).toMatchObject(
      answer("next-a"),
    );
    backend.finish("slow");
    expect(await running, `running call after ${trouble}`).toMatchObject(
      answer("slow"),
    );
    expect(await call(b, "next-b"), `B after ${trouble}`).toMatchObject(
      answer("next-b"),
    );
    for (const id of ["slow", "next-a", "next-b"]) {
      expect(backend.runs.get(id), id).toBe(1);
    }
  }

  it("outlives another caller's dropped socket, and its connection closes after it", async () => {
    const sessions = await withRunningCall();
    backend.faults.set("bad", (req) => void req.socket.destroy());

    expect(await outcome(call(sessions.a, "bad"))).toBeInstanceOf(Error);
    // Given up: session B holds it no more, but it is still open.
    expect(connectionOf("session-b")).toBeUndefined();
    expect(backend.ended).not.toContain(sessions.oldConnection);

    await expectSurvived(sessions, "a dropped socket");
    await vi.waitFor(() =>
      expect(backend.ended).toContain(sessions.oldConnection),
    );
    expect(connectionOf("session-b")).not.toBe(sessions.oldConnection);
    expect(backend.runs.get("bad")).toBeUndefined();
  });

  it.each([500, 400])(
    "outlives an HTTP %i answer to another caller, and every connection stays",
    async (status) => {
      const sessions = await withRunningCall();
      backend.faults.set("bad", refuse(status, "no"));

      expect(await outcome(call(sessions.a, "bad"))).toBeInstanceOf(Error);
      await expectSurvived(sessions, `HTTP ${status}`);
      expect(connectionOf("session-b")).toBe(sessions.oldConnection);
      expect(backend.ended).toEqual([]);
    },
  );

  it.each([
    ["404", refuse(404, "Session not found")],
    [
      "400",
      refuse(
        400,
        '{"jsonrpc":"2.0","id":"server-error","error":{"code":-32600,"message":"Session not found"}}',
      ),
    ],
  ])(
    "outlives another caller's lost session (HTTP %s), which still replaces every connection",
    async (status, fault) => {
      const sessions = await withRunningCall();
      backend.faults.set("bad", fault);

      // Only the 404 proves the call never ran, so only that one is repeated.
      const result = await outcome(call(sessions.a, "bad"));
      if (status === "404") expect(result).toMatchObject(answer("bad"));
      else expect(result).toBeInstanceOf(Error);
      expect(backend.runs.get("bad")).toBe(status === "404" ? 1 : undefined);

      await expectSurvived(sessions, "a lost session");
      await vi.waitFor(() =>
        expect(backend.ended).toContain(sessions.oldConnection),
      );
    },
  );

  it("outlives the gateway's own listening stream being refused", async () => {
    const record = vi.spyOn(metamcpLogStore, "record");
    const sessions = await withRunningCall();
    backend.forgetSessions();
    // The SDK reopens the stream after a second and is told 404.
    await vi.waitFor(() => expect(backend.refusedStreams).toBeGreaterThan(0), {
      timeout: 5_000,
    });
    await vi.waitFor(() => expect(connectionOf("session-b")).toBeUndefined());
    await expectSurvived(sessions, "a refused stream");

    // The old connection tries its stream again until it is closed. That must
    // not touch the connections that replaced it, and is not reported again.
    const replacement = connectionOf("session-b");
    expect(replacement).toBeDefined();
    await vi.waitFor(() =>
      expect(backend.ended).toContain(sessions.oldConnection),
    );
    expect(connectionOf("session-b")).toBe(replacement);
    expect(
      record.mock.calls.filter(([event]) =>
        event.message.startsWith("Transport error"),
      ),
    ).toHaveLength(1);
    record.mockRestore();
  });

  it("outlives the gateway's own tools/list being refused", async () => {
    const sessions = await withRunningCall();
    backend.peers.clear();
    await (
      pool as unknown as { sweepToolDefinitions: () => Promise<void> }
    ).sweepToolDefinitions();
    expect(connectionOf("session-b")).toBeUndefined();
    await expectSurvived(sessions, "a refused listing");
  });

  it.each([
    ["breaks", (res: ServerResponse) => void res.socket?.destroy()],
    ["ends", (res: ServerResponse) => void res.end()],
  ])(
    "fails at once, as before, when its own answer stream %s on a connection given up",
    async (_how, stop) => {
      const { a, running } = await withRunningCall();
      backend.faults.set("bad", (req) => void req.socket.destroy());
      await outcome(call(a, "bad"));

      stop(backend.answers.get("slow") as ServerResponse);

      expect(await running).toMatchObject({
        code: -32000,
        message: expect.stringContaining("Connection closed"),
      });
      expect(backend.runs.get("slow")).toBe(1);
    },
  );

  it("fails at once when its answer stream had ended before the connection was given up", async () => {
    const { a, running } = await withRunningCall();
    backend.answers.get("slow")?.end();
    await new Promise((resolve) => setTimeout(resolve, 50));
    backend.faults.set("bad", (req) => void req.socket.destroy());
    await outcome(call(a, "bad"));

    expect(await running).toMatchObject({ code: -32000 });
  });

  it("is ended at the longest time a call may take when nothing else ends it", async () => {
    h.maxTotalTimeout = 300;
    const { a, running, oldConnection } = await withRunningCall();
    backend.faults.set("bad", (req) => void req.socket.destroy());
    await outcome(call(a, "bad"));

    expect(await running).toMatchObject({ code: -32000 });
    await vi.waitFor(() => expect(backend.ended).toContain(oldConnection));
  });

  it("does not hold up shutdown", async () => {
    const { a, running, oldConnection } = await withRunningCall();
    backend.faults.set("bad", (req) => void req.socket.destroy());
    await outcome(call(a, "bad"));

    const started = Date.now();
    await pool.cleanupAll();
    expect(Date.now() - started).toBeLessThan(2_000);
    expect(await running).toMatchObject({ code: -32000 });
    expect(backend.ended.filter((id) => id === oldConnection)).toHaveLength(1);
  });
});
