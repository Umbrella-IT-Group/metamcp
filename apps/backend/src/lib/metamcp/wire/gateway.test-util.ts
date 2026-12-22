/**
 * The real gateway between a raw caller and scripted tool servers, for the
 * wire tests: the public Streamable HTTP and OpenAPI routes, the proxy with its
 * whole middleware chain, both pools and the real client, all on loopback HTTP.
 * Only the database, sign-in and the logger are stand-ins.
 *
 * A test file needs no `vi.mock` of its own: vitest hoists the ones below, and
 * they hold for the whole test file. That works only while this module is the
 * first to load any product code, so a test file that needs a product module
 * loads it with `await import(...)` inside a test, never at its top. One
 * gateway runs at a time.
 *
 * The caller never uses the MCP SDK, so the same tests can judge the gateway on
 * another SDK version.
 */
import { randomUUID } from "node:crypto";
import {
  type ClientRequest,
  type IncomingHttpHeaders,
  request as httpRequest,
  type Server,
} from "node:http";
import type { AddressInfo } from "node:net";

import type { ConfigKey, ServerParameters } from "@repo/zod-types";
import express from "express";
import { vi } from "vitest";

import type { GatewayEventEntry } from "@/db/repositories/gateway-events.repo";
import type { PersistedMcpSession } from "@/db/repositories/mcp-sessions.repo";
import type { ToolCallAuditEntry } from "@/db/repositories/tool-call-audit.repo";

import type { FakeToolMappingState } from "../metamcp-middleware/tool-mapping-db.fixtures";
import type { RpcMessage, ToolServer } from "./tool-server.test-util";

const h = vi.hoisted(() => ({
  namespace: "",
  rows: {} as Record<string, unknown>,
  tables: {
    servers: [],
    mappings: [],
    mounts: [],
    namespaces: [],
  } as FakeToolMappingState,
  config: {} as Record<string, unknown>,
  audit: [] as unknown[],
  events: [] as unknown[],
  sessions: new Map<string, unknown>(),
}));

vi.mock("@/utils/logger", () => ({
  default: { error: vi.fn(), warn: vi.fn(), info: vi.fn(), debug: vi.fn() },
}));
vi.mock("drizzle-orm", async (importOriginal) => ({
  ...(await importOriginal<typeof import("drizzle-orm")>()),
  ...(await import("../metamcp-middleware/tool-mapping-db.fixtures"))
    .drizzleConditionStubs,
}));
vi.mock(
  "@/db/schema",
  async () =>
    (await import("../metamcp-middleware/tool-mapping-db.fixtures"))
      .toolMappingSchemaStub,
);
vi.mock("@/db", async () => ({
  db: (
    await import("../metamcp-middleware/tool-mapping-db.fixtures")
  ).createToolMappingDb(h.tables),
  pool: { on: vi.fn() },
}));
vi.mock("@/db/repositories/config.repo", () => ({
  configRepo: {
    getConfig: async (key: string) =>
      key in h.config ? { value: String(h.config[key]) } : undefined,
  },
}));
vi.mock("@/db/repositories/namespaces.repo", () => ({
  namespacesRepository: { findServersForNamespaceToolName: async () => [] },
}));
vi.mock("@/db/repositories/mcp-sessions.repo", () => ({
  mcpSessionsRepository: {
    persist: async (row: PersistedMcpSession) =>
      void h.sessions.set(row.session_id, { ...row }),
    findById: async (id: string) => h.sessions.get(id) ?? null,
    touch: async () => undefined,
    delete: async (id: string) => void h.sessions.delete(id),
    pruneOlderThan: async () => 0,
  },
}));
vi.mock("@/db/repositories/tool-call-audit.repo", () => ({
  toolCallAuditRepository: {
    record: async (row: unknown) => void h.audit.push(row),
  },
}));
vi.mock("@/db/repositories/gateway-events.repo", () => ({
  gatewayEventsRepository: {
    record: async (row: unknown) => void h.events.push(row),
  },
}));
vi.mock("@/trpc/tools.impl", () => ({
  toolsImplementations: { syncFromListing: async () => undefined },
}));
vi.mock("@/lib/health-upstream", () => ({
  isAdminHealthRequest: async () => false,
}));
vi.mock("@/middleware/lookup-endpoint-middleware", () => ({
  lookupEndpoint: (
    req: express.Request,
    _res: express.Response,
    next: express.NextFunction,
  ) => {
    Object.assign(req, {
      namespaceUuid: h.namespace,
      endpointName: req.params.endpoint_name,
    });
    next();
  },
}));
vi.mock("@/middleware/api-key-oauth.middleware", () => ({
  authenticateApiKey: (
    req: express.Request,
    _res: express.Response,
    next: express.NextFunction,
  ) => {
    Object.assign(req, { authMethod: "api_key", apiKeyUuid: "wire-key" });
    next();
  },
}));
vi.mock("@/lib/metamcp/consumer-identity-resolver", () => ({
  resolveClientIdentity: async () => ({ name: "wire-caller" }),
}));
vi.mock("@/lib/metamcp/fetch-metamcp", () => ({
  getMcpServers: async () => h.rows,
  getNamespaceListingServers: async () => ({
    routable: h.rows,
    unsupported: {},
  }),
  getNamespaceServerStates: async () =>
    Object.values(h.rows as Record<string, ServerParameters>).map((row) => ({
      uuid: row.uuid,
      name: row.name,
      mountStatus: "ACTIVE",
      type: "STREAMABLE_HTTP",
    })),
}));
// A pool that was shut down takes no more work, so every gateway gets its own.
vi.mock("@/lib/metamcp/mcp-server-pool", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../mcp-server-pool")>();
  return {
    ...actual,
    get mcpServerPool() {
      return actual.McpServerPool.getInstance();
    },
  };
});

import publicEndpointsRouter from "../../../routers/public-metamcp";
import { reapIdleSession } from "../../../routers/public-metamcp/streamable-http";
import { McpServerPool } from "../mcp-server-pool";
import { metaMcpServerPool } from "../metamcp-server-pool";

/** Waits until `check` stops throwing, for what no promise here reports. */
export const eventually = <T>(check: () => T | Promise<T>): Promise<T> =>
  vi.waitFor(check, { timeout: 10_000, interval: 5 });

interface RequestOptions {
  /** Sent on top of the usual headers; `undefined` leaves a usual one out. */
  headers?: Record<string, string | undefined>;
  body?: unknown;
  /** Below `/metamcp/wire`; `/mcp` when left out. */
  path?: string;
}

/** One HTTP request of a caller, readable while it is still being answered. */
export class Exchange {
  status = 0;
  headers: IncomingHttpHeaders = {};
  /** The body so far, as received. */
  text = "";
  /** `open` until the answer ended (`ended`) or the link broke (`cut`). */
  state: "open" | "ended" | "cut" = "open";
  /** Settles, always without an error, when `state` leaves `open`. */
  readonly done: Promise<this>;
  private readonly req: ClientRequest;
  private waiting: Array<() => void> = [];

  constructor(
    url: string,
    method: string,
    headers: Record<string, string>,
    body?: string,
  ) {
    const settle = (state: "ended" | "cut") => {
      if (this.state === "open") this.state = state;
      this.wake();
    };
    this.req = httpRequest(url, { method, headers });
    this.req.on("error", () => settle("cut"));
    this.req.on("response", (res) => {
      this.status = res.statusCode ?? 0;
      this.headers = res.headers;
      this.wake();
      res.setEncoding("utf8");
      res.on("data", (chunk: string) => {
        this.text += chunk;
        this.wake();
      });
      res.on("error", () => settle("cut"));
      res.on("close", () => settle(res.complete ? "ended" : "cut"));
    });
    this.done = this.until(() => undefined).then(() => this);
    this.req.end(body);
  }

  /** The JSON-RPC messages received so far, from a JSON body or a stream. */
  get messages(): RpcMessage[] {
    if (this.headers["content-type"]?.includes("text/event-stream")) {
      return this.text
        .split("\n\n")
        .slice(0, -1)
        .map((event) => /^data: ?(.+)$/m.exec(event)?.[1])
        .filter((data) => data !== undefined)
        .map((data) => JSON.parse(data) as RpcMessage);
    }
    if (this.state !== "ended" || !this.text) return [];
    return [JSON.parse(this.text) as RpcMessage];
  }

  /**
   * The first message that fits, received already or still to come. Rejects if
   * the exchange is over without one.
   */
  async message(fits: (message: RpcMessage) => boolean): Promise<RpcMessage> {
    const found = await this.until(() => this.messages.find(fits));
    if (found) return found;
    throw new Error(
      `the message did not come (${this.state}, HTTP ${this.status}): ${this.text}`,
    );
  }

  /** Waits for the status and the headers. */
  async head(): Promise<this> {
    await this.until(() => this.status || undefined);
    return this;
  }

  private wake(): void {
    for (const resume of this.waiting.splice(0)) resume();
  }

  /** What `read` finds, now or later; undefined if the exchange is over. */
  private async until<T>(read: () => T | undefined): Promise<T | undefined> {
    for (;;) {
      const value = read();
      if (value !== undefined || this.state !== "open") return value;
      await new Promise<void>((resolve) => this.waiting.push(resolve));
    }
  }

  /** The caller goes away: its socket is closed, and nothing is sent. */
  drop(): void {
    this.req.destroy();
  }
}

/** A JSON-RPC request of a caller. */
export interface RunningRequest {
  id: number;
  exchange: Exchange;
  /** The JSON-RPC answer, see `Exchange.message`. */
  answer: () => Promise<RpcMessage>;
}

/** One caller session at the gateway, opened with `gateway.connect()`. */
export class Caller {
  sessionId = "";
  /** The version `initialize` settled on, sent with every later request. */
  protocolVersion = "";
  private lastId = 0;

  constructor(private readonly gateway: Gateway) {}

  /** Any HTTP request with this session's headers. */
  http(method: string, { headers, ...rest }: RequestOptions = {}): Exchange {
    return this.gateway.http(method, {
      ...rest,
      headers: {
        "mcp-session-id": this.sessionId || undefined,
        "mcp-protocol-version": this.protocolVersion || undefined,
        ...headers,
      },
    });
  }

  /** Sends a request and returns at once. */
  start(method: string, params?: unknown): RunningRequest {
    const id = ++this.lastId;
    const body = { jsonrpc: "2.0", id, method, params };
    const exchange = this.http("POST", { body });
    return {
      id,
      exchange,
      answer: () => exchange.message((m) => m.id === id && !m.method),
    };
  }

  /** Sends a request and waits for its JSON-RPC answer. */
  request(method: string, params?: unknown): Promise<RpcMessage> {
    return this.start(method, params).answer();
  }

  /** `tools/call`, answered. `more` goes into the params next to the name. */
  call(name: string, args: unknown = {}, more: object = {}) {
    return this.request("tools/call", { name, arguments: args, ...more });
  }

  /** Sends a notification and waits until the gateway took it. */
  notify(method: string, params?: unknown): Promise<Exchange> {
    const body = { jsonrpc: "2.0", method, params };
    return this.http("POST", { body }).done;
  }

  cancel(requestId: number): Promise<Exchange> {
    const reason = "no longer needed";
    return this.notify("notifications/cancelled", { requestId, reason });
  }

  /** Opens the listening (GET) stream and waits for its status. */
  listen(): Promise<Exchange> {
    return this.http("GET").head();
  }

  /** Ends the session with a DELETE. */
  end(): Promise<Exchange> {
    return this.http("DELETE").done;
  }
}

type Config = Partial<Record<ConfigKey, string | number | boolean>>;

export class Gateway {
  /** What the audit table would hold, oldest first; written after the answer. */
  readonly auditRows = h.audit as ToolCallAuditEntry[];
  /** What the gateway events table would hold, oldest first. */
  readonly events = h.events as GatewayEventEntry[];
  /**
   * The stored settings, read again for every call, so a test sets them here.
   * What is not set has the production default, except that a call waits 5 s
   * and a failed connect is not tried again.
   */
  readonly config = h.config as Config;
  /** The stored tool server rows, by tool server name. */
  readonly serverRows: Record<string, ServerParameters>;
  private readonly storedSessions = h.sessions as Map<
    string,
    PersistedMcpSession
  >;
  private readonly exchanges: Exchange[] = [];

  constructor(
    readonly url: string,
    private readonly server: Server,
    private readonly toolServers: ToolServer[],
  ) {
    const rows = Object.values(h.rows as Record<string, ServerParameters>);
    this.serverRows = Object.fromEntries(rows.map((row) => [row.name, row]));
  }

  /** The gateway's own pool of tool server connections. */
  get pool(): McpServerPool {
    return McpServerPool.getInstance();
  }

  /** Any HTTP request, with an API key and the usual MCP headers. */
  http(method: string, options: RequestOptions = {}): Exchange {
    const headers = {
      "x-api-key": "wire-key-value",
      accept: "application/json, text/event-stream",
      ...(options.body === undefined
        ? {}
        : { "content-type": "application/json" }),
      ...options.headers,
    };
    const exchange = new Exchange(
      `${this.url}${options.path ?? "/mcp"}`,
      method,
      Object.fromEntries(
        Object.entries(headers).filter(([, value]) => value !== undefined),
      ),
      JSON.stringify(options.body),
    );
    this.exchanges.push(exchange);
    return exchange;
  }

  /** A caller that has said `initialize` and `notifications/initialized`. */
  async connect(protocolVersion = "2025-11-25"): Promise<Caller> {
    const caller = new Caller(this);
    const { exchange, answer } = caller.start("initialize", {
      protocolVersion,
      capabilities: {},
      clientInfo: { name: "wire-caller", version: "1.0.0" },
    });
    caller.protocolVersion = (await answer()).result.protocolVersion;
    caller.sessionId = exchange.headers["mcp-session-id"] as string;
    await caller.notify("notifications/initialized");
    return caller;
  }

  /**
   * What a restart does to callers: the gateway holds none of their sessions
   * any more, and the stored rows were written by another process.
   */
  async forgetCallers(): Promise<void> {
    if (!this.storedSessions.size) throw new Error("no caller was stored");
    for (const [id, row] of this.storedSessions) {
      await reapIdleSession(id);
      row.gateway_boot_id = randomUUID();
    }
  }

  /**
   * Closes every pooled connection the way the gateway closes one, without the
   * pool knowing, so the next request is given a closed one.
   */
  async closePooledConnections(): Promise<void> {
    for (const session of this.pool.getActiveSessionIds()) {
      const held = this.pool.getSessionConnections(session) ?? {};
      for (const connection of Object.values(held)) await connection.cleanup();
    }
  }

  /** Stops the gateway, then its tool servers. */
  async stop(): Promise<void> {
    for (const exchange of this.exchanges) exchange.drop();
    for (const id of this.storedSessions.keys()) await reapIdleSession(id);
    await metaMcpServerPool.cleanupAll();
    const closed = new Promise((resolve) => this.server.close(resolve));
    this.server.closeAllConnections();
    await closed;
    for (const toolServer of this.toolServers) await toolServer.stop();
  }
}

/** Starts a gateway whose one namespace mounts these tool servers. */
export async function startGateway(
  toolServers: ToolServer[],
): Promise<Gateway> {
  h.namespace = randomUUID();
  h.audit.length = 0;
  h.events.length = 0;
  h.sessions.clear();
  h.config = { MCP_TIMEOUT: 5_000, MCP_MAX_ATTEMPTS: 1 };
  const rows = toolServers.map((server) => ({
    uuid: randomUUID(),
    name: server.name,
    description: "",
    type: "STREAMABLE_HTTP" as const,
    url: server.url,
    headers: {},
    created_at: new Date().toISOString(),
    status: "active",
  }));
  h.rows = Object.fromEntries(rows.map((row) => [row.uuid, row]));
  h.tables.servers = rows.map(({ uuid, name }) => ({ uuid, name }));
  h.tables.mounts = rows.map(({ uuid }) => ({
    namespaceUuid: h.namespace,
    serverUuid: uuid,
  }));
  h.tables.namespaces = [{ uuid: h.namespace, toolPolicy: "allow_all" }];

  // Requests the gateway makes on its own clock would be counted as answers to
  // what a test did.
  vi.stubEnv("TOOLS_SWEEP_INTERVAL_SECONDS", "0");
  vi.stubEnv("MCP_TOOLS_LIST_RENOTIFY", "off");
  await McpServerPool.getInstance().cleanupAll();
  McpServerPool.resetInstanceForTests();
  // No spare connection is opened in the background, so every request a tool
  // server receives has one reason and can be counted.
  const pool = McpServerPool.getInstance() as unknown as {
    createIdleSessionAsync: () => void;
  };
  vi.spyOn(pool, "createIdleSessionAsync").mockReturnValue();

  const app = express();
  app.use("/metamcp", publicEndpointsRouter);
  const server = await new Promise<Server>((resolve) => {
    const listening = app.listen(0, "127.0.0.1", () => resolve(listening));
  });
  const { port } = server.address() as AddressInfo;
  return new Gateway(
    `http://127.0.0.1:${port}/metamcp/wire`,
    server,
    toolServers,
  );
}
