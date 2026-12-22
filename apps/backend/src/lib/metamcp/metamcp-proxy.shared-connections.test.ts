/**
 * Two client sessions over ONE tool-server connection
 * (MCP_SHARE_BACKEND_CONNECTIONS), end to end: real consumer `Client`s, the
 * real proxy, the real `McpServerPool`, and real SDK peers on the tool-server
 * side (see tool-call-harness.test-util.ts). Only the connect itself is
 * replaced, at `connectMetaMcpClient`, so each connect opens a new in-memory
 * session of the tool server.
 *
 * What it pins: everything that arrives on a shared connection reaches the
 * session it belongs to and no other (results, progress, cancels), what
 * belongs to no session reaches none (server requests, log messages), and one
 * session leaving, a connection that stops answering and a tool-server restart
 * are all invisible or announced, never an empty tool list.
 */
import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import {
  CallToolResultSchema,
  ElicitResultSchema,
  ErrorCode,
  ListToolsRequestSchema,
  ListToolsResultSchema,
  McpError,
  PingRequestSchema,
  ProgressNotificationSchema,
  ToolListChangedNotificationSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  type BackendCall,
  type BackendExtra,
  connectGateway,
  flush,
  makeBackend,
  OK,
  sendProgress,
  type TestBackend,
} from "./tool-call-harness.test-util";

const h = vi.hoisted(() => ({
  connect: vi.fn(),
  pool: undefined as unknown,
}));

vi.mock("@/utils/logger", () => ({
  default: { error: vi.fn(), warn: vi.fn(), info: vi.fn(), debug: vi.fn() },
}));
vi.mock("../../db", () => ({ db: {} }));
vi.mock("../../db/schema", () => ({}));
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
  configService: {
    getSessionLifetime: async () => null,
    getMcpResetTimeoutOnProgress: async () => true,
    getMcpTimeout: async () => 600_000,
    getMcpMaxTotalTimeout: async () => 600_000,
    getMcpToolCallReconnectWarmupTimeout: async () => 0,
  },
}));
vi.mock("./fetch-metamcp", () => {
  const routable = {
    "server-ninja": {
      uuid: "server-ninja",
      name: "ninja",
      description: "",
      type: "STREAMABLE_HTTP",
      url: "http://ninja:3000/mcp",
      created_at: "2026-12-21T00:00:00.000Z",
      status: "ACTIVE",
    },
  };
  return {
    // A fresh object per read, as the database gives.
    getMcpServers: vi.fn(async () => structuredClone(routable)),
    getNamespaceListingServers: vi.fn(async () => ({
      routable: structuredClone(routable),
      unsupported: {},
    })),
    getNamespaceServerStates: vi.fn(async () => []),
  };
});
vi.mock("./client", () => ({ connectMetaMcpClient: h.connect }));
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
vi.mock("./cold-connect-broker-fallback", () => ({
  resolveColdConnectBrokerFallback: () => undefined,
}));

import { McpServerPool } from "./mcp-server-pool";
import { createServer } from "./metamcp-proxy";
import { toolsSyncCache } from "./tools-sync-cache";

const PoolConstructor = McpServerPool as unknown as new () => McpServerPool;
const SERVER = "server-ninja";
const TOOL = "ninja__long_job";

type OnCall = (
  extra: BackendExtra,
  call: BackendCall,
) => ReturnType<Parameters<typeof makeBackend>[0]>;
interface Connection extends TestBackend {
  cleanup: ReturnType<typeof vi.fn>;
  drop: () => void;
}
interface Consumer {
  client: Client;
  listChanged: ReturnType<typeof vi.fn>;
  progress: number[];
  /** Requests or notifications this consumer has no handler for. */
  stray: ReturnType<typeof vi.fn>;
  /** The proxy instance's own cleanup, with its client still attached. */
  cleanup: () => Promise<void>;
  /** What the router does when the client ends its session. */
  endSession: () => Promise<void>;
}

/** Every connection the pool opened, in order. */
let connections: Connection[];
let onCall: OnCall;
/** False while the tool server is down: every connect fails. */
let serverUp: boolean;
let pool: McpServerPool;
const closers: Array<() => Promise<unknown>> = [];

async function openConnection(
  _params: unknown,
  onTransportDrop: (reason: "close" | "error") => void,
) {
  if (!serverUp) return undefined;
  const made = await makeBackend((extra, call) => onCall(extra, call));
  const cleanup = vi.fn(async () => {
    made.session.listChangedSubscribers.clear();
    await made.close();
  });
  made.session.cleanup = cleanup;
  connections.push({ ...made, cleanup, drop: () => onTransportDrop("close") });
  return made.session;
}

async function consumer(sessionId: string): Promise<Consumer> {
  let cleanup = async () => {};
  const made = await connectGateway(
    async (namespaceUuid, id) => {
      const instance = await createServer(namespaceUuid, id);
      cleanup = instance.cleanup;
      return instance;
    },
    { sessionId },
  );
  const listChanged = vi.fn();
  const progress: number[] = [];
  const stray = vi.fn();
  made.consumer.setNotificationHandler(ToolListChangedNotificationSchema, () =>
    listChanged(),
  );
  made.consumer.setNotificationHandler(ProgressNotificationSchema, (n) => {
    progress.push(n.params.progress);
  });
  made.consumer.fallbackNotificationHandler = async (n) => stray(n.method);
  made.consumer.fallbackRequestHandler = async (r) => {
    stray(r.method);
    return {};
  };
  closers.push(made.close);
  return {
    client: made.consumer,
    listChanged,
    progress,
    stray,
    cleanup: () => cleanup(),
    endSession: async () => {
      await made.close();
      await cleanup();
    },
  };
}

const list = async (c: Consumer, meta?: Record<string, unknown>) =>
  (
    await c.client.request(
      { method: "tools/list", params: meta ? { _meta: meta } : {} },
      ListToolsResultSchema,
      { timeout: 10_000_000 },
    )
  ).tools.map((t) => t.name);

const call = (
  c: Consumer,
  id: string,
  options: { token?: number; signal?: AbortSignal } = {},
) =>
  c.client.request(
    {
      method: "tools/call",
      params: {
        name: TOOL,
        arguments: { id },
        ...(options.token !== undefined
          ? { _meta: { progressToken: options.token } }
          : {}),
      },
    },
    CallToolResultSchema,
    { signal: options.signal, timeout: 10_000_000 },
  );

/** Tool calls that wait until the test finishes them, by their `id`. */
function heldCalls() {
  const held = new Map<
    string,
    { extra: BackendExtra; call: BackendCall; finish: () => void }
  >();
  onCall = (extra, made) =>
    new Promise((resolve) => {
      const id = String(made.args.id);
      held.set(id, {
        extra,
        call: made,
        finish: () => resolve({ content: [{ type: "text", text: id }] }),
      });
    });
  return (id: string) =>
    vi.waitFor(() => {
      const found = held.get(id);
      if (!found) throw new Error(`the tool server never got ${id}`);
      return found;
    });
}

/** Hold every tools/list the tool server answers on one connection. */
function holdListings(connection: Connection) {
  let finish = () => {};
  const gate = new Promise<void>((resolve) => (finish = resolve));
  let arrived = () => {};
  const reached = new Promise<void>((resolve) => (arrived = resolve));
  connection.server.setRequestHandler(ListToolsRequestSchema, async () => {
    arrived();
    await gate;
    return {
      tools: [{ name: "long_job", inputSchema: { type: "object" } }],
    };
  });
  return { reached, finish };
}

/** Two sessions that both listed, so both hold a connection. */
async function twoSessions() {
  const a = await consumer("session-a");
  expect(await list(a)).toEqual([TOOL]);
  const b = await consumer("session-b");
  expect(await list(b)).toEqual([TOOL]);
  return { a, b };
}

const held = (sessionId: string) =>
  pool.getSessionConnections(sessionId)?.[SERVER];

const ENV = [
  "MCP_SHARE_BACKEND_CONNECTIONS",
  "TOOLS_SWEEP_INTERVAL_SECONDS",
  "MCP_TOOLS_LIST_RENOTIFY",
] as const;
const savedEnv = Object.fromEntries(ENV.map((k) => [k, process.env[k]]));

beforeEach(() => {
  process.env.MCP_SHARE_BACKEND_CONNECTIONS = "true";
  process.env.TOOLS_SWEEP_INTERVAL_SECONDS = "0";
  // The re-notify watch is covered in metamcp-proxy.tools-list-renotify; here
  // a list_changed must come from the pool's own fan-out.
  process.env.MCP_TOOLS_LIST_RENOTIFY = "off";
  connections = [];
  serverUp = true;
  onCall = async () => OK;
  toolsSyncCache.clear();
  h.connect.mockReset();
  h.connect.mockImplementation(openConnection);
  pool = new PoolConstructor();
  h.pool = pool;
});

afterEach(async () => {
  vi.useRealTimers();
  for (const close of closers.splice(0)) await close().catch(() => undefined);
  await pool.cleanupAll();
  for (const key of ENV) {
    if (savedEnv[key] === undefined) delete process.env[key];
    else process.env[key] = savedEnv[key];
  }
});

describe("two sessions on one connection", () => {
  it("one session ending leaves the other's running call and connection alone", async () => {
    const waitFor = heldCalls();
    const { a, b } = await twoSessions();
    const shared = held("session-a");
    expect(held("session-b")).toBe(shared);
    // The one both use, and the spare.
    expect(connections).toHaveLength(2);

    const running = call(b, "b-call");
    const onServer = await waitFor("b-call");
    await a.endSession();
    await flush();

    expect(connections[0].cleanup).not.toHaveBeenCalled();
    expect(onServer.call.signal.aborted).toBe(false);
    onServer.finish();
    expect((await running).content).toEqual([{ type: "text", text: "b-call" }]);
    expect(await list(b)).toEqual([TOOL]);

    // The last session to leave gives the connection up, once.
    await b.endSession();
    expect(connections[0].cleanup).toHaveBeenCalledTimes(1);
    expect(connections[1].cleanup).not.toHaveBeenCalled();
  });

  it("a session that leaves during a tool lookup leaves no listener on the connection", async () => {
    const { a } = await twoSessions();
    const shared = held("session-a");
    expect(shared?.listChangedSubscribers.size).toBe(2);

    // This one never listed, so its call has to look the tool up first. It
    // leaves while the tool server is still answering that lookup.
    const leaver = await consumer("session-leaver");
    const release = holdListings(connections[0]);
    const lost = call(leaver, "lost").catch(() => undefined);
    await release.reached;
    expect(held("session-leaver")).toBe(shared);
    await leaver.endSession();
    release.finish();
    await lost;
    await flush();

    expect(shared?.listChangedSubscribers.size).toBe(2);
    expect(await list(a)).toEqual([TOOL]);
  });

  it("cleanup alone takes a session's listener off the connection", async () => {
    // An instance with no transport never closes, so cleanup is all it gets.
    const { a, b } = await twoSessions();
    const shared = held("session-a");
    expect(shared?.listChangedSubscribers.size).toBe(2);
    await b.cleanup();
    expect(shared?.listChangedSubscribers.size).toBe(1);
    expect(await list(a)).toEqual([TOOL]);
  });

  it("a call whose own session ended runs to its end without disturbing the other session", async () => {
    const waitFor = heldCalls();
    const { a, b } = await twoSessions();

    const orphan = call(a, "a-call").catch(() => "consumer gone");
    const onServer = await waitFor("a-call");
    await a.endSession();
    await flush();

    expect(await orphan).toBe("consumer gone");
    expect(onServer.call.signal.aborted).toBe(false);
    onServer.finish();
    expect(await list(b)).toEqual([TOOL]);
    expect(b.stray).not.toHaveBeenCalled();
  });

  it("results and progress go to the session that made the call, even under equal ids and tokens", async () => {
    const waitFor = heldCalls();
    const { a, b } = await twoSessions();

    // Both clients number their requests alike and use the same token.
    const fromA = call(a, "a-call", { token: 1 });
    const fromB = call(b, "b-call", { token: 1 });
    const onA = await waitFor("a-call");
    const onB = await waitFor("b-call");
    expect(connections[0].calls).toHaveLength(2);
    expect(onA.call.token).not.toBe(onB.call.token);

    await sendProgress(onB.extra, 20);
    await sendProgress(onA.extra, 10);
    await sendProgress(onB.extra, 21);
    await flush();
    onB.finish();
    onA.finish();

    expect((await fromA).content).toEqual([{ type: "text", text: "a-call" }]);
    expect((await fromB).content).toEqual([{ type: "text", text: "b-call" }]);
    expect(a.progress).toEqual([10]);
    expect(b.progress).toEqual([20, 21]);
  });

  it("progress reported for one session's listing never reaches the other's running call", async () => {
    const waitFor = heldCalls();
    const { a, b } = await twoSessions();
    connections[0].server.setRequestHandler(
      ListToolsRequestSchema,
      async (_request, extra) => {
        await sendProgress(extra, 99);
        return {
          tools: [{ name: "long_job", inputSchema: { type: "object" } }],
        };
      },
    );

    const running = call(b, "b-call", { token: 1 });
    const onServer = await waitFor("b-call");
    // The worst case: A's own token equals the id of B's running call.
    expect(await list(a, { progressToken: onServer.call.token })).toEqual([
      TOOL,
    ]);
    await flush();
    onServer.finish();
    await running;

    expect(b.progress).toEqual([]);
    expect(a.progress).toEqual([]);
  });

  it("a cancel stops the call it names and no other", async () => {
    const waitFor = heldCalls();
    const { a, b } = await twoSessions();
    const abort = new AbortController();

    const fromA = call(a, "a-call", { signal: abort.signal });
    const outcomeA = fromA.catch((error: unknown) => error);
    const fromB = call(b, "b-call");
    const onA = await waitFor("a-call");
    const onB = await waitFor("b-call");
    abort.abort("stop");
    await outcomeA;
    await vi.waitFor(() => expect(onA.call.signal.aborted).toBe(true));

    expect(onB.call.signal.aborted).toBe(false);
    onB.finish();
    expect((await fromB).content).toEqual([{ type: "text", text: "b-call" }]);
  });

  it("a tool server's own requests and log messages reach neither session", async () => {
    const refused = vi.fn();
    onCall = async (extra) => {
      await extra
        .sendRequest(
          {
            method: "elicitation/create",
            params: {
              message: "Who are you?",
              requestedSchema: { type: "object", properties: {} },
            },
          },
          ElicitResultSchema,
        )
        .catch(refused);
      // Straight onto the wire: the harness server declares no logging.
      await connections[0].server.transport?.send({
        jsonrpc: "2.0",
        method: "notifications/message",
        params: { level: "info", data: "for whoever called" },
      });
      return OK;
    };
    const { a, b } = await twoSessions();

    expect(await call(a, "a-call")).toMatchObject(OK);
    await flush();

    expect(refused).toHaveBeenCalledTimes(1);
    expect(refused.mock.calls[0][0]).toMatchObject({
      code: ErrorCode.MethodNotFound,
    });
    expect(a.stray).not.toHaveBeenCalled();
    expect(b.stray).not.toHaveBeenCalled();
  });
});

describe("a shared connection that goes bad", () => {
  /** The connection stays open and answers nothing from here on. */
  const freeze = (connection: Connection) => {
    const never = () => new Promise<never>(() => {});
    connection.server.setRequestHandler(PingRequestSchema, never);
    connection.server.setRequestHandler(ListToolsRequestSchema, never);
  };

  it("a frozen one is lent to nobody after one missed check and closed after two, and only its sessions are told", async () => {
    vi.useFakeTimers();
    pool = new PoolConstructor();
    h.pool = pool;
    const { a, b } = await twoSessions();
    freeze(connections[0]);

    // First check: asked twice, silent. The holders keep it; a new session
    // does not get it.
    await vi.advanceTimersByTimeAsync(71_000);
    expect(connections[0].cleanup).not.toHaveBeenCalled();
    const c = await consumer("session-c");
    expect(await list(c)).toEqual([TOOL]);
    expect(held("session-c")).not.toBe(held("session-a"));

    // Second check: only the frozen one is closed. The third session keeps
    // its working connection, and the other two are lent it.
    const working = held("session-c");
    await vi.advanceTimersByTimeAsync(60_000);
    expect(connections[0].cleanup).toHaveBeenCalledTimes(1);
    for (const each of [a, b]) {
      expect(each.listChanged).toHaveBeenCalledTimes(1);
      expect(await list(each)).toEqual([TOOL]);
    }
    expect(c.listChanged).not.toHaveBeenCalled();
    expect(await list(c)).toEqual([TOOL]);
    for (const session of ["session-a", "session-b", "session-c"]) {
      expect(held(session)).toBe(working);
    }
  });

  it("a one-server endpoint answers a retryable error, never an empty list, when no replacement connects", async () => {
    vi.useFakeTimers();
    pool = new PoolConstructor();
    h.pool = pool;
    const { a, b } = await twoSessions();
    freeze(connections[0]);
    serverUp = false;

    const answers = [a, b].map((each) =>
      list(each).then(
        (tools) => tools,
        (error: unknown) => error,
      ),
    );
    await vi.advanceTimersByTimeAsync(130_000);

    for (const answer of await Promise.all(answers)) {
      expect(answer).toBeInstanceOf(McpError);
      expect((answer as McpError).code).toBe(ErrorCode.InternalError);
      expect((answer as McpError).data).toEqual({
        code: "backend_unavailable",
        servers: ["ninja"],
        retryable: true,
      });
    }
  });

  it("a tool-server restart tells both sessions once, and both list and share again", async () => {
    const { a, b } = await twoSessions();
    const before = held("session-a");

    connections[0].drop();
    await flush();
    expect(a.listChanged).toHaveBeenCalledTimes(1);
    expect(b.listChanged).toHaveBeenCalledTimes(1);

    expect(await list(a)).toEqual([TOOL]);
    expect(await list(b)).toEqual([TOOL]);
    expect(held("session-a")).not.toBe(before);
    expect(held("session-b")).toBe(held("session-a"));
    // One replacement and one spare, for both.
    await flush();
    expect(connections).toHaveLength(4);
    expect(connections[0].cleanup).toHaveBeenCalledTimes(1);
  });
});
