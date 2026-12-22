/**
 * Sessions on the Inspector's namespace routes (`/mcp-proxy/metamcp/:uuid`)
 * belong to the signed-in user who opened them.
 *
 *  - The opener's later requests are served.
 *  - A session ends with its DELETE, or once it has had no open response for
 *    SESSION_GRACE_MS: a closed tab may never send the DELETE, but a dropped
 *    event stream alone must not end a session its client is still using.
 *  - Any other request naming the session (another user, or no user) gets the
 *    answer a session id that was never issued gets on that route, and reaches
 *    nothing. DELETE keeps its existing answers: 200 for any id, cleaning up
 *    only the opener's session, and 400 without an id.
 *  - Cleanup forgets the session first and runs every phase even when an
 *    earlier one fails; the opener's DELETE then answers 500, as it did
 *    before every phase was attempted.
 *  - An open with no signed-in user issues no session id and closes what it
 *    created without connecting the namespace server.
 *
 * Driven over a real socket through the real router, real SDK transports, a
 * real SDK `Server` and the real session registry; only the namespace server
 * factory, the connection pool and the database are faked (the harness of
 * metamcp.session-close.test.ts). The signed-in user is chosen per request by
 * an `x-test-user` header; no header means no user.
 */
import type { Server as HttpServer } from "node:http";
import { inspect } from "node:util";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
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

vi.mock("@/utils/logger", () => ({
  default: { error: vi.fn(), warn: vi.fn(), info: vi.fn(), debug: vi.fn() },
}));
vi.mock("@/db", () => ({ db: {}, pool: { on: vi.fn() } }));
vi.mock("@/db/audit-db", () => ({ auditDb: {}, auditPool: { on: vi.fn() } }));

const { created, behaviour, FAILURE_DETAIL } = vi.hoisted(() => ({
  /** Each namespace server the route creates, in order. */
  created: [] as {
    cleanup: ReturnType<typeof vi.fn>;
    toolListings: number;
    /** How many times the route connected it to a transport. */
    connects: number;
  }[],
  /** Failures the next created server's cleanup phases produce. */
  behaviour: {
    failTransportClose: false,
    failServerCleanup: false,
    /** When set, the server cleanup waits for it. */
    cleanupGate: undefined as Promise<void> | undefined,
  },
  /** Text a failing phase's error carries, which no log line may repeat. */
  FAILURE_DETAIL: "at https://vendor.example.test/mcp for session",
}));

vi.mock("../../lib/metamcp/index", () => ({
  createServer: vi.fn(async (_namespaceUuid: string, sessionId: string) => {
    const record = {
      cleanup: vi.fn(async () => {
        if (behaviour.cleanupGate) await behaviour.cleanupGate;
        if (behaviour.failServerCleanup) {
          throw new Error(
            `server cleanup failed ${FAILURE_DETAIL} ${sessionId}`,
          );
        }
      }),
      toolListings: 0,
      connects: 0,
    };
    const real = new Server(
      { name: "session-owner-namespace", version: "0.0.0" },
      { capabilities: { tools: {} } },
    );
    // Counts what reached the namespace server, so a refused request can be
    // shown to have reached nothing.
    real.setRequestHandler(ListToolsRequestSchema, async () => {
      record.toolListings += 1;
      return { tools: [] };
    });
    const failClose = behaviour.failTransportClose;
    const server = {
      connect: async (transport: Transport) => {
        record.connects += 1;
        if (failClose) {
          const close = transport.close.bind(transport);
          transport.close = async () => {
            await close();
            throw new Error(
              `transport close failed ${FAILURE_DETAIL} ${sessionId}`,
            );
          };
        }
        await real.connect(transport);
      },
    };
    created.push(record);
    return { server, cleanup: record.cleanup };
  }),
}));
vi.mock("../../lib/metamcp/mcp-server-pool", () => ({
  mcpServerPool: { cleanupSession: vi.fn().mockResolvedValue(undefined) },
}));

import logger from "@/utils/logger";

import { createServer } from "../../lib/metamcp/index";
import {
  bindInspectorSession,
  closeInspectorSessionsForServer,
  forgetInspectorSession,
  inspectorSessionBelongsToCaller,
} from "../../lib/metamcp/inspector-sessions";
import { mcpServerPool } from "../../lib/metamcp/mcp-server-pool";
import metamcpRouter, { SESSION_GRACE_MS } from "./metamcp";

const PROTOCOL_VERSION = "2025-06-18";
const NAMESPACE_UUID = "dddddddd-4444-4444-8444-dddddddddddd";
const BASE = `/mcp-proxy/metamcp/${NAMESPACE_UUID}`;
const USER_A = "user-a";
const USER_B = "user-b";
const NEVER_ISSUED = "00000000-0000-4000-8000-000000000000";

let httpServer: HttpServer;
let baseUrl = "";
let rpcId = 0;

const rpc = (method: string, params: Record<string, unknown> = {}) =>
  JSON.stringify({ jsonrpc: "2.0", id: (rpcId += 1), method, params });

const userHeader = (user: string | null): Record<string, string> =>
  user ? { "x-test-user": user } : {};

function send(
  method: "GET" | "POST" | "DELETE",
  user: string | null,
  sessionId?: string,
  body?: string,
  signal?: AbortSignal,
): Promise<Response> {
  return fetch(`${baseUrl}${BASE}/mcp`, {
    method,
    headers: {
      "content-type": "application/json",
      accept:
        method === "GET"
          ? "text/event-stream"
          : "application/json, text/event-stream",
      ...userHeader(user),
      ...(sessionId
        ? {
            "mcp-session-id": sessionId,
            "mcp-protocol-version": PROTOCOL_VERSION,
          }
        : {}),
    },
    body,
    signal,
  });
}

/** Status, content type and body, with the request's own echoed id masked. */
async function answerOf(response: Response, sessionId: string) {
  return {
    status: response.status,
    type: response.headers.get("content-type"),
    body: (await response.text()).replaceAll(sessionId, "<id>"),
  };
}

const listTools = (user: string | null, sessionId: string) =>
  send("POST", user, sessionId, rpc("tools/list"));

/** GET on a session. A served stream stays open, so it is cut here. */
async function getStream(user: string | null, sessionId: string) {
  const controller = new AbortController();
  const response = await send(
    "GET",
    user,
    sessionId,
    undefined,
    controller.signal,
  );
  const answer =
    response.status === 200
      ? { status: 200, type: response.headers.get("content-type"), body: "" }
      : await answerOf(response, sessionId);
  controller.abort();
  return answer;
}

const initializeBody = () =>
  rpc("initialize", {
    protocolVersion: PROTOCOL_VERSION,
    capabilities: {},
    clientInfo: { name: "inspector", version: "0.0.0" },
  });

async function initialize(user: string): Promise<string> {
  const response = await send("POST", user, undefined, initializeBody());
  expect(response.status).toBe(200);
  await response.text();
  const sessionId = response.headers.get("mcp-session-id") ?? "";
  expect(sessionId).not.toBe("");
  return sessionId;
}

/** An accepted event stream, left open until the returned function is called. */
async function openStream(user: string, sessionId: string) {
  const controller = new AbortController();
  const response = await send(
    "GET",
    user,
    sessionId,
    undefined,
    controller.signal,
  );
  expect(response.status).toBe(200);
  return () => controller.abort();
}

/** Let a close or cleanup queued behind a finished response run. */
const settle = () => new Promise((resolve) => setTimeout(resolve, 50));

beforeAll(async () => {
  const app = express();
  // The parent router's admin-session gate, reduced to the user it leaves.
  app.use((req, _res, next) => {
    const id = req.headers["x-test-user"];
    if (typeof id === "string") {
      Object.assign(req, {
        user: { id, role: "admin", email: `${id}@example.test` },
      });
    }
    next();
  });
  app.use("/mcp-proxy/metamcp", metamcpRouter);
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
  created.length = 0;
  behaviour.failTransportClose = false;
  behaviour.failServerCleanup = false;
  behaviour.cleanupGate = undefined;
  vi.mocked(createServer).mockClear();
  vi.mocked(mcpServerPool.cleanupSession).mockClear();
});

describe("namespace Streamable HTTP session: who it answers", () => {
  it("serves the opener's later POST and GET requests", async () => {
    const sessionId = await initialize(USER_A);

    const listed = await listTools(USER_A, sessionId);
    expect(listed.status).toBe(200);
    await listed.text();
    expect(created[0].toolListings).toBe(1);
    expect((await getStream(USER_A, sessionId)).status).toBe(200);
  });

  it("answers another user's POST like a never-issued id and reaches nothing", async () => {
    const sessionId = await initialize(USER_A);

    const foreign = await answerOf(
      await listTools(USER_B, sessionId),
      sessionId,
    );
    const unknown = await answerOf(
      await listTools(USER_B, NEVER_ISSUED),
      NEVER_ISSUED,
    );

    expect(foreign.status).toBe(404);
    expect(foreign).toEqual(unknown);
    expect(created[0].toolListings).toBe(0);
  });

  it("answers an unknown id's POST with a fixed body that does not echo the header", async () => {
    // Fork issue #301: the body used to be "Transport not found for
    // sessionId " + the header, sent with no content type, which reflects
    // request text into the response.
    const posted = await listTools(USER_A, "<script>alert(1)</script>");

    expect(posted.status).toBe(404);
    expect(await posted.text()).toBe("Session not found");
  });

  it("answers another user's GET like a never-issued id", async () => {
    const sessionId = await initialize(USER_A);

    const foreign = await getStream(USER_B, sessionId);

    expect(foreign.status).toBe(404);
    expect(foreign).toEqual(await getStream(USER_B, NEVER_ISSUED));
  });

  it("answers another user's DELETE with 200 like a never-issued id, cleans up nothing, and the session keeps working", async () => {
    const sessionId = await initialize(USER_A);

    const foreign = await answerOf(
      await send("DELETE", USER_B, sessionId),
      sessionId,
    );
    const unknown = await answerOf(
      await send("DELETE", USER_B, NEVER_ISSUED),
      NEVER_ISSUED,
    );
    expect(foreign.status).toBe(200);
    expect(foreign).toEqual(unknown);
    await settle();
    expect(created[0].cleanup).not.toHaveBeenCalled();
    expect(mcpServerPool.cleanupSession).not.toHaveBeenCalledWith(sessionId);

    const listed = await listTools(USER_A, sessionId);
    expect(listed.status).toBe(200);
    await listed.text();
  });

  it("leaves the opener's single-server Inspector session registered and closable with its row", async () => {
    // The registry is shared by both routers. An id absent from this router's
    // transport map is unknown here even when this user owns it elsewhere.
    const sessionId = "11111111-1111-4111-8111-111111111111";
    const serverUuid = "22222222-2222-4222-8222-222222222222";
    const opener = { user: { id: USER_A } } as never;
    const close = vi.fn();
    expect(bindInspectorSession(sessionId, opener, close, serverUuid)).toBe(
      true,
    );

    try {
      const deleted = await send("DELETE", USER_A, sessionId);

      expect(deleted.status).toBe(200);
      await deleted.text();
      expect(inspectorSessionBelongsToCaller(sessionId, opener)).toBe(true);
      expect(mcpServerPool.cleanupSession).not.toHaveBeenCalled();
      expect(close).not.toHaveBeenCalled();
      expect(await closeInspectorSessionsForServer(serverUuid)).toBe(1);
      expect(close).toHaveBeenCalledTimes(1);
    } finally {
      forgetInspectorSession(sessionId);
    }
  });

  it("the opener's DELETE releases the session", async () => {
    const sessionId = await initialize(USER_A);

    const deleted = await send("DELETE", USER_A, sessionId);

    expect(deleted.status).toBe(200);
    expect(created[0].cleanup).toHaveBeenCalledTimes(1);
    expect(mcpServerPool.cleanupSession).toHaveBeenCalledWith(sessionId);
    expect(
      inspectorSessionBelongsToCaller(sessionId, {
        user: { id: USER_A },
      } as never),
    ).toBe(false);
    const after = await listTools(USER_A, sessionId);
    expect(after.status).toBe(404);
    await after.text();
  });

  it("keeps the 400 for a DELETE without a session id", async () => {
    const response = await send("DELETE", USER_A);

    expect(response.status).toBe(400);
    expect(await response.text()).toBe("Missing sessionId");
  });

  it("answers a request with no signed-in user like a never-issued id", async () => {
    const sessionId = await initialize(USER_A);

    const posted = await answerOf(await listTools(null, sessionId), sessionId);
    expect(posted.status).toBe(404);
    expect(posted).toEqual(
      await answerOf(await listTools(null, NEVER_ISSUED), NEVER_ISSUED),
    );
    const got = await getStream(null, sessionId);
    expect(got.status).toBe(404);
    expect(got).toEqual(await getStream(null, NEVER_ISSUED));
    const deleted = await answerOf(
      await send("DELETE", null, sessionId),
      sessionId,
    );
    expect(deleted).toEqual(
      await answerOf(await send("DELETE", null, NEVER_ISSUED), NEVER_ISSUED),
    );
    await settle();
    expect(created[0].cleanup).not.toHaveBeenCalled();
    expect(created[0].toolListings).toBe(0);

    const listed = await listTools(USER_A, sessionId);
    expect(listed.status).toBe(200);
    await listed.text();
  });

  it("keeps two users' sessions apart", async () => {
    const sessionA = await initialize(USER_A);
    const sessionB = await initialize(USER_B);

    for (const [user, sessionId, status] of [
      [USER_A, sessionA, 200],
      [USER_B, sessionB, 200],
      [USER_A, sessionB, 404],
      [USER_B, sessionA, 404],
    ] as const) {
      const response = await listTools(user, sessionId);
      expect(response.status).toBe(status);
      await response.text();
    }
  });
});

describe("namespace session: when its client goes quiet", () => {
  // Only timeouts are faked, and they also follow the real clock, so sockets
  // and `settle` work as usual while a test can jump past the grace.
  beforeEach(() => {
    vi.useFakeTimers({
      toFake: ["setTimeout", "clearTimeout"],
      shouldAdvanceTime: true,
    });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  /** The Inspector's own SDK client, counting the event streams it was given. */
  async function connectSdkClient() {
    const seen = { streams: 0 };
    const transport = new StreamableHTTPClientTransport(
      new URL(`${baseUrl}${BASE}/mcp`),
      {
        requestInit: { headers: userHeader(USER_A) },
        fetch: async (url, init) => {
          const response = await fetch(url, init);
          if (init?.method === "GET" && response.status === 200) {
            seen.streams += 1;
          }
          return response;
        },
      },
    );
    const client = new Client({ name: "inspector", version: "0.0.0" });
    await client.connect(transport);
    await vi.waitFor(() => expect(seen.streams).toBe(1));
    return { client, seen };
  }

  it("keeps the session through the grace after its stream closes, then releases it", async () => {
    const sessionId = await initialize(USER_A);
    const close = await openStream(USER_A, sessionId);
    await vi.advanceTimersByTimeAsync(SESSION_GRACE_MS * 2);
    expect(created[0].cleanup).not.toHaveBeenCalled();

    close();
    await settle();
    const listed = await listTools(USER_A, sessionId);
    expect(listed.status).toBe(200);
    await listed.text();
    await settle();

    await vi.advanceTimersByTimeAsync(SESSION_GRACE_MS);
    await vi.waitFor(() =>
      expect(mcpServerPool.cleanupSession).toHaveBeenCalledWith(sessionId),
    );
    expect(created[0].cleanup).toHaveBeenCalledTimes(1);
    expect(
      inspectorSessionBelongsToCaller(sessionId, {
        user: { id: USER_A },
      } as never),
    ).toBe(false);
    const after = await listTools(USER_A, sessionId);
    expect(after.status).toBe(404);
    await after.text();
  });

  it("an SDK client whose connection drops reopens its stream on the same session", async () => {
    const { client, seen } = await connectSdkClient();

    httpServer.closeAllConnections();

    await vi.waitFor(() => expect(seen.streams).toBe(2), { timeout: 5000 });
    await client.listTools();
    expect(createServer).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(SESSION_GRACE_MS * 2);
    expect(created[0].cleanup).not.toHaveBeenCalled();
    await client.close();
  });

  it("releases the session of an SDK client that closes without ending it", async () => {
    // What the Inspector page does when its tab closes before the DELETE is
    // sent: the SDK client opens the stream by itself after initialize.
    const { client } = await connectSdkClient();
    await client.listTools();
    expect(created[0].cleanup).not.toHaveBeenCalled();

    await client.close();
    await settle();
    await vi.advanceTimersByTimeAsync(SESSION_GRACE_MS);

    await vi.waitFor(() => expect(created[0].cleanup).toHaveBeenCalledTimes(1));
  });

  it("releases a session whose client never came back after initialize", async () => {
    await initialize(USER_A);
    await settle();
    expect(created[0].cleanup).not.toHaveBeenCalled();

    await vi.advanceTimersByTimeAsync(SESSION_GRACE_MS);

    await vi.waitFor(() => expect(created[0].cleanup).toHaveBeenCalledTimes(1));
  });

  it("releases a session whose client left while it was being created", async () => {
    const build = vi.mocked(createServer).getMockImplementation()!;
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    vi.mocked(createServer).mockImplementationOnce(async (...args) => {
      await gate;
      return build(...args);
    });
    const controller = new AbortController();
    const opening = send(
      "POST",
      USER_A,
      undefined,
      initializeBody(),
      controller.signal,
    );
    await vi.waitFor(() => expect(createServer).toHaveBeenCalledTimes(1));
    controller.abort();
    await expect(opening).rejects.toThrow();
    await settle();
    release();
    await vi.waitFor(() => expect(created).toHaveLength(1));
    await settle();

    await vi.advanceTimersByTimeAsync(SESSION_GRACE_MS);

    await vi.waitFor(() => expect(created[0].cleanup).toHaveBeenCalledTimes(1));
  });

  it("a refused second stream ends nothing", async () => {
    const sessionId = await initialize(USER_A);
    const close = await openStream(USER_A, sessionId);
    try {
      expect((await getStream(USER_A, sessionId)).status).toBe(409);
      await settle();
      await vi.advanceTimersByTimeAsync(SESSION_GRACE_MS * 2);
      expect(created[0].cleanup).not.toHaveBeenCalled();
      const listed = await listTools(USER_A, sessionId);
      expect(listed.status).toBe(200);
      await listed.text();
    } finally {
      close();
    }
  });

  it("a DELETE with the stream open cleans up once", async () => {
    const sessionId = await initialize(USER_A);
    const close = await openStream(USER_A, sessionId);
    try {
      const deleted = await send("DELETE", USER_A, sessionId);
      expect(deleted.status).toBe(200);
      await deleted.text();
      await settle();
      expect(created[0].cleanup).toHaveBeenCalledTimes(1);
      expect(mcpServerPool.cleanupSession).toHaveBeenCalledTimes(1);
    } finally {
      close();
    }
  });
});

describe("namespace session cleanup", () => {
  it("forgets the session and stops routing to it before its cleanup finishes", async () => {
    const sessionId = await initialize(USER_A);
    let release: () => void = () => {};
    behaviour.cleanupGate = new Promise<void>((resolve) => {
      release = resolve;
    });

    const deleting = send("DELETE", USER_A, sessionId);
    await vi.waitFor(() => expect(created[0].cleanup).toHaveBeenCalled());

    expect(
      inspectorSessionBelongsToCaller(sessionId, {
        user: { id: USER_A },
      } as never),
    ).toBe(false);
    const listed = await listTools(USER_A, sessionId);
    expect(listed.status).toBe(404);
    await listed.text();

    release();
    expect((await deleting).status).toBe(200);
  });

  it.each([
    ["closing the transport", "failTransportClose"],
    ["cleaning up the server", "failServerCleanup"],
  ] as const)(
    "forgets the session and runs the remaining phases when %s fails",
    async (_label, failure) => {
      behaviour[failure] = true;
      const sessionId = await initialize(USER_A);

      const deleted = await send("DELETE", USER_A, sessionId);
      await deleted.text();

      expect(created[0].cleanup).toHaveBeenCalledTimes(1);
      expect(mcpServerPool.cleanupSession).toHaveBeenCalledWith(sessionId);
      expect(
        inspectorSessionBelongsToCaller(sessionId, {
          user: { id: USER_A },
        } as never),
      ).toBe(false);
      const after = await listTools(USER_A, sessionId);
      expect(after.status).toBe(404);
      await after.text();
    },
  );
});

describe("the opener's DELETE when a cleanup phase fails", () => {
  it.each([
    ["closing the transport", "failTransportClose"],
    ["cleaning up the server", "failServerCleanup"],
    ["releasing the pooled connections", "failPool"],
  ] as const)(
    "answers 500 after every phase ran when %s fails",
    async (_label, failure) => {
      if (failure === "failPool") {
        vi.mocked(mcpServerPool.cleanupSession).mockRejectedValueOnce(
          new Error(`pool cleanup failed ${FAILURE_DETAIL}`),
        );
      } else {
        behaviour[failure] = true;
      }
      const sessionId = await initialize(USER_A);

      const deleted = await send("DELETE", USER_A, sessionId);

      expect(deleted.status).toBe(500);
      expect(await deleted.json()).toEqual({
        error: "internal_server_error",
        message:
          "MCP proxy request failed. Check the gateway logs for details.",
      });
      expect(created[0].cleanup).toHaveBeenCalledTimes(1);
      expect(mcpServerPool.cleanupSession).toHaveBeenCalledWith(sessionId);
      expect(
        inspectorSessionBelongsToCaller(sessionId, {
          user: { id: USER_A },
        } as never),
      ).toBe(false);
      const after = await listTools(USER_A, sessionId);
      expect(after.status).toBe(404);
      await after.text();
    },
  );

  it("another user's and an unknown id's DELETE still answer 200 and clean up nothing", async () => {
    behaviour.failTransportClose = true;
    behaviour.failServerCleanup = true;
    const sessionId = await initialize(USER_A);

    const foreign = await answerOf(
      await send("DELETE", USER_B, sessionId),
      sessionId,
    );
    const unknown = await answerOf(
      await send("DELETE", USER_A, NEVER_ISSUED),
      NEVER_ISSUED,
    );

    expect(foreign.status).toBe(200);
    expect(foreign).toEqual(unknown);
    expect(created[0].cleanup).not.toHaveBeenCalled();
    expect(mcpServerPool.cleanupSession).not.toHaveBeenCalled();
  });

  it.each([
    ["closing the transport", "failTransportClose"],
    ["cleaning up the server", "failServerCleanup"],
  ] as const)(
    "logs a failure in %s by a fixed label, without its error text, url or session id",
    async (_label, failure) => {
      behaviour[failure] = true;
      const sessionId = await initialize(USER_A);
      const errorsBefore = vi.mocked(logger.error).mock.calls.length;

      const deleted = await send("DELETE", USER_A, sessionId);
      await deleted.text();

      const phaseLogs = vi
        .mocked(logger.error)
        .mock.calls.slice(errorsBefore)
        .filter(([label]) =>
          String(label).includes("of a namespace Inspector session failed"),
        );
      expect(phaseLogs).toHaveLength(1);
      const rendered = phaseLogs
        .flat()
        .map((part) => (typeof part === "string" ? part : inspect(part)))
        .join(" ");
      expect(rendered).not.toContain("failed at");
      expect(rendered).not.toContain("vendor.example.test");
      expect(rendered).not.toContain(sessionId);
    },
  );
});

describe("a namespace open with no signed-in user", () => {
  /** The session id the route created its namespace server for. */
  const createdFor = () => vi.mocked(createServer).mock.calls[0][1];

  it("POST issues no session id, closes what it created and does not connect the server", async () => {
    const response = await send("POST", null, undefined, initializeBody());

    expect(response.headers.get("mcp-session-id")).toBeNull();
    expect(response.status).toBe(404);
    await response.text();
    expect(created).toHaveLength(1);
    expect(created[0].connects).toBe(0);
    expect(created[0].cleanup).toHaveBeenCalledTimes(1);
    expect(mcpServerPool.cleanupSession).toHaveBeenCalledWith(createdFor());
    expect(
      inspectorSessionBelongsToCaller(createdFor(), {
        user: { id: USER_A },
      } as never),
    ).toBe(false);
  });
});
