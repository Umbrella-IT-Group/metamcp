/**
 * Two people's Graph tokens on ONE connection to an m365-injected server
 * (MCP_SHARE_BACKEND_CONNECTIONS), through the real pool.
 *
 * `client-m365-backend-requests.test.ts` pins the replies a pooled connection
 * sends, and `mcp-server-pool-verified-caller.test.ts` the caller headers on a
 * shared one. This is the join of the two: with sharing on, one connection
 * carries several people's calls at the same moment as a matter of course,
 * next to traffic that belongs to nobody (the pool's own health ping, a
 * listing, a standing stream that closed and is opened again). Every tool call
 * carries its own caller's token, or none for a caller who has none, and
 * everything else carries none.
 *
 * Real: McpServerPool, createMetaMcpClient, the injected and guarded fetch,
 * the SDK client and transport, and a Streamable-HTTP backend on 127.0.0.1.
 * Only the mint service is a stub.
 */
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import { createServer } from "node:http";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { getAccessToken } = vi.hoisted(() => ({
  getAccessToken: vi.fn<(userId: string) => Promise<string>>(),
}));

vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));
vi.mock("../config.service", () => ({
  configService: {
    getSessionLifetime: vi.fn().mockResolvedValue(null),
    getMcpMaxAttempts: vi.fn().mockResolvedValue(1),
  },
}));
vi.mock("../../db/repositories/index", () => ({ mcpServersRepository: {} }));
vi.mock("../../db/repositories/mcp-servers.repo", () => ({
  mcpServersRepository: {},
}));
vi.mock("../../db/repositories/oauth-sessions.repo", () => ({
  oauthSessionsRepository: {},
}));
vi.mock("../m365/mint-service", () => ({
  m365MintService: { getAccessToken },
}));

import { CallToolResultSchema } from "@modelcontextprotocol/sdk/types.js";
import type { ServerParameters } from "@repo/zod-types";

import { runWithM365UserContext } from "../m365/request-context";
import type { ConnectedClient } from "./client";
import { McpServerPool } from "./mcp-server-pool";

const PoolConstructor = McpServerPool as unknown as new () => McpServerPool;
const SERVER_UUID = "33333333-3333-4333-8333-333333333333";

interface Seen {
  /** The JSON-RPC method, or the HTTP method when there is no body. */
  kind: string;
  /** The `tag` argument of a tools/call. */
  tag?: string;
  session: string | null;
  authorization: string | null;
  userId: string | null;
}

/** A Streamable-HTTP backend that records who each request says it is from. */
function createBackend() {
  const seen: Seen[] = [];
  const held = new Map<string, () => void>();
  let sessions = 0;
  const streams = new Map<string | null, ServerResponse>();

  const json = (
    res: ServerResponse,
    id: unknown,
    result: unknown,
    headers: Record<string, string> = {},
  ) => {
    res.writeHead(200, { "content-type": "application/json", ...headers });
    res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
  };

  const handle = async (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    const text = Buffer.concat(chunks).toString("utf8");
    const message = text
      ? (JSON.parse(text) as {
          id?: number;
          method: string;
          params?: { arguments?: { tag?: string }; protocolVersion?: string };
        })
      : undefined;
    const kind = message?.method ?? String(req.method);
    const tag = message?.params?.arguments?.tag;
    const header = (name: string) =>
      (req.headers[name] as string | undefined) ?? null;
    seen.push({
      kind,
      ...(tag ? { tag } : {}),
      session: header("mcp-session-id"),
      authorization: header("authorization"),
      userId: header("x-umbrella-user-id"),
    });

    if (req.method === "GET") {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.flushHeaders();
      streams.set(header("mcp-session-id"), res);
      return;
    }
    if (kind === "initialize") {
      sessions += 1;
      json(
        res,
        message?.id,
        {
          protocolVersion: message?.params?.protocolVersion,
          capabilities: { tools: {} },
          serverInfo: { name: "m365", version: "1.0.0" },
        },
        { "mcp-session-id": `backend-session-${sessions}` },
      );
      return;
    }
    if (message?.id === undefined) {
      res.writeHead(202).end();
      return;
    }
    if (kind === "tools/list") {
      json(res, message.id, {
        tools: [{ name: "read_mail", inputSchema: { type: "object" } }],
      });
      return;
    }
    if (kind === "tools/call" && tag) {
      // Held until the test lets it finish, so the calls overlap.
      await new Promise<void>((resolve) => held.set(tag, resolve));
      json(res, message.id, { content: [{ type: "text", text: tag }] });
      return;
    }
    json(res, message.id, {});
  };

  const server: Server = createServer((req, res) => {
    handle(req, res).catch(() => res.destroy());
  });

  return {
    seen,
    of: (kind: string) => seen.filter((r) => r.kind === kind),
    held,
    finishAll: () => {
      for (const finish of held.values()) finish();
      held.clear();
    },
    /** The standing streams one session has opened so far. */
    streams: (session: string | null) =>
      seen.filter((r) => r.kind === "GET" && r.session === session).length,
    endStream: (session: string | null) => streams.get(session)?.end(),
    listen: () =>
      new Promise<string>((resolve) => {
        server.listen(0, "127.0.0.1", () => {
          const address = server.address();
          if (!address || typeof address === "string") {
            throw new Error("backend has no port");
          }
          resolve(`http://127.0.0.1:${address.port}/mcp`);
        });
      }),
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}

const ENV = {
  M365_INJECTED_SERVER_NAMES: "m365",
  MCP_SHARE_BACKEND_CONNECTIONS: "true",
  MCP_ACTIVE_HEALTH_CHECK: undefined,
  TOOLS_SWEEP_INTERVAL_SECONDS: "0",
  VERIFIED_CALLER_SERVER_NAMES: undefined,
  TRANSFORM_LOCALHOST_TO_DOCKER_INTERNAL: undefined,
} as const;
const savedEnv: Record<string, string | undefined> = {};

let backend: ReturnType<typeof createBackend>;
let pool: McpServerPool;
let params: ServerParameters;

/** Wait for something the backend saw. Bounded, and wide: CI can be slow. */
const seenBy = (check: () => void) => vi.waitFor(check, { timeout: 10_000 });

const as = <T>(userId: string | undefined, fn: () => Promise<T>) =>
  runWithM365UserContext(userId ? { userId } : undefined, fn);

/** What a public session does on its first request: take a connection. */
async function take(sessionId: string, userId: string | undefined) {
  const connection = await as(userId, () =>
    pool.getSession(sessionId, SERVER_UUID, params),
  );
  if (!connection) throw new Error("the pool returned no connection");
  return connection;
}

const call = (
  connection: ConnectedClient,
  userId: string | undefined,
  tag: string,
) =>
  as(userId, () =>
    connection.client.request(
      {
        method: "tools/call",
        params: { name: "read_mail", arguments: { tag } },
      },
      CallToolResultSchema,
    ),
  );

const checkHealth = () =>
  (
    pool as unknown as { checkActiveSessionHealth(): Promise<void> }
  ).checkActiveSessionHealth();

beforeEach(async () => {
  for (const [key, value] of Object.entries(ENV)) {
    savedEnv[key] = process.env[key];
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  getAccessToken.mockReset();
  // The first person's token is slow to mint, so the second person's request,
  // made later, reaches the wire first.
  getAccessToken.mockImplementation(async (userId: string) => {
    await new Promise((r) => setTimeout(r, userId === "user-a" ? 60 : 5));
    return `graph-${userId}`;
  });
  backend = createBackend();
  params = {
    uuid: SERVER_UUID,
    name: "m365",
    description: "",
    type: "STREAMABLE_HTTP",
    url: await backend.listen(),
    created_at: new Date().toISOString(),
    status: "active",
  } as unknown as ServerParameters;
  pool = new PoolConstructor();
});

afterEach(async () => {
  backend.finishAll();
  await pool.cleanupAll();
  await backend.close();
  for (const [key, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

describe("two people's Graph tokens on one shared connection", () => {
  it("keeps every overlapping call on its own caller's token, and sends none on a ping, a listing or a stream opened again", async () => {
    const a = await take("session-a", "user-a");
    const b = await take("session-b", "user-b");
    const nobody = await take("session-key", undefined);
    expect(b).toBe(a);
    expect(nobody).toBe(a);

    // Interleaved on purpose: A, B, a caller with no Microsoft account, A.
    const calls = [
      call(a, "user-a", "a1"),
      call(b, "user-b", "b1"),
      call(nobody, undefined, "key"),
      call(a, "user-a", "a2"),
      call(b, "user-b", "b2"),
    ];
    await seenBy(() => expect(backend.held.size).toBe(5));

    const session = backend.of("tools/call")[0]?.session ?? null;
    expect(backend.streams(session)).toBe(1);

    // All five are running. Now the traffic that belongs to nobody. The check
    // runs in a person's scope, as a timer armed during a request does.
    await as("user-a", checkHealth);
    await as("user-b", () => b.client.listTools());
    backend.endStream(session);
    await seenBy(() => expect(backend.streams(session)).toBe(2));
    const late = call(b, "user-b", "b3");
    await seenBy(() => expect(backend.held.size).toBe(6));

    backend.finishAll();
    const answers = await Promise.all([...calls, late]);

    // Each caller got its own answer.
    expect(answers.map((r) => (r.content[0] as { text: string }).text)).toEqual(
      ["a1", "b1", "key", "a2", "b2", "b3"],
    );
    // B's token was ready first, so the wire order is not the call order.
    expect(backend.of("tools/call")[0]?.tag).not.toBe("a1");

    // Every call went out on the one shared connection with its own identity.
    const identity = Object.fromEntries(
      backend.of("tools/call").map((r) => {
        expect(r.session).toBe(session);
        return [r.tag, [r.authorization, r.userId]];
      }),
    );
    expect(identity).toEqual({
      a1: ["Bearer graph-user-a", "user-a"],
      a2: ["Bearer graph-user-a", "user-a"],
      b1: ["Bearer graph-user-b", "user-b"],
      b2: ["Bearer graph-user-b", "user-b"],
      b3: ["Bearer graph-user-b", "user-b"],
      key: [null, null],
    });

    // Everything else names nobody.
    const rest = backend.seen.filter((r) => r.kind !== "tools/call");
    expect(new Set(rest.map((r) => r.kind))).toEqual(
      new Set([
        "initialize",
        "notifications/initialized",
        "GET",
        "ping",
        "tools/list",
      ]),
    );
    expect(rest.filter((r) => r.authorization || r.userId)).toEqual([]);
    expect(getAccessToken.mock.calls.map(([user]) => user).sort()).toEqual([
      "user-a",
      "user-a",
      "user-b",
      "user-b",
      "user-b",
    ]);
  }, 30_000);

  it("keeps the second person's calls on their own token after the person who opened the connection has left", async () => {
    const a = await take("session-a", "user-a");
    const b = await take("session-b", "user-b");
    expect(b).toBe(a);

    await pool.cleanupSession("session-a");
    const running = call(b, "user-b", "b1");
    await seenBy(() => expect(backend.held.size).toBe(1));
    backend.finishAll();
    await running;

    expect(backend.of("tools/call")).toEqual([
      expect.objectContaining({
        authorization: "Bearer graph-user-b",
        userId: "user-b",
      }),
    ]);
    expect(getAccessToken.mock.calls).toEqual([["user-b"]]);
  });
});
