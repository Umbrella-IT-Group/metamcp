/**
 * Real public routes -> SDK server transport -> proxy tools/call -> pooled
 * createMetaMcpClient -> HTTP backend, for a backend named in
 * `VERIFIED_CALLER_SERVER_NAMES`.
 *
 * The question this answers end to end: does the backend learn who is calling
 * from the gateway's authentication of the presented credential, and ONLY
 * from that? Each consumer presents its own credential and also sends a
 * forged `X-Umbrella-User-Id` naming someone else. The auth middleware is the
 * one stub that matters: it stamps the identity fields exactly as
 * `authenticateApiKey` does (`apiKeyUserId`, `apiKeyActsAsUserId`,
 * `oauthUserId`), keyed by the credential. Everything between that stamp and
 * the backend socket runs unchanged, as in `actor-forwarding.test.ts`.
 */
import type { Server } from "node:http";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { SSEClientTransport } from "@modelcontextprotocol/sdk/client/sse.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import express from "express";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const h = vi.hoisted(() => ({
  getSession: vi.fn(),
  getServer: vi.fn(),
  getServerInstance: vi.fn(),
  cleanupSession: vi.fn(),
  listing: vi.fn(),
}));

/**
 * What the auth middleware resolves for each presented credential. The keys
 * are bearer values the consumers send; the values are the request fields
 * `authenticateApiKey` stamps for that credential.
 */
const CREDENTIALS: Record<string, Record<string, string>> = {
  "key-owner": {
    authMethod: "api_key",
    apiKeyUuid: "00000000-0000-4000-8000-0000000000c1",
    apiKeyUserId: "user-owner",
  },
  "key-owner-second": {
    authMethod: "api_key",
    apiKeyUuid: "00000000-0000-4000-8000-0000000000c2",
    apiKeyUserId: "user-owner",
  },
  "key-acts-as": {
    authMethod: "api_key",
    apiKeyUuid: "00000000-0000-4000-8000-0000000000c3",
    apiKeyUserId: "user-admin",
    apiKeyActsAsUserId: "user-bound",
  },
  "oauth-token": {
    authMethod: "oauth",
    oauthUserId: "user-oauth",
    oauthClientId: "mcp_client_first",
  },
  "oauth-token-other-client": {
    authMethod: "oauth",
    oauthUserId: "user-oauth",
    oauthClientId: "mcp_client_second",
  },
  "key-ownerless": {
    authMethod: "api_key",
    apiKeyUuid: "00000000-0000-4000-8000-0000000000c4",
  },
};

/**
 * The account email the consumer lookup reports per user id. `user-bound`
 * has none it can read, so its calls must carry a null email and never the
 * admin key owner's.
 */
const ACCOUNT_EMAILS: Record<string, string | null> = {
  "user-owner": "owner@example.com",
  "user-admin": "admin@example.com",
  "user-bound": null,
  "user-oauth": "oauth.user@example.com",
};

vi.mock("@/utils/logger", () => ({
  default: { error: vi.fn(), warn: vi.fn(), info: vi.fn(), debug: vi.fn() },
}));
vi.mock("@/db", () => ({ db: {}, pool: { on: vi.fn() } }));
vi.mock("@/db/repositories", () => ({ mcpServersRepository: {} }));
vi.mock("@/db/repositories/oauth-sessions.repo", () => ({
  oauthSessionsRepository: {},
}));
vi.mock("@/db/repositories/mcp-sessions.repo", () => ({
  mcpSessionsRepository: {
    persist: vi.fn().mockResolvedValue(undefined),
    touch: vi.fn().mockResolvedValue(undefined),
    delete: vi.fn().mockResolvedValue(undefined),
    pruneOlderThan: vi.fn().mockResolvedValue(0),
  },
}));
vi.mock("@/trpc/tools.impl", () => ({
  toolsImplementations: { syncFromListing: vi.fn() },
}));
vi.mock("@/lib/config.service", () => ({
  configService: {
    getSessionLifetime: async () => null,
    getMcpResetTimeoutOnProgress: async () => false,
    getMcpTimeout: async () => 5_000,
    getMcpMaxTotalTimeout: async () => 10_000,
  },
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
    Object.assign(req, { namespaceUuid: "ns-team", endpointName: "team" });
    next();
  },
}));
vi.mock("@/middleware/api-key-oauth.middleware", () => ({
  authenticateApiKey: (
    req: express.Request,
    res: express.Response,
    next: express.NextFunction,
  ) => {
    const token = (req.headers.authorization ?? "").replace(/^Bearer /, "");
    const fields = CREDENTIALS[token];
    if (!fields) return void res.status(401).end();
    Object.assign(req, fields);
    next();
  },
}));
vi.mock("@/middleware/rate-limit.middleware", () => ({
  rateLimitMiddleware: (
    _req: express.Request,
    _res: express.Response,
    next: express.NextFunction,
  ) => next(),
}));
vi.mock("@/lib/metamcp/consumer-identity-resolver", () => ({
  // The real resolver reads the database; this one answers from the table
  // above, for the effective user the request names, as the real one does.
  resolveClientIdentity: async (auth: Record<string, string | undefined>) => {
    const userId =
      auth.authMethod === "oauth"
        ? auth.oauthUserId
        : (auth.apiKeyActsAsUserId ?? auth.apiKeyUserId);
    return {
      name: `label for ${userId ?? "nobody"}`,
      account: userId
        ? { userId, email: ACCOUNT_EMAILS[userId] ?? null }
        : undefined,
    };
  },
}));
vi.mock("@/lib/metamcp/metamcp-server-pool", () => ({
  metaMcpServerPool: {
    getServer: h.getServer,
    getServerInstance: h.getServerInstance,
    cleanupSession: h.cleanupSession,
    // The OpenAPI bridge only checks that its shared instance exists; its
    // calls are routed through the mocked backend pool below.
    getOpenApiServer: async () => ({}),
    getMcpServerPoolStatus: () => ({ idle: 0, active: 0 }),
  },
}));
vi.mock("@/lib/metamcp/mcp-server-pool", () => ({
  mcpServerPool: {
    getSession: h.getSession,
    cleanupSession: vi.fn(),
    getPoolStatus: () => ({ idle: 0, active: 1 }),
  },
}));
vi.mock("@/lib/metamcp/fetch-metamcp", () => ({
  getNamespaceListingServers: h.listing,
  getMcpServers: async () => (await h.listing()).routable,
}));
vi.mock("@/lib/metamcp/metamcp-middleware/auditing.functional", () => ({
  createAuditingMiddleware: () => (next: unknown) => next,
}));
vi.mock("@/lib/metamcp/metamcp-middleware/filter-tools.functional", () => ({
  createFilterCallToolMiddleware: () => (next: unknown) => next,
  createFilterListToolsMiddleware: () => (next: unknown) => next,
}));
vi.mock("@/lib/metamcp/metamcp-middleware/tool-overrides.functional", () => ({
  createToolOverridesCallToolMiddleware: () => (next: unknown) => next,
  createToolOverridesListToolsMiddleware: () => (next: unknown) => next,
  mapOverrideNameToOriginal: async (name: string) => name,
}));

import type { ConnectedClient } from "../../lib/metamcp/client";
import { createMetaMcpClient } from "../../lib/metamcp/client";
import { createServer } from "../../lib/metamcp/metamcp-proxy";
import { toolsSyncCache } from "../../lib/metamcp/tools-sync-cache";
import { openApiRouter } from "./openapi";
import sseRouter from "./sse";
import streamableHttpRouter, { cleanupSession } from "./streamable-http";

interface SeenRequest {
  method: string;
  rpcMethod?: string;
  callId?: string;
  userId?: string;
  caller?: string;
  actor?: string;
}

let httpServer: Server;
let baseUrl: string;
let pooled: ConnectedClient | undefined;
let connecting: Promise<ConnectedClient> | undefined;
const instances = new Map<string, Awaited<ReturnType<typeof createServer>>>();
const consumers: Client[] = [];
const seen: SeenRequest[] = [];
/**
 * When above zero, the backend holds every tools/call answer until this many
 * tools/call requests have arrived, then answers them all. It makes the calls
 * of one test overlap on the single pooled backend connection for certain,
 * rather than by scheduling luck.
 */
let holdToolCallsUntil = 0;
let heldToolCalls: Array<() => void> = [];
const ORIGINAL_NAMES = process.env.VERIFIED_CALLER_SERVER_NAMES;

beforeEach(async () => {
  vi.clearAllMocks();
  toolsSyncCache.clear();
  instances.clear();
  seen.length = 0;
  holdToolCallsUntil = 0;
  heldToolCalls = [];
  pooled = undefined;
  connecting = undefined;
  process.env.VERIFIED_CALLER_SERVER_NAMES = "team";

  const app = express();
  app.all("/backend/mcp", express.json(), async (req, res) => {
    const message = req.body as
      | {
          id?: number;
          method?: string;
          params?: {
            protocolVersion?: string;
            arguments?: { callId?: string };
          };
        }
      | undefined;
    seen.push({
      method: req.method,
      rpcMethod: message?.method,
      callId: message?.params?.arguments?.callId,
      userId: req.headers["x-umbrella-user-id"] as string | undefined,
      caller: req.headers["x-umbrella-caller"] as string | undefined,
      actor: req.headers["x-mcp-actor"] as string | undefined,
    });
    if (req.method === "GET") return void res.sendStatus(405);
    if (req.method === "DELETE") return void res.sendStatus(200);
    let result: unknown;
    switch (message?.method) {
      case "initialize":
        res.setHeader("mcp-session-id", "pooled-backend-session");
        result = {
          protocolVersion: message.params?.protocolVersion,
          capabilities: { tools: {} },
          serverInfo: { name: "team-backend", version: "1.0.0" },
        };
        break;
      case "tools/list":
        result = {
          tools: [{ name: "echo", inputSchema: { type: "object" } }],
        };
        break;
      case "tools/call":
        if (holdToolCallsUntil > 0) {
          await new Promise<void>((release) => {
            heldToolCalls.push(release);
            if (heldToolCalls.length >= holdToolCallsUntil) {
              for (const held of heldToolCalls.splice(0)) held();
            }
          });
        }
        result = { content: [{ type: "text", text: "ok" }] };
        break;
      default:
        return void res.status(202).end();
    }
    res.json({ jsonrpc: "2.0", id: message?.id, result });
  });
  app.use("/metamcp", sseRouter, streamableHttpRouter, openApiRouter);
  await new Promise<void>((resolve) => {
    httpServer = app.listen(0, "127.0.0.1", resolve);
  });
  const address = httpServer.address();
  if (!address || typeof address === "string") throw new Error("no port");
  baseUrl = `http://127.0.0.1:${address.port}`;

  const params = {
    uuid: "backend-team",
    name: "team",
    type: "STREAMABLE_HTTP",
    url: `${baseUrl}/backend/mcp`,
    // A value stored on the server row is the other way a forged id could
    // ride along; it must never arrive either.
    headers: { "X-Umbrella-User-Id": "user-stored" },
  };
  h.listing.mockResolvedValue({
    routable: { [params.uuid]: params },
    errorGated: {},
  });
  h.getSession.mockImplementation(() => {
    connecting ??= (async () => {
      const { client, transport } = createMetaMcpClient(params as never);
      if (!client || !transport) throw new Error("no pooled client");
      await client.connect(transport);
      pooled = {
        client,
        cleanup: () => client.close(),
        listChangedSubscribers: new Set(),
      };
      return pooled;
    })();
    return connecting;
  });
  h.getServer.mockImplementation(async (sessionId: string) => {
    const instance = await createServer("ns-team", sessionId);
    instances.set(sessionId, instance);
    return instance;
  });
  h.getServerInstance.mockImplementation((sessionId: string) =>
    instances.get(sessionId),
  );
  h.cleanupSession.mockImplementation(async (sessionId: string) => {
    const instance = instances.get(sessionId);
    instances.delete(sessionId);
    await instance?.cleanup();
  });
});

afterEach(async () => {
  for (const client of consumers.splice(0)) await client.close();
  for (const sessionId of instances.keys()) await cleanupSession(sessionId);
  await pooled?.cleanup();
  await new Promise<void>((resolve, reject) => {
    httpServer.close((error) => (error ? reject(error) : resolve()));
    httpServer.closeAllConnections();
  });
  if (ORIGINAL_NAMES === undefined) {
    delete process.env.VERIFIED_CALLER_SERVER_NAMES;
  } else {
    process.env.VERIFIED_CALLER_SERVER_NAMES = ORIGINAL_NAMES;
  }
});

describe.each(["SSE", "STREAMABLE_HTTP"] as const)(
  "%s public endpoint verified caller",
  (type) => {
    it("each consumer's tool calls name its verified identity, never the id it forged", async () => {
      async function consumer(credential: string) {
        const send = (url: string | URL, init?: RequestInit) => {
          const headers = new Headers(init?.headers);
          headers.set("Authorization", `Bearer ${credential}`);
          // Every consumer claims to be the same victim.
          headers.set("X-Umbrella-User-Id", "user-victim");
          return fetch(url, { ...init, headers });
        };
        const transport: Transport =
          type === "SSE"
            ? new SSEClientTransport(new URL(`${baseUrl}/metamcp/team/sse`), {
                fetch: send,
              })
            : new StreamableHTTPClientTransport(
                new URL(`${baseUrl}/metamcp/team/mcp`),
                { fetch: send },
              );
        const client = new Client({ name: "teammate", version: "1.0.0" });
        consumers.push(client);
        await client.connect(transport);
        await client.listTools();
        return client;
      }

      // The first listing cold-connects the backend inside the first
      // consumer's scope; the handshake must still name nobody.
      const owner = await consumer("key-owner");
      const actsAs = await consumer("key-acts-as");
      const oauth = await consumer("oauth-token");
      const ownerless = await consumer("key-ownerless");
      const call = (client: Client, callId: string) =>
        client.callTool({ name: "team__echo", arguments: { callId } });
      const results = await Promise.all([
        call(owner, "owner"),
        call(actsAs, "acts-as"),
        call(oauth, "oauth"),
        call(ownerless, "ownerless"),
      ]);
      for (const result of results) expect(result.isError).toBeFalsy();

      const calls = seen.filter((r) => r.rpcMethod === "tools/call");
      expect(calls).toHaveLength(4);
      expect(
        Object.fromEntries(calls.map((r) => [r.callId, r.userId])),
      ).toEqual({
        owner: "user-owner",
        "acts-as": "user-bound",
        oauth: "user-oauth",
        ownerless: undefined,
      });

      // Handshake, listing and stream traffic carry no identity.
      expect(seen.filter((r) => r.rpcMethod === "initialize")).toHaveLength(1);
      for (const r of seen.filter((r) => r.rpcMethod !== "tools/call")) {
        expect([r.method, r.rpcMethod, r.userId]).toEqual([
          r.method,
          r.rpcMethod,
          undefined,
        ]);
      }
      // Neither forged value reached the backend on any request.
      const values = seen.map((r) => r.userId);
      expect(values).not.toContain("user-victim");
      expect(values).not.toContain("user-stored");
    });
  },
);

/** The identifying pair and the email from a recorded `X-Umbrella-Caller`. */
function callerSeen(r: SeenRequest): {
  pair: string;
  email: string | null;
  label: string | null;
} | null {
  if (r.caller === undefined) return null;
  const payload = JSON.parse(
    Buffer.from(r.caller.replace(/^v1\./, ""), "base64url").toString("utf8"),
  ) as { uid: string; cred: string; email: string | null; label: string };
  // Both headers come from one binding, so they always name the same user.
  expect(payload.uid).toBe(r.userId);
  return {
    pair: `${payload.uid} ${payload.cred}`,
    email: payload.email,
    label: payload.label,
  };
}

/** A consumer that presents `credential` and also sends both identity headers itself. */
async function consumerSendingIdentityHeaders(
  type: "SSE" | "STREAMABLE_HTTP",
  credential: string,
): Promise<Client> {
  const send = (url: string | URL, init?: RequestInit) => {
    const headers = new Headers(init?.headers);
    headers.set("Authorization", `Bearer ${credential}`);
    headers.set("X-Umbrella-User-Id", "user-supplied");
    headers.set("X-Umbrella-Caller", "v1.c3VwcGxpZWQ");
    return fetch(url, { ...init, headers });
  };
  const transport: Transport =
    type === "SSE"
      ? new SSEClientTransport(new URL(`${baseUrl}/metamcp/team/sse`), {
          fetch: send,
        })
      : new StreamableHTTPClientTransport(
          new URL(`${baseUrl}/metamcp/team/mcp`),
          { fetch: send },
        );
  const client = new Client({ name: "teammate", version: "1.0.0" });
  consumers.push(client);
  await client.connect(transport);
  await client.listTools();
  return client;
}

describe.each(["SSE", "STREAMABLE_HTTP"] as const)(
  "%s public endpoint verified credential",
  (type) => {
    it("each consumer's tool calls carry its own credential and account email in X-Umbrella-Caller, never one the consumer sent", async () => {
      const names = [
        "key-owner",
        "key-owner-second",
        "key-acts-as",
        "oauth-token",
        "oauth-token-other-client",
        "key-ownerless",
      ];
      const clients: Client[] = [];
      for (const name of names)
        clients.push(await consumerSendingIdentityHeaders(type, name));
      const results = await Promise.all(
        clients.map((client, index) =>
          client.callTool({
            name: "team__echo",
            arguments: { callId: names[index] },
          }),
        ),
      );
      for (const result of results) expect(result.isError).toBeFalsy();

      const calls = seen.filter((r) => r.rpcMethod === "tools/call");
      expect(calls).toHaveLength(names.length);
      expect(
        Object.fromEntries(calls.map((r) => [r.callId, callerSeen(r)])),
      ).toEqual({
        "key-owner": {
          pair: "user-owner api_key:00000000-0000-4000-8000-0000000000c1",
          email: "owner@example.com",
          label: "label for user-owner",
        },
        "key-owner-second": {
          pair: "user-owner api_key:00000000-0000-4000-8000-0000000000c2",
          email: "owner@example.com",
          label: "label for user-owner",
        },
        // The acts-as user's email could not be read: null, never the key
        // owner's.
        "key-acts-as": {
          pair: "user-bound api_key:00000000-0000-4000-8000-0000000000c3",
          email: null,
          label: "label for user-bound",
        },
        "oauth-token": {
          pair: "user-oauth oauth:mcp_client_first",
          email: "oauth.user@example.com",
          label: "label for user-oauth",
        },
        "oauth-token-other-client": {
          pair: "user-oauth oauth:mcp_client_second",
          email: "oauth.user@example.com",
          label: "label for user-oauth",
        },
        "key-ownerless": null,
      });

      // Handshake, listing and stream traffic carry no caller header, and
      // the values the consumer sent or the row stores reached the backend on
      // no request.
      for (const r of seen.filter((r) => r.rpcMethod !== "tools/call")) {
        expect([r.method, r.rpcMethod, r.caller]).toEqual([
          r.method,
          r.rpcMethod,
          undefined,
        ]);
      }
      expect(seen.map((r) => r.caller)).not.toContain("v1.c3VwcGxpZWQ");
      expect(seen.map((r) => r.userId)).not.toContain("user-supplied");
    });
  },
);

/**
 * One OpenAPI bridge call (`POST /metamcp/<endpoint>/api/<tool>`), as n8n and
 * the other HTTP consumers make it. Every call also sends both identity
 * headers itself, naming someone else, as a forging consumer would.
 */
function bridgeCall(
  credential: string,
  callId: string,
  extraHeaders: Record<string, string> = {},
): Promise<Response> {
  return fetch(`${baseUrl}/metamcp/team/api/team__echo`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${credential}`,
      "Content-Type": "application/json",
      "X-Umbrella-User-Id": "user-supplied",
      "X-Umbrella-Caller": "v1.c3VwcGxpZWQ",
      ...extraHeaders,
    },
    body: JSON.stringify({ callId }),
  });
}

/** The credentials and what the backend must see for each, as on the MCP transports. */
const BRIDGE_EXPECTED: Record<
  string,
  { pair: string; email: string | null; label: string | null } | null
> = {
  "key-owner": {
    pair: "user-owner api_key:00000000-0000-4000-8000-0000000000c1",
    email: "owner@example.com",
    label: "label for user-owner",
  },
  "key-owner-second": {
    pair: "user-owner api_key:00000000-0000-4000-8000-0000000000c2",
    email: "owner@example.com",
    label: "label for user-owner",
  },
  "key-acts-as": {
    pair: "user-bound api_key:00000000-0000-4000-8000-0000000000c3",
    email: null,
    label: "label for user-bound",
  },
  "oauth-token": {
    pair: "user-oauth oauth:mcp_client_first",
    email: "oauth.user@example.com",
    label: "label for user-oauth",
  },
  "oauth-token-other-client": {
    pair: "user-oauth oauth:mcp_client_second",
    email: "oauth.user@example.com",
    label: "label for user-oauth",
  },
  // A key with no owner resolves no user id: the backend sees no identity at
  // all, exactly as on Streamable HTTP and SSE, and never a supplied one.
  "key-ownerless": null,
};

describe("OpenAPI bridge verified caller", () => {
  it("each bridge call carries its own verified identity and credential, never one the consumer sent", async () => {
    const names = Object.keys(BRIDGE_EXPECTED);
    for (const name of names) {
      const response = await bridgeCall(name, name);
      expect(response.status).toBe(200);
    }

    const calls = seen.filter((r) => r.rpcMethod === "tools/call");
    expect(calls).toHaveLength(names.length);
    expect(
      Object.fromEntries(calls.map((r) => [r.callId, callerSeen(r)])),
    ).toEqual(BRIDGE_EXPECTED);
    // The ownerless key also sends no user id header.
    expect(calls.find((r) => r.callId === "key-ownerless")?.userId).toBe(
      undefined,
    );

    // Handshake and listing traffic carry no identity, and the values the
    // consumer sent or the row stores reached the backend on no request.
    for (const r of seen.filter((r) => r.rpcMethod !== "tools/call")) {
      expect([r.method, r.rpcMethod, r.userId, r.caller]).toEqual([
        r.method,
        r.rpcMethod,
        undefined,
        undefined,
      ]);
    }
    expect(seen.map((r) => r.caller)).not.toContain("v1.c3VwcGxpZWQ");
    expect(seen.map((r) => r.userId)).not.toContain("user-supplied");
    expect(seen.map((r) => r.userId)).not.toContain("user-stored");
  });

  it("overlapping bridge calls on the shared namespace session never carry each other's identity", async () => {
    // Warm the shared OpenAPI session and the pooled backend connection, so
    // every call below rides the same connection.
    expect((await bridgeCall("key-owner", "warm")).status).toBe(200);
    seen.length = 0;

    const names = Object.keys(BRIDGE_EXPECTED);
    const rounds = 4;
    const callIds: string[] = [];
    for (let round = 0; round < rounds; round += 1) {
      for (const name of names) callIds.push(`${name}#${round}`);
    }
    // Every call is held at the backend until all have arrived, so all of
    // them are in flight on the one pooled connection at once.
    holdToolCallsUntil = callIds.length;
    const responses = await Promise.all(
      callIds.map((callId) => bridgeCall(callId.split("#")[0], callId)),
    );
    for (const response of responses) expect(response.status).toBe(200);

    const calls = seen.filter((r) => r.rpcMethod === "tools/call");
    expect(calls).toHaveLength(callIds.length);
    for (const r of calls) {
      const name = (r.callId ?? "").split("#")[0];
      expect([r.callId, callerSeen(r)]).toEqual([
        r.callId,
        BRIDGE_EXPECTED[name],
      ]);
    }
  });

  it("forwards the caller's X-MCP-Actor on its own call only, as the MCP transports do", async () => {
    holdToolCallsUntil = 2;
    const [labelled, unlabelled] = await Promise.all([
      bridgeCall("key-owner", "labelled", {
        "X-MCP-Actor": "tech@example.com",
      }),
      bridgeCall("key-owner-second", "unlabelled"),
    ]);
    expect([labelled.status, unlabelled.status]).toEqual([200, 200]);

    const calls = seen.filter((r) => r.rpcMethod === "tools/call");
    expect(Object.fromEntries(calls.map((r) => [r.callId, r.actor]))).toEqual({
      labelled: "tech@example.com",
      unlabelled: undefined,
    });
  });

  it("an unauthenticated bridge call is refused before any backend request", async () => {
    const response = await bridgeCall("no-such-credential", "refused");
    expect(response.status).toBe(401);
    expect(seen).toEqual([]);
  });
});
