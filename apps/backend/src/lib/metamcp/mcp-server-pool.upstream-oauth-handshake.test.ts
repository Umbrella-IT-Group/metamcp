/**
 * Boot-time warm-up of a Streamable HTTP backend whose stored upstream OAuth
 * access token has expired.
 *
 * Driven from `McpServerPool.ensureIdleSessions` through the real
 * `connectMetaMcpClient`, `createMetaMcpClient`, live-token fetch and SDK
 * client: only the network (undici), the stored session and the refresh call
 * are seams. The warm-up path does not populate `serverParamsCache`, so the
 * health sweep cannot be relied on to retry later; recovery has to happen in
 * the connect itself.
 */

import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  findByMcpServerUuid: vi.fn(),
  tryRefreshUpstreamTokens: vi.fn(),
  undiciFetch: vi.fn(),
  getServerMaxAttempts: vi.fn(),
}));

vi.mock("undici", () => ({
  fetch: mocks.undiciFetch,
  Agent: class {
    constructor(..._args: unknown[]) {}
  },
}));
vi.mock("../../db/repositories/index", () => ({ mcpServersRepository: {} }));
vi.mock("../../db/repositories/mcp-servers.repo", () => ({
  mcpServersRepository: { findAll: vi.fn().mockResolvedValue([]) },
}));
vi.mock("../../db/repositories/oauth-sessions.repo", () => ({
  oauthSessionsRepository: {
    findByMcpServerUuid: mocks.findByMcpServerUuid,
  },
}));
vi.mock("../oauth-upstream/refresh-upstream-token", () => ({
  tryRefreshUpstreamTokens: mocks.tryRefreshUpstreamTokens,
}));
vi.mock("../config.service", () => ({
  configService: {
    getSessionLifetime: vi.fn().mockResolvedValue(null),
    getMcpMaxAttempts: vi.fn().mockResolvedValue(3),
  },
}));
vi.mock("./server-error-tracker", () => ({
  serverErrorTracker: {
    getServerMaxAttempts: mocks.getServerMaxAttempts,
    isServerInErrorState: vi.fn().mockResolvedValue(false),
    markSuccess: vi.fn(),
    recordServerCrash: vi.fn(),
    resetServerAttempts: vi.fn(),
    resetServerErrorState: vi.fn(),
  },
}));
vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

import { McpServerPool } from "./mcp-server-pool";

const PoolConstructor = McpServerPool as unknown as new () => McpServerPool;
const URL_ = "http://10.0.0.5:3000/mcp";
const UUID = "00000000-0000-0000-0000-0000000000bb";

const params = {
  uuid: UUID,
  name: "oauth-backend",
  description: "",
  status: "active",
  created_at: new Date().toISOString(),
  type: "STREAMABLE_HTTP",
  url: URL_,
  oauth_tokens: {
    access_token: "EXPIRED",
    token_type: "Bearer",
    refresh_token: "RT",
  },
} as never;

// A backend that accepts only `valid`, answers `initialize` with a session
// id (also on its 401, to prove a refused transport's id is never reused) and
// acknowledges notifications.
let valid = "FRESH";
const requests: { method: string; auth: string; sessionId: string | null }[] =
  [];

const backend = async (_url: unknown, init?: RequestInit) => {
  const headers = new Headers(init?.headers);
  const auth = headers.get("authorization") ?? "";
  const sessionId = headers.get("mcp-session-id");
  const body =
    typeof init?.body === "string"
      ? (JSON.parse(init.body) as { id?: number; method?: string })
      : undefined;
  const method = body?.method ?? (init?.method ?? "GET").toUpperCase();
  requests.push({ method, auth, sessionId });
  if (auth !== `Bearer ${valid}`) {
    return new Response("", {
      status: 401,
      headers: { "mcp-session-id": "refused-session" },
    });
  }
  if ((init?.method ?? "GET").toUpperCase() === "GET") {
    return new Response(null, { status: 405 });
  }
  if (body?.id === undefined) {
    return new Response(null, { status: 202 });
  }
  const result =
    method === "initialize"
      ? {
          protocolVersion: "2025-06-18",
          capabilities: { tools: {} },
          serverInfo: { name: "fake", version: "1" },
        }
      : {};
  return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result }), {
    status: 200,
    headers: {
      "content-type": "application/json",
      "mcp-session-id": "good-session",
    },
  });
};

const storedSession = (token: string) => ({
  tokens: { access_token: token, token_type: "Bearer", refresh_token: "RT" },
  updated_at: new Date(),
});

let pool: McpServerPool;

beforeEach(() => {
  requests.length = 0;
  valid = "FRESH";
  mocks.undiciFetch.mockReset();
  mocks.undiciFetch.mockImplementation(backend);
  mocks.getServerMaxAttempts.mockReset();
  mocks.getServerMaxAttempts.mockResolvedValue(3);
  mocks.tryRefreshUpstreamTokens.mockReset();
  let stored = "EXPIRED";
  mocks.findByMcpServerUuid.mockReset();
  mocks.findByMcpServerUuid.mockImplementation(async () =>
    storedSession(stored),
  );
  mocks.tryRefreshUpstreamTokens.mockImplementation(async () => {
    stored = "FRESH";
    return {
      status: "refreshed",
      tokens: {
        access_token: "FRESH",
        token_type: "Bearer",
        obtained_at: Math.floor(Date.now() / 1000),
      },
    };
  });
  pool = new PoolConstructor();
});

const idle = () =>
  (pool as unknown as { idleSessions: Record<string, unknown> }).idleSessions[
    UUID
  ];

describe("pool warm-up with an expired upstream OAuth token", () => {
  it("renews on the refused handshake and pools a new connection on a fresh transport", async () => {
    await pool.ensureIdleSessions({ [UUID]: params });

    expect(idle()).toBeDefined();
    expect(mocks.tryRefreshUpstreamTokens).toHaveBeenCalledTimes(1);
    const inits = requests.filter((r) => r.method === "initialize");
    // Refused once with the old token, then once on the new transport.
    expect(inits.map((r) => r.auth)).toEqual([
      "Bearer EXPIRED",
      "Bearer FRESH",
    ]);
    // The refused answer's session id is never carried forward.
    expect(requests.some((r) => r.sessionId === "refused-session")).toBe(false);
    await pool.cleanupAll();
  });

  it("makes a single attempt when the token cannot be renewed", async () => {
    mocks.tryRefreshUpstreamTokens.mockResolvedValue({
      status: "failed",
      error: "invalid_grant",
    });

    await pool.ensureIdleSessions({ [UUID]: params });

    expect(idle()).toBeUndefined();
    expect(requests.filter((r) => r.method === "initialize")).toHaveLength(1);
    expect(pool.getPoolStatus().backendAuthRejections?.[UUID]).toMatchObject({
      status: 401,
    });
    await pool.cleanupAll();
  });

  it("does not loop when every renewal yields a new token the backend still refuses", async () => {
    // A provider that rotates on every refresh and a backend that refuses
    // them all: without the once-only guard each fresh transport would renew
    // again and connect again. Capped at five renewals so a regression ends.
    valid = "NEVER";
    let n = 0;
    let stored = "EXPIRED";
    mocks.findByMcpServerUuid.mockImplementation(async () =>
      storedSession(stored),
    );
    mocks.tryRefreshUpstreamTokens.mockImplementation(async () => {
      if (n >= 5) return { status: "failed", error: "invalid_grant" };
      stored = `T${++n}`;
      return {
        status: "refreshed",
        tokens: {
          access_token: stored,
          token_type: "Bearer",
          obtained_at: Math.floor(Date.now() / 1000),
        },
      };
    });

    await pool.ensureIdleSessions({ [UUID]: params });

    expect(idle()).toBeUndefined();
    expect(requests.filter((r) => r.method === "initialize")).toHaveLength(2);
    await pool.cleanupAll();
  });

  it("retries only once when the renewed token is refused too", async () => {
    valid = "NEVER";

    await pool.ensureIdleSessions({ [UUID]: params });

    expect(idle()).toBeUndefined();
    expect(
      requests.filter((r) => r.method === "initialize").map((r) => r.auth),
    ).toEqual(["Bearer EXPIRED", "Bearer FRESH"]);
    expect(pool.getPoolStatus().backendAuthRejections?.[UUID]).toMatchObject({
      status: 401,
    });
    await pool.cleanupAll();
  });
});
