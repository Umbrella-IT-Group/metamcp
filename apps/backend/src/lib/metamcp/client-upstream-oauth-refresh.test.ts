/**
 * A pooled Streamable HTTP connection to a backend with an upstream OAuth
 * token must not keep sending the access token it was built with.
 *
 * Driven through the production wiring: `createMetaMcpClient` builds the
 * transport, undici is mocked as the network and the URL is an IP literal, so
 * the request goes through the real guarded fetch. The stored session and the
 * refresh call are the seams.
 */

import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  findByMcpServerUuid: vi.fn(),
  tryRefreshUpstreamTokens: vi.fn(),
  seen: [] as string[],
  undiciFetch: vi.fn(),
}));

vi.mock("undici", () => ({
  fetch: mocks.undiciFetch,
  Agent: class {
    constructor(..._args: unknown[]) {}
  },
}));
vi.mock("../../db/repositories/index", () => ({ mcpServersRepository: {} }));
vi.mock("../../db/repositories/oauth-sessions.repo", () => ({
  oauthSessionsRepository: {
    findByMcpServerUuid: mocks.findByMcpServerUuid,
  },
}));
vi.mock("../oauth-upstream/refresh-upstream-token", () => ({
  tryRefreshUpstreamTokens: mocks.tryRefreshUpstreamTokens,
}));
vi.mock("../config.service", () => ({
  configService: { getMcpMaxAttempts: vi.fn().mockResolvedValue(3) },
}));
vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

import { createMetaMcpClient } from "./client";

const URL_ = "http://10.0.0.5:3000/mcp";
const HOUR = 3600;

const params = (over: Record<string, unknown>) =>
  ({
    uuid: "srv-uuid",
    name: "oauth-backend",
    description: "",
    status: "active",
    created_at: new Date().toISOString(),
    type: "STREAMABLE_HTTP",
    url: URL_,
    ...over,
  }) as never;

type InstalledFetch = (url: URL, init?: RequestInit) => Promise<Response>;
const installedFetch = (transport: unknown): InstalledFetch =>
  (transport as { _fetch: InstalledFetch })._fetch;

const authorizationOfLastRequest = () => mocks.seen.at(-1);

beforeEach(() => {
  mocks.seen.length = 0;
  mocks.findByMcpServerUuid.mockReset();
  mocks.tryRefreshUpstreamTokens.mockReset();
  mocks.undiciFetch.mockReset();
  mocks.undiciFetch.mockImplementation(
    async (_url: unknown, init?: RequestInit) => {
      const auth = new Headers(init?.headers).get("authorization") ?? "";
      mocks.seen.push(auth);
      return new Response("{}", {
        status: auth === "Bearer EXPIRED" ? 401 : 200,
      });
    },
  );
  delete process.env.TRANSFORM_LOCALHOST_TO_DOCKER_INTERNAL;
});

describe("pooled Streamable HTTP transport with an upstream OAuth token", () => {
  it("renews an expired token before the request and sends the new one", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue({
      tokens: {
        access_token: "EXPIRED",
        token_type: "Bearer",
        expires_in: HOUR,
        refresh_token: "RT",
      },
      updated_at: new Date(Date.now() - 2 * HOUR * 1000),
    });
    mocks.tryRefreshUpstreamTokens.mockResolvedValue({
      status: "refreshed",
      tokens: {
        access_token: "FRESH",
        token_type: "Bearer",
        expires_in: HOUR,
        obtained_at: Math.floor(Date.now() / 1000),
      },
    });
    const { transport } = createMetaMcpClient(
      params({
        oauth_tokens: {
          access_token: "EXPIRED",
          token_type: "Bearer",
          refresh_token: "RT",
        },
      }),
    );

    const response = await installedFetch(transport)(new URL(URL_), {
      method: "POST",
      headers: { authorization: "Bearer EXPIRED" },
    });

    expect(response.status).toBe(200);
    expect(mocks.seen).toEqual(["Bearer FRESH"]);
    expect(mocks.tryRefreshUpstreamTokens).toHaveBeenCalledTimes(1);
  });

  it("replays a request rejected with 401 once with the renewed token", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue({
      tokens: {
        access_token: "EXPIRED",
        token_type: "Bearer",
        refresh_token: "RT",
      },
      updated_at: new Date(),
    });
    mocks.tryRefreshUpstreamTokens.mockResolvedValue({
      status: "refreshed",
      tokens: {
        access_token: "FRESH",
        token_type: "Bearer",
        obtained_at: Math.floor(Date.now() / 1000),
      },
    });
    const { transport } = createMetaMcpClient(
      params({
        oauth_tokens: { access_token: "EXPIRED", token_type: "Bearer" },
      }),
    );

    const response = await installedFetch(transport)(new URL(URL_), {
      method: "POST",
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });

    expect(response.status).toBe(200);
    expect(mocks.seen).toEqual(["Bearer EXPIRED", "Bearer FRESH"]);
  });

  it("does not replay a tools/call rejected with 401; the next call carries the renewed token", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue({
      tokens: {
        access_token: "EXPIRED",
        token_type: "Bearer",
        refresh_token: "RT",
      },
      updated_at: new Date(),
    });
    mocks.tryRefreshUpstreamTokens.mockResolvedValue({
      status: "refreshed",
      tokens: {
        access_token: "FRESH",
        token_type: "Bearer",
        obtained_at: Math.floor(Date.now() / 1000),
      },
    });
    const { transport } = createMetaMcpClient(
      params({
        oauth_tokens: { access_token: "EXPIRED", token_type: "Bearer" },
      }),
    );
    const call = () =>
      installedFetch(transport)(new URL(URL_), {
        method: "POST",
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "send_email", arguments: {} },
        }),
      });

    expect((await call()).status).toBe(401);
    expect(mocks.seen).toEqual(["Bearer EXPIRED"]);
    expect((await call()).status).toBe(200);
    expect(mocks.seen).toEqual(["Bearer EXPIRED", "Bearer FRESH"]);
  });

  it("hands a handshake rejected with 401 back, and the next connect goes out with the renewed token", async () => {
    // The refresh stores the new token, as the real one does.
    let storedToken = "EXPIRED";
    mocks.findByMcpServerUuid.mockImplementation(async () => ({
      tokens: {
        access_token: storedToken,
        token_type: "Bearer",
        refresh_token: "RT",
      },
      updated_at: new Date(),
    }));
    mocks.tryRefreshUpstreamTokens.mockImplementation(async () => {
      storedToken = "FRESH";
      return {
        status: "refreshed",
        tokens: {
          access_token: "FRESH",
          token_type: "Bearer",
          obtained_at: Math.floor(Date.now() / 1000),
        },
      };
    });
    const staleParams = params({
      oauth_tokens: { access_token: "EXPIRED", token_type: "Bearer" },
    });
    const initialize = {
      method: "POST",
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 0,
        method: "initialize",
        params: {},
      }),
    };

    const first = createMetaMcpClient(staleParams);
    const rejected = await installedFetch(first.transport)(
      new URL(URL_),
      initialize,
    );

    // Not replayed: the backend saw the handshake once.
    expect(rejected.status).toBe(401);
    expect(mocks.seen).toEqual(["Bearer EXPIRED"]);
    expect(mocks.tryRefreshUpstreamTokens).toHaveBeenCalledTimes(1);

    // The pool's next connect builds a new transport from the same (stale)
    // row parameters; its first request reads the stored session.
    const second = createMetaMcpClient(staleParams);
    const accepted = await installedFetch(second.transport)(
      new URL(URL_),
      initialize,
    );

    expect(accepted.status).toBe(200);
    expect(mocks.seen).toEqual(["Bearer EXPIRED", "Bearer FRESH"]);
  });

  it("leaves a row with a static bearer token alone", async () => {
    const { transport } = createMetaMcpClient(params({}));

    await installedFetch(transport)(new URL(URL_), {
      headers: { authorization: "Bearer static" },
    });

    expect(authorizationOfLastRequest()).toBe("Bearer static");
    expect(mocks.findByMcpServerUuid).not.toHaveBeenCalled();
  });

  it("does not wrap an M365-injected server, whose guard mints its own credential", async () => {
    const { transport } = createMetaMcpClient(
      params({
        name: "m365",
        oauth_tokens: { access_token: "EXPIRED", token_type: "Bearer" },
      }),
    );

    await installedFetch(transport)(new URL(URL_), { method: "GET" });

    expect(mocks.findByMcpServerUuid).not.toHaveBeenCalled();
    expect(authorizationOfLastRequest()).toBe("");
  });
});
