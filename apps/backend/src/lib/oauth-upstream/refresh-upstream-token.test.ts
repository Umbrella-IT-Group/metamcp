import { FetchLike } from "@modelcontextprotocol/sdk/shared/transport.js";
import { beforeEach, describe, expect, it, vi } from "vitest";

// The server-side refresh of a backend's OAuth token: it must post the stored
// refresh token only to the authorization server the token is stamped for,
// store the new token on the same row, and never log a token.

const mocks = vi.hoisted(() => ({
  findByMcpServerUuid: vi.fn(),
  update: vi.fn(),
  log: vi.fn(),
}));

vi.mock("../../db/repositories/oauth-sessions.repo", () => ({
  oauthSessionsRepository: {
    findByMcpServerUuid: mocks.findByMcpServerUuid,
    update: mocks.update,
  },
}));

vi.mock("@/utils/logger", () => ({
  default: {
    info: mocks.log,
    warn: mocks.log,
    error: mocks.log,
    debug: mocks.log,
  },
}));

import {
  inFlightRefreshes,
  issuersMatch,
  tryRefreshUpstreamTokens,
} from "./refresh-upstream-token";

const SERVER = {
  uuid: "00000000-0000-0000-0000-0000000000aa",
  name: "oauth-backend",
  url: "https://mcp.example.com/mcp",
};
const ISSUER = "https://auth.example.com/";
const TOKEN_ENDPOINT = "https://auth.example.com/oauth/token";
const NOW = Date.parse("2026-12-04T12:00:00Z");

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });

const session = (over: Record<string, unknown> = {}) => ({
  mcp_server_uuid: SERVER.uuid,
  client_information: { client_id: "client-1", issuer: ISSUER },
  tokens: {
    access_token: "OLD",
    token_type: "Bearer",
    expires_in: 3600,
    refresh_token: "RT-OLD",
    issuer: ISSUER,
  },
  updated_at: new Date(NOW - 3600_000),
  ...over,
});

interface Seen {
  url: string;
  method: string;
  body?: URLSearchParams;
}

const fakeNetwork = (
  token: () => Response = () =>
    json({
      access_token: "NEW",
      token_type: "Bearer",
      expires_in: 3600,
      refresh_token: "RT-NEW",
    }),
  resourceMetadata: Response | null = json({
    resource: SERVER.url,
    authorization_servers: [ISSUER],
  }),
) => {
  const seen: Seen[] = [];
  const fetchFn = vi.fn(async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    seen.push({
      url,
      method: init?.method ?? "GET",
      body:
        init?.body instanceof URLSearchParams
          ? new URLSearchParams(init.body)
          : undefined,
    });
    if (url.includes("/.well-known/oauth-protected-resource")) {
      return resourceMetadata?.clone() ?? new Response(null, { status: 404 });
    }
    if (url.startsWith(`${ISSUER}.well-known/oauth-authorization-server`)) {
      return json({
        issuer: ISSUER,
        authorization_endpoint: `${ISSUER}authorize`,
        token_endpoint: TOKEN_ENDPOINT,
        response_types_supported: ["code"],
        token_endpoint_auth_methods_supported: ["none"],
      });
    }
    if (url === TOKEN_ENDPOINT) {
      return token();
    }
    return new Response(null, { status: 404 });
  });
  return { fetchFn, seen };
};

const run = (fetchFn: FetchLike, expected?: string) =>
  tryRefreshUpstreamTokens(SERVER, expected, fetchFn, () => NOW);

beforeEach(() => {
  mocks.findByMcpServerUuid.mockReset();
  mocks.update.mockReset();
  mocks.update.mockImplementation(async (input) => input);
  mocks.log.mockReset();
  inFlightRefreshes.clear();
});

describe("tryRefreshUpstreamTokens", () => {
  it("refreshes against the stamped issuer and stores the new token", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(session());
    const { fetchFn, seen } = fakeNetwork();

    const result = await run(fetchFn);

    expect(result.status).toBe("refreshed");
    const post = seen.find((s) => s.method === "POST");
    expect(post?.url).toBe(TOKEN_ENDPOINT);
    expect(post?.body?.get("grant_type")).toBe("refresh_token");
    expect(post?.body?.get("refresh_token")).toBe("RT-OLD");
    expect(post?.body?.get("client_id")).toBe("client-1");
    expect(post?.body?.get("resource")).toBe(SERVER.url);
    expect(mocks.update).toHaveBeenCalledWith({
      mcp_server_uuid: SERVER.uuid,
      tokens: expect.objectContaining({
        access_token: "NEW",
        refresh_token: "RT-NEW",
        issuer: ISSUER,
        obtained_at: NOW / 1000,
      }),
    });
  });

  it("keeps the refresh token when the provider does not rotate it", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(session());
    const { fetchFn } = fakeNetwork(() =>
      json({ access_token: "NEW", token_type: "Bearer", expires_in: 3600 }),
    );

    const result = await run(fetchFn);

    expect(result.tokens?.refresh_token).toBe("RT-OLD");
  });

  it("sends no resource indicator when the backend publishes no metadata", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(session());
    const { fetchFn, seen } = fakeNetwork(undefined, null);

    expect((await run(fetchFn)).status).toBe("refreshed");
    const post = seen.find((s) => s.method === "POST");
    expect(post?.body?.has("resource")).toBe(false);
  });

  it("returns the stored token when another path already replaced the one that failed", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(
      session({
        tokens: { access_token: "OTHER", token_type: "Bearer", issuer: ISSUER },
      }),
    );
    const { fetchFn } = fakeNetwork();

    const result = await run(fetchFn, "OLD");

    expect(result).toEqual({
      status: "refreshed",
      tokens: expect.objectContaining({ access_token: "OTHER" }),
    });
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("does not present an unstamped refresh token to any authorization server", async () => {
    const base = session();
    mocks.findByMcpServerUuid.mockResolvedValue({
      ...base,
      tokens: { ...base.tokens, issuer: undefined },
    });
    const { fetchFn } = fakeNetwork();

    expect((await run(fetchFn)).status).toBe("unbound");
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("refuses when the client registration is bound to another authorization server", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(
      session({
        client_information: {
          client_id: "client-1",
          issuer: "https://elsewhere.example.org/",
        },
      }),
    );
    const { fetchFn } = fakeNetwork();

    expect((await run(fetchFn)).status).toBe("issuer_mismatch");
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("ignores an authorization server the backend now advertises instead", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(session());
    const { fetchFn, seen } = fakeNetwork(
      undefined,
      json({
        resource: SERVER.url,
        authorization_servers: ["https://attacker.example.net/"],
      }),
    );

    expect((await run(fetchFn)).status).toBe("refreshed");
    expect(seen.some((s) => s.url.includes("attacker"))).toBe(false);
  });

  it("refuses a resource metadata document that does not cover the server URL", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(session());
    const { fetchFn, seen } = fakeNetwork(
      undefined,
      json({ resource: "https://other.example.com/mcp" }),
    );

    expect(await run(fetchFn)).toEqual({
      status: "failed",
      error: "resource_mismatch",
    });
    expect(seen.some((s) => s.method === "POST")).toBe(false);
  });

  it("short-circuits without a session, refresh token or client id", async () => {
    const { fetchFn } = fakeNetwork();

    mocks.findByMcpServerUuid.mockResolvedValueOnce(undefined);
    expect((await run(fetchFn)).status).toBe("no_session");

    const base = session();
    mocks.findByMcpServerUuid.mockResolvedValueOnce({
      ...base,
      tokens: { ...base.tokens, refresh_token: undefined },
    });
    expect((await run(fetchFn)).status).toBe("no_refresh_token");

    mocks.findByMcpServerUuid.mockResolvedValueOnce(
      session({ client_information: {} }),
    );
    expect((await run(fetchFn)).status).toBe("no_client_id");
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("reports the OAuth error code and stores nothing when the grant is refused", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(session());
    const { fetchFn } = fakeNetwork(() =>
      json(
        { error: "invalid_grant", error_description: "RT-OLD is revoked" },
        400,
      ),
    );

    const result = await run(fetchFn);

    expect(result).toEqual({ status: "failed", error: "invalid_grant" });
    expect(mocks.update).not.toHaveBeenCalled();
    expect(JSON.stringify(mocks.log.mock.calls)).not.toContain("RT-OLD");
  });

  it("collapses concurrent refreshes for one server into one token request", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(session());
    const { fetchFn, seen } = fakeNetwork();

    const results = await Promise.all([run(fetchFn), run(fetchFn)]);

    expect(results.map((r) => r.status)).toEqual(["refreshed", "refreshed"]);
    expect(seen.filter((s) => s.method === "POST")).toHaveLength(1);
  });

  it("does not recreate a session removed while the refresh was in flight", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(session());
    mocks.update.mockResolvedValue(undefined);
    const { fetchFn } = fakeNetwork();

    expect((await run(fetchFn)).status).toBe("no_session");
  });

  it("never writes token values to the log when storing fails", async () => {
    mocks.findByMcpServerUuid.mockResolvedValue(session());
    mocks.update.mockRejectedValue(
      new Error('Failed query\nparams: {"access_token":"NEW"}'),
    );
    const { fetchFn } = fakeNetwork();

    expect(await run(fetchFn)).toEqual({
      status: "failed",
      error: "persist_failed",
    });
    expect(mocks.log).toHaveBeenCalled();
    expect(JSON.stringify(mocks.log.mock.calls)).not.toMatch(/NEW|RT-/);
  });
});

describe("issuersMatch", () => {
  it("tolerates one trailing slash and URL spelling", () => {
    expect(
      issuersMatch("https://auth.example.com", "https://AUTH.example.com/"),
    ).toBe(true);
    expect(
      issuersMatch("https://a.example.com/", "https://b.example.com/"),
    ).toBe(false);
  });
});
