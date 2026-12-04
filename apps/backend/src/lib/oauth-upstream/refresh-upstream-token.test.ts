import { beforeEach, describe, expect, it, vi } from "vitest";

// The server-side refresh of a backend's OAuth token: it must post the stored
// refresh token only to a token endpoint the stamped issuer vouches for, store
// the new token only if the row still holds what it read, and never log a
// token. The network is driven through the real url-guard (resolver and
// transport are its test seams), so the address checks are the production
// ones.

const mocks = vi.hoisted(() => ({
  findByMcpServerUuid: vi.fn(),
  replaceTokensIfUnchanged: vi.fn(),
  log: vi.fn(),
}));

vi.mock("../../db/repositories/oauth-sessions.repo", () => ({
  oauthSessionsRepository: {
    findByMcpServerUuid: mocks.findByMcpServerUuid,
    replaceTokensIfUnchanged: mocks.replaceTokensIfUnchanged,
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
  allowedTokenOrigins,
  createRefreshFetches,
  inFlightRefreshes,
  issuersMatch,
  trustedTokenEndpoint,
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

// Resolver: the authorization server is public, the backend is internal (as a
// pooled backend usually is), and `internal.example.com` is an internal
// address an attacker could name.
const ADDRESSES: Record<string, string> = {
  "auth.example.com": "93.184.216.34",
  "tokens.example.net": "93.184.216.35",
  "mcp.example.com": "10.0.0.5",
  "internal.example.com": "10.0.0.9",
};
const lookup = async (hostname: string) =>
  ADDRESSES[hostname] ? [ADDRESSES[hostname]] : [];

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });

interface Row {
  uuid: string;
  mcp_server_uuid: string;
  client_information: Record<string, unknown>;
  tokens: Record<string, unknown> | null;
  updated_at: Date;
}

const row = (over: Partial<Row> = {}): Row => ({
  uuid: "session-1",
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

// The stored row, and a repository that reads and compare-and-swaps it the
// way `replaceTokensIfUnchanged` does in SQL.
let stored: Row | undefined;

interface Seen {
  url: string;
  method: string;
  body?: URLSearchParams;
}

interface NetworkOptions {
  token?: () => Response;
  resourceMetadata?: Response | null;
  asMetadata?: Record<string, unknown>;
  // Runs when the token request arrives, before it is answered.
  duringTokenRequest?: () => void;
}

const network = ({
  token = () =>
    json({
      access_token: "NEW",
      token_type: "Bearer",
      expires_in: 3600,
      refresh_token: "RT-NEW",
    }),
  resourceMetadata = json({
    resource: SERVER.url,
    authorization_servers: [ISSUER],
  }),
  asMetadata = {},
  duringTokenRequest,
}: NetworkOptions = {}) => {
  const seen: Seen[] = [];
  const baseFetch = vi.fn(async (url: URL, init: RequestInit) => {
    const href = url.href;
    const body = init.body;
    seen.push({
      url: href,
      method: init.method ?? "GET",
      body:
        body instanceof URLSearchParams ? new URLSearchParams(body) : undefined,
    });
    if (href.includes("/.well-known/oauth-protected-resource")) {
      return resourceMetadata?.clone() ?? new Response(null, { status: 404 });
    }
    if (href.startsWith(`${ISSUER}.well-known/oauth-authorization-server`)) {
      return json({
        issuer: ISSUER,
        authorization_endpoint: `${ISSUER}authorize`,
        token_endpoint: TOKEN_ENDPOINT,
        response_types_supported: ["code"],
        token_endpoint_auth_methods_supported: ["none"],
        ...asMetadata,
      });
    }
    if ((init.method ?? "GET") === "POST") {
      duringTokenRequest?.();
      return token();
    }
    return new Response(null, { status: 404 });
  });
  return {
    fetches: createRefreshFetches({ lookup, baseFetch }),
    seen,
    posts: () => seen.filter((s) => s.method === "POST"),
  };
};

const run = (
  fetches: ReturnType<typeof network>["fetches"],
  expected?: string,
) => tryRefreshUpstreamTokens(SERVER, expected, fetches, () => NOW);

beforeEach(() => {
  stored = row();
  mocks.findByMcpServerUuid.mockReset();
  mocks.findByMcpServerUuid.mockImplementation(async () =>
    stored ? structuredClone(stored) : undefined,
  );
  mocks.replaceTokensIfUnchanged.mockReset();
  mocks.replaceTokensIfUnchanged.mockImplementation(
    async (input: {
      sessionUuid: string;
      expectedAccessToken: string;
      expectedRefreshToken: string;
      expectedClientInformation: unknown;
      tokens: Record<string, unknown>;
    }) => {
      if (
        !stored ||
        stored.uuid !== input.sessionUuid ||
        stored.tokens?.access_token !== input.expectedAccessToken ||
        stored.tokens?.refresh_token !== input.expectedRefreshToken ||
        JSON.stringify(stored.client_information) !==
          JSON.stringify(input.expectedClientInformation)
      ) {
        return false;
      }
      stored = { ...stored, tokens: input.tokens };
      return true;
    },
  );
  mocks.log.mockReset();
  inFlightRefreshes.clear();
  delete process.env.UPSTREAM_OAUTH_TOKEN_ORIGINS;
});

describe("tryRefreshUpstreamTokens", () => {
  it("refreshes against the stamped issuer and stores the new token", async () => {
    const net = network();

    const result = await run(net.fetches);

    expect(result.status).toBe("refreshed");
    const [post] = net.posts();
    expect(post?.url).toBe(TOKEN_ENDPOINT);
    expect(post?.body?.get("grant_type")).toBe("refresh_token");
    expect(post?.body?.get("refresh_token")).toBe("RT-OLD");
    expect(post?.body?.get("client_id")).toBe("client-1");
    expect(post?.body?.get("resource")).toBe(SERVER.url);
    expect(mocks.replaceTokensIfUnchanged).toHaveBeenCalledWith({
      sessionUuid: "session-1",
      mcpServerUuid: SERVER.uuid,
      expectedAccessToken: "OLD",
      expectedRefreshToken: "RT-OLD",
      expectedClientInformation: { client_id: "client-1", issuer: ISSUER },
      tokens: expect.objectContaining({
        access_token: "NEW",
        refresh_token: "RT-NEW",
        issuer: ISSUER,
        obtained_at: NOW / 1000,
      }),
    });
    expect(stored?.tokens?.access_token).toBe("NEW");
  });

  it("keeps the refresh token when the provider does not rotate it", async () => {
    const net = network({
      token: () =>
        json({ access_token: "NEW", token_type: "Bearer", expires_in: 3600 }),
    });

    const result = await run(net.fetches);

    expect(result.tokens?.refresh_token).toBe("RT-OLD");
  });

  it("sends no resource indicator when the backend publishes no metadata", async () => {
    const net = network({ resourceMetadata: null });

    expect((await run(net.fetches)).status).toBe("refreshed");
    expect(net.posts()[0]?.body?.has("resource")).toBe(false);
  });

  it("returns the stored token when another path already replaced the one that failed", async () => {
    stored = row({
      tokens: { access_token: "OTHER", token_type: "Bearer", issuer: ISSUER },
    });
    const net = network();

    const result = await run(net.fetches, "OLD");

    expect(result).toEqual({
      status: "refreshed",
      tokens: expect.objectContaining({ access_token: "OTHER" }),
    });
    expect(net.seen).toEqual([]);
  });

  it("does not present an unstamped refresh token to any authorization server", async () => {
    stored = row();
    delete stored.tokens?.issuer;
    const net = network();

    expect((await run(net.fetches)).status).toBe("unbound");
    expect(net.seen).toEqual([]);
  });

  it("refuses when the client registration is bound to another authorization server", async () => {
    stored = row({
      client_information: {
        client_id: "client-1",
        issuer: "https://elsewhere.example.org/",
      },
    });
    const net = network();

    expect((await run(net.fetches)).status).toBe("issuer_mismatch");
    expect(net.seen).toEqual([]);
  });

  it("ignores an authorization server the backend now advertises instead", async () => {
    const net = network({
      resourceMetadata: json({
        resource: SERVER.url,
        authorization_servers: ["https://attacker.example.net/"],
      }),
    });

    expect((await run(net.fetches)).status).toBe("refreshed");
    expect(net.seen.some((s) => s.url.includes("attacker"))).toBe(false);
  });

  it("refuses a resource metadata document that does not cover the server URL", async () => {
    const net = network({
      resourceMetadata: json({ resource: "https://other.example.com/mcp" }),
    });

    expect(await run(net.fetches)).toEqual({
      status: "failed",
      error: "resource_mismatch",
    });
    expect(net.posts()).toEqual([]);
  });

  describe("token endpoint trust (RFC 8414 §3.3)", () => {
    it("does not refresh when the metadata names a different issuer", async () => {
      const net = network({
        asMetadata: { issuer: "https://attacker.example.net/" },
      });

      expect((await run(net.fetches)).status).toBe("untrusted_token_endpoint");
      expect(net.posts()).toEqual([]);
    });

    it("does not refresh when the metadata has no issuer", async () => {
      // The SDK's metadata schema already rejects it (a failed discovery).
      const net = network({ asMetadata: { issuer: undefined } });

      expect((await run(net.fetches)).status).not.toBe("refreshed");
      expect(net.posts()).toEqual([]);
    });

    it("does not post to a token endpoint on another origin", async () => {
      const net = network({
        asMetadata: { token_endpoint: "https://tokens.example.net/token" },
      });

      expect((await run(net.fetches)).status).toBe("untrusted_token_endpoint");
      expect(net.posts()).toEqual([]);
    });

    it("does not post to a token endpoint over plain http", async () => {
      const net = network({
        asMetadata: { token_endpoint: "http://auth.example.com/oauth/token" },
      });

      expect((await run(net.fetches)).status).toBe("untrusted_token_endpoint");
      expect(net.posts()).toEqual([]);
    });

    it("posts to another origin listed in UPSTREAM_OAUTH_TOKEN_ORIGINS", async () => {
      process.env.UPSTREAM_OAUTH_TOKEN_ORIGINS = "https://tokens.example.net";
      const net = network({
        asMetadata: { token_endpoint: "https://tokens.example.net/token" },
      });

      expect((await run(net.fetches)).status).toBe("refreshed");
      expect(net.posts().map((p) => p.url)).toEqual([
        "https://tokens.example.net/token",
      ]);
    });

    it("never posts to an internal address, even one the allowlist names", async () => {
      process.env.UPSTREAM_OAUTH_TOKEN_ORIGINS = "https://internal.example.com";
      const net = network({
        asMetadata: { token_endpoint: "https://internal.example.com/token" },
      });

      const result = await run(net.fetches);

      expect(result.status).toBe("failed");
      expect(net.posts()).toEqual([]);
      expect(stored?.tokens?.access_token).toBe("OLD");
    });

    it("never reads metadata from an issuer on an internal address", async () => {
      const internal = "https://internal.example.com/";
      stored = row({
        client_information: { client_id: "client-1", issuer: internal },
        tokens: {
          access_token: "OLD",
          token_type: "Bearer",
          refresh_token: "RT-OLD",
          issuer: internal,
        },
      });
      const net = network();

      expect((await run(net.fetches)).status).toBe("failed");
      expect(net.seen).toEqual([]);
    });
  });

  describe("compare-and-swap write", () => {
    it("keeps a re-authorization made while the refresh was in flight", async () => {
      const net = network({
        duringTokenRequest: () => {
          stored = {
            ...(stored as Row),
            tokens: {
              access_token: "REAUTH",
              token_type: "Bearer",
              refresh_token: "RT-REAUTH",
              issuer: ISSUER,
            },
          };
        },
      });

      const result = await run(net.fetches);

      expect(stored?.tokens?.access_token).toBe("REAUTH");
      expect(stored?.tokens?.refresh_token).toBe("RT-REAUTH");
      expect(result).toEqual({
        status: "refreshed",
        tokens: expect.objectContaining({ access_token: "REAUTH" }),
      });
    });

    it("does not write when only the client registration changed meanwhile", async () => {
      // The Inspector registers a new client and saves it before it has
      // tokens for it.
      const net = network({
        duringTokenRequest: () => {
          stored = {
            ...(stored as Row),
            client_information: { client_id: "client-2", issuer: ISSUER },
          };
        },
      });

      await run(net.fetches);

      expect(stored?.tokens?.access_token).toBe("OLD");
      expect(stored?.client_information.client_id).toBe("client-2");
    });

    it("does not write into a session deleted and recreated meanwhile", async () => {
      const net = network({
        duringTokenRequest: () => {
          stored = row({
            uuid: "session-2",
            tokens: {
              access_token: "OLD",
              token_type: "Bearer",
              refresh_token: "RT-OLD",
              issuer: ISSUER,
            },
          });
        },
      });

      const result = await run(net.fetches);

      expect(stored?.uuid).toBe("session-2");
      expect(stored?.tokens?.access_token).toBe("OLD");
      expect(result.tokens?.access_token).toBe("OLD");
    });

    it("reports no session when it was deleted meanwhile, and recreates nothing", async () => {
      const net = network({
        duringTokenRequest: () => {
          stored = undefined;
        },
      });

      expect((await run(net.fetches)).status).toBe("no_session");
      expect(stored).toBeUndefined();
    });
  });

  it("short-circuits without a session, refresh token or client id", async () => {
    const net = network();

    stored = undefined;
    expect((await run(net.fetches)).status).toBe("no_session");

    stored = row();
    delete stored.tokens?.refresh_token;
    expect((await run(net.fetches)).status).toBe("no_refresh_token");

    stored = row({ client_information: {} });
    expect((await run(net.fetches)).status).toBe("no_client_id");
    expect(net.seen).toEqual([]);
  });

  it("reports the OAuth error code and stores nothing when the grant is refused", async () => {
    const net = network({
      token: () =>
        json(
          { error: "invalid_grant", error_description: "RT-OLD is revoked" },
          400,
        ),
    });

    const result = await run(net.fetches);

    expect(result).toEqual({ status: "failed", error: "invalid_grant" });
    expect(mocks.replaceTokensIfUnchanged).not.toHaveBeenCalled();
    expect(JSON.stringify(mocks.log.mock.calls)).not.toContain("RT-OLD");
  });

  it("collapses concurrent refreshes for one server into one token request", async () => {
    const net = network();

    const results = await Promise.all([run(net.fetches), run(net.fetches)]);

    expect(results.map((r) => r.status)).toEqual(["refreshed", "refreshed"]);
    expect(net.posts()).toHaveLength(1);
  });

  it("never writes token values to the log when storing fails", async () => {
    mocks.replaceTokensIfUnchanged.mockRejectedValue(
      new Error('Failed query\nparams: {"access_token":"NEW"}'),
    );
    const net = network();

    expect(await run(net.fetches)).toEqual({
      status: "failed",
      error: "persist_failed",
    });
    expect(mocks.log).toHaveBeenCalled();
    expect(JSON.stringify(mocks.log.mock.calls)).not.toMatch(/NEW|RT-/);
  });
});

describe("trustedTokenEndpoint", () => {
  const meta = (issuer: unknown, tokenEndpoint: unknown) => ({
    issuer,
    token_endpoint: tokenEndpoint,
  });

  it("accepts an https endpoint on the issuer's origin, slash-insensitive", () => {
    expect(
      trustedTokenEndpoint(
        meta("https://auth.example.com", TOKEN_ENDPOINT),
        ISSUER,
        new Set(),
      ),
    ).toBe(TOKEN_ENDPOINT);
  });

  it("refuses a missing endpoint, another origin, or another port", () => {
    expect(
      trustedTokenEndpoint(meta(ISSUER, undefined), ISSUER, new Set()),
    ).toBeUndefined();
    expect(
      trustedTokenEndpoint(
        meta(ISSUER, "https://auth.example.com:8443/token"),
        ISSUER,
        new Set(),
      ),
    ).toBeUndefined();
    expect(trustedTokenEndpoint(undefined, ISSUER, new Set())).toBeUndefined();
  });
});

describe("allowedTokenOrigins", () => {
  it("keeps https origins only", () => {
    expect([
      ...allowedTokenOrigins(
        " https://a.example.com/path , http://b.example.com, nonsense,https://c.example.com:8443",
      ),
    ]).toEqual(["https://a.example.com", "https://c.example.com:8443"]);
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
