/**
 * `POST /oauth/introspect` requires a first-party credential.
 *
 * RFC 7662 §2.1 requires an introspection endpoint to authorize its callers.
 * This one authorized none: anyone who could reach the gateway could hand it a
 * token value and be told whether it was live, along with the token's `scope`,
 * `client_id` and `sub`. That is a validation oracle for a stolen or guessed
 * credential and a user-id disclosure on top.
 *
 * Gating it is only safe because the endpoint has no remaining consumer. The
 * one real caller was this gateway itself — `api-key-oauth.middleware.ts`
 * self-fetched it once per OAuth-authenticated MCP request — and that call was
 * replaced with an in-process `oauthRepository.getAccessToken` read. Nothing
 * else in the backend or frontend posts to it. `/oauth/revoke` is deliberately
 * NOT gated: revocation needs the token value to do anything, destroying a
 * credential is the safe direction to fail, and the public PKCE clients that
 * legitimately revoke hold no secret to present.
 *
 * This file drives the REAL gate against the real router, so it is what proves
 * the wiring; the other three token suites stub `./introspection-auth` out so
 * they can keep testing the branches behind it.
 */

import express from "express";
import { beforeEach, describe, expect, it, vi } from "vitest";

const loggerMock = {
  debug: vi.fn(),
  info: vi.fn(),
  warn: vi.fn(),
  error: vi.fn(),
};

vi.mock("@/utils/logger", () => ({ default: loggerMock }));

const validateApiKeyMock = vi.fn();

class ApiKeysRepositoryMock {
  validateApiKey = validateApiKeyMock;
}

const oauthRepositoryMock = {
  getAccessToken: vi.fn(),
  getByRefreshToken: vi.fn(),
  deleteAccessToken: vi.fn(),
  getClient: vi.fn(),
  getAuthCode: vi.fn(),
  deleteAuthCode: vi.fn(),
  setAccessToken: vi.fn(),
  // /oauth/revoke deletes under the owner's credential lock; armed in
  // beforeEach by armUserLockFakes (./user-lock-test-fakes).
  getRotatedRefreshToken: vi.fn(),
  revokeFamily: vi.fn(),
  withUserLock: vi.fn(),
  deleteByRefreshToken: vi.fn(),
};

const usersRepositoryMock = { isDisabled: vi.fn() };

vi.mock("../../db/repositories", () => ({
  oauthRepository: oauthRepositoryMock,
  usersRepository: usersRepositoryMock,
  ApiKeysRepository: ApiKeysRepositoryMock,
}));

const { default: tokenRouter } = await import("./token");
const { armUserLockFakes, FAKE_OAUTH_TX } = await import(
  "./user-lock-test-fakes"
);

const VALID_API_KEY = "sk_mt_a_first_party_key";
const LIVE_TOKEN = "mcp_token_a_real_previously_issued_token";
const CLIENT_ID = "mcp_client_test";
const USER_ID = "user-abc123";

/**
 * The limiter behind these endpoints is per-IP, module-scoped and counts
 * failures — and a refused-for-no-credential request IS a failure. A fresh
 * address per test keeps one test's refusals out of another's budget.
 */
let ipCounter = 0;

interface FakeRes {
  statusCode: number;
  body: Record<string, unknown> | undefined;
  headers: Record<string, string>;
  settled: Promise<void>;
  status(code: number): FakeRes;
  set(name: string, value: string): FakeRes;
  json(payload: Record<string, unknown>): FakeRes;
  send(): FakeRes;
}

function makeRes(): FakeRes {
  let settle: () => void;
  const settled = new Promise<void>((resolve) => {
    settle = resolve;
  });

  const res: FakeRes = {
    statusCode: 200,
    body: undefined,
    headers: {},
    settled,
    status(code) {
      res.statusCode = code;
      return res;
    },
    set(name, value) {
      res.headers[name.toLowerCase()] = value;
      return res;
    },
    json(payload) {
      res.body = payload;
      settle();
      return res;
    },
    send() {
      settle();
      return res;
    },
  };

  return res;
}

async function post(
  path: string,
  body: Record<string, unknown>,
  headers: Record<string, string> = {},
): Promise<FakeRes> {
  ipCounter += 1;
  const ip = `192.0.2.${ipCounter}`;

  const req = {
    method: "POST",
    url: path,
    originalUrl: path,
    baseUrl: "",
    path,
    body,
    headers,
    ip,
    socket: { remoteAddress: ip },
  } as unknown as express.Request;

  const res = makeRes();

  await new Promise<void>((resolve, reject) => {
    (tokenRouter as unknown as express.RequestHandler)(
      req,
      res as unknown as express.Response,
      (err?: unknown) => (err ? reject(err) : resolve()),
    );
    res.settled.then(resolve);
  });

  return res;
}

const liveAccessTokenRow = () => ({
  access_token: LIVE_TOKEN,
  refresh_token: "mcp_refresh_a_real_previously_issued_token",
  client_id: CLIENT_ID,
  user_id: USER_ID,
  scope: "mcp",
  expires_at: new Date(Date.now() + 60 * 60 * 1000),
  refresh_token_expires_at: new Date(Date.now() + 86400 * 1000),
  created_at: new Date(Date.now() - 60 * 1000),
});

beforeEach(() => {
  vi.clearAllMocks();
  usersRepositoryMock.isDisabled.mockResolvedValue(false);
  oauthRepositoryMock.getAccessToken.mockResolvedValue(liveAccessTokenRow());
  oauthRepositoryMock.getByRefreshToken.mockResolvedValue(null);
  oauthRepositoryMock.getRotatedRefreshToken.mockResolvedValue(null);
  armUserLockFakes(oauthRepositoryMock);
  validateApiKeyMock.mockImplementation(async (key: string) =>
    key === VALID_API_KEY
      ? { valid: true, user_id: USER_ID, key_uuid: "key-uuid" }
      : { valid: false },
  );
});

describe("POST /oauth/introspect — anonymous callers are refused", () => {
  it("answers 401 with a challenge when no credential is presented", async () => {
    const res = await post("/oauth/introspect", { token: LIVE_TOKEN });

    expect(res.statusCode).toBe(401);
    expect(res.body?.error).toBe("invalid_client");
    expect(res.headers["www-authenticate"]).toContain("Bearer");
  });

  it("does not answer the question it was asked", async () => {
    // The whole point: a refusal must not leak the answer. `active`, `sub`,
    // `client_id` and `scope` are exactly what an oracle would hand over.
    const res = await post("/oauth/introspect", { token: LIVE_TOKEN });

    expect(res.body).not.toHaveProperty("active");
    expect(res.body).not.toHaveProperty("sub");
    expect(res.body).not.toHaveProperty("client_id");
    expect(res.body).not.toHaveProperty("scope");
  });

  it("refuses before touching the token row", async () => {
    // An unauthenticated caller must not be able to make this endpoint do
    // database work, or the 401 is merely a different way to spend queries.
    await post("/oauth/introspect", { token: LIVE_TOKEN });
    expect(oauthRepositoryMock.getAccessToken).not.toHaveBeenCalled();
  });

  it("refuses an invalid or revoked API key", async () => {
    const res = await post(
      "/oauth/introspect",
      { token: LIVE_TOKEN },
      { "x-api-key": "sk_mt_not_a_real_key" },
    );

    expect(res.statusCode).toBe(401);
    // The second argument is the explicit IP-policy opt-in (migration 0041);
    // its contents are pinned in the IP-policy suite at the end of this file.
    expect(validateApiKeyMock).toHaveBeenCalledWith(
      "sk_mt_not_a_real_key",
      expect.objectContaining({ surface: "oauth_introspect" }),
    );
  });

  it("refuses an admin-plane (control-plane) key — the third data-plane surface", async () => {
    // Plane separation (migration 0038) is enforced inside validateApiKey, so
    // an admin-plane key reports { valid: false } here just like any credential
    // that is not a usable data-plane key, and the introspection gate refuses
    // it. This pins the third validateApiKey call site (alongside the two MCP
    // branches) so the plane rule cannot be bypassed through introspection.
    validateApiKeyMock.mockResolvedValueOnce({
      valid: false,
      admin_plane: true,
      key_uuid: "admin-plane-key-uuid",
    });

    const res = await post(
      "/oauth/introspect",
      { token: LIVE_TOKEN },
      { "x-api-key": "sk_mt_an_admin_plane_key" },
    );

    expect(res.statusCode).toBe(401);
    expect(res.body).not.toHaveProperty("active");
  });

  it("does not accept an OAuth access token as its own credential", async () => {
    // Presenting the very token under inspection must not authorize the
    // inspection: that would leave the oracle open to anyone already holding
    // one stolen credential, which is the threat the gate exists for.
    const res = await post(
      "/oauth/introspect",
      { token: LIVE_TOKEN },
      { authorization: `Bearer ${LIVE_TOKEN}` },
    );

    expect(res.statusCode).toBe(401);
  });
});

describe("POST /oauth/introspect — a first-party key still works", () => {
  it("accepts X-API-Key and answers the introspection", async () => {
    const res = await post(
      "/oauth/introspect",
      { token: LIVE_TOKEN },
      { "x-api-key": VALID_API_KEY },
    );

    expect(res.statusCode).toBe(200);
    expect(res.body?.active).toBe(true);
    expect(res.body?.client_id).toBe(CLIENT_ID);
    expect(res.body?.sub).toBe(USER_ID);
  });

  it("accepts the same key as an Authorization bearer", async () => {
    const res = await post(
      "/oauth/introspect",
      { token: LIVE_TOKEN },
      { authorization: `Bearer ${VALID_API_KEY}` },
    );

    expect(res.statusCode).toBe(200);
    expect(res.body?.active).toBe(true);
  });

  it("still reports a disabled account's token as inactive", async () => {
    // The `users.disabled` control (migration 0027) sits behind the gate and
    // must survive it: an authorized caller asking about a locked-out
    // account's token gets `active: false`, not the token's details.
    //
    // The presenting key belongs to a different, enabled account: a disabled
    // key OWNER is refused earlier (see the disabled-owner suite below), so
    // this isolates the token-owner check.
    validateApiKeyMock.mockResolvedValueOnce({
      valid: true,
      user_id: "an-enabled-key-owner",
      key_uuid: "key-uuid",
    });
    usersRepositoryMock.isDisabled.mockImplementation(
      async (id: string) => id === USER_ID,
    );

    const res = await post(
      "/oauth/introspect",
      { token: LIVE_TOKEN },
      { "x-api-key": VALID_API_KEY },
    );

    expect(res.statusCode).toBe(200);
    expect(res.body).toEqual({ active: false });
  });
});

describe("POST /oauth/introspect — a key whose owner is disabled", () => {
  it("is refused with the generic 403 and never reaches the token row", async () => {
    // The data plane refuses a key whose owner is locked out
    // (findDisabledIdentity); the introspection gate applies the same check.
    usersRepositoryMock.isDisabled.mockImplementation(
      async (id: string) => id === USER_ID,
    );

    const res = await post(
      "/oauth/introspect",
      { token: LIVE_TOKEN },
      { "x-api-key": VALID_API_KEY },
    );

    expect(res.statusCode).toBe(403);
    expect(res.body).toEqual({
      error: "access_denied",
      error_description: expect.any(String),
    });
    expect(res.body).not.toHaveProperty("active");
    expect(oauthRepositoryMock.getAccessToken).not.toHaveBeenCalled();
  });

  it("is refused when the account the key acts as is disabled", async () => {
    validateApiKeyMock.mockResolvedValueOnce({
      valid: true,
      user_id: USER_ID,
      key_uuid: "key-uuid",
      endpoint_uuid: "endpoint-uuid",
      acts_as_user_id: "acted-as-user",
    });
    usersRepositoryMock.isDisabled.mockImplementation(
      async (id: string) => id === "acted-as-user",
    );

    const res = await post(
      "/oauth/introspect",
      { token: LIVE_TOKEN },
      { "x-api-key": VALID_API_KEY },
    );

    expect(res.statusCode).toBe(403);
    expect(oauthRepositoryMock.getAccessToken).not.toHaveBeenCalled();
  });

  it("still serves a key with no owner (a public key has no account)", async () => {
    validateApiKeyMock.mockResolvedValueOnce({
      valid: true,
      user_id: null,
      key_uuid: "public-key-uuid",
    });

    const res = await post(
      "/oauth/introspect",
      { token: LIVE_TOKEN },
      { "x-api-key": VALID_API_KEY },
    );

    expect(res.statusCode).toBe(200);
    expect(res.body?.active).toBe(true);
    expect(usersRepositoryMock.isDisabled).not.toHaveBeenCalledWith(null);
  });
});

describe("POST /oauth/introspect — the token parameter", () => {
  it.each([
    ["a number", 12345],
    ["an object", { a: 1 }],
    ["an array", ["mcp_token_x"]],
    ["an empty string", ""],
    ["a boolean", true],
  ])("answers 400 invalid_request for %s, not 500", async (_name, token) => {
    const res = await post(
      "/oauth/introspect",
      { token } as Record<string, unknown>,
      { "x-api-key": VALID_API_KEY },
    );

    expect(res.statusCode).toBe(400);
    expect(res.body?.error).toBe("invalid_request");
    expect(oauthRepositoryMock.getAccessToken).not.toHaveBeenCalled();
  });
});

describe("POST /oauth/introspect — an expired access token", () => {
  it("answers inactive and leaves the row, and its refresh token, alone", async () => {
    oauthRepositoryMock.getAccessToken.mockResolvedValue({
      ...liveAccessTokenRow(),
      expires_at: new Date(Date.now() - 60 * 1000),
    });

    const res = await post(
      "/oauth/introspect",
      { token: LIVE_TOKEN },
      { "x-api-key": VALID_API_KEY },
    );

    expect(res.statusCode).toBe(200);
    expect(res.body).toEqual({ active: false });
    expect(oauthRepositoryMock.deleteAccessToken).not.toHaveBeenCalled();
  });
});

describe("POST /oauth/revoke — deliberately left public", () => {
  it("revokes without any API key", async () => {
    // Public PKCE clients have no secret to present, and RFC 7009 revocation
    // already requires the token value. Gating this would break revocation for
    // the clients least able to protect a token in the first place.
    const res = await post("/oauth/revoke", { token: LIVE_TOKEN });

    expect(res.statusCode).toBe(200);
    expect(oauthRepositoryMock.deleteAccessToken).toHaveBeenCalledWith(
      LIVE_TOKEN,
      FAKE_OAUTH_TX,
    );
  });
});

describe("POST /oauth/introspect: API-key IP policy (migration 0041)", () => {
  it("passes the explicit IP-policy opt-in with CF-Connecting-IP, never req.ip", async () => {
    await post(
      "/oauth/introspect",
      { token: LIVE_TOKEN },
      { "x-api-key": VALID_API_KEY, "cf-connecting-ip": "203.0.113.77" },
    );

    expect(validateApiKeyMock).toHaveBeenCalledTimes(1);
    const [, ipCheck] = validateApiKeyMock.mock.calls[0];
    expect(ipCheck).toMatchObject({
      clientIp: "203.0.113.77",
      surface: "oauth_introspect",
      target: { type: "oauth_route", id: "introspect" },
    });
  });

  it("answers 403 with the generic refusal for an IP-denied key and reads no token row", async () => {
    validateApiKeyMock.mockResolvedValue({
      valid: false,
      ip_denied: true,
      key_uuid: "key-uuid",
    });

    const res = await post(
      "/oauth/introspect",
      { token: LIVE_TOKEN },
      { "x-api-key": VALID_API_KEY, "cf-connecting-ip": "203.0.113.78" },
    );

    expect(res.statusCode).toBe(403);
    expect(res.body).toEqual({
      error: "access_denied",
      error_description:
        "This credential is not currently permitted to access this gateway.",
    });
    expect(res.body).not.toHaveProperty("active");
    expect(oauthRepositoryMock.getAccessToken).not.toHaveBeenCalled();
  });

  it("does NOT count an IP denial toward the failed-lookup limiter", async () => {
    // The limiter refuses at 20 recorded failures per source. Thirty IP
    // denials from ONE source must all still be answered 403 (none counted),
    // and a valid request from that same source must then be served, not 429.
    validateApiKeyMock.mockResolvedValue({
      valid: false,
      ip_denied: true,
      key_uuid: "key-uuid",
    });
    const sameSource = (headers: Record<string, string>) => {
      // post() rotates req.ip per call; pin it so every attempt lands in one
      // limiter bucket, which is the case the limiter exists for.
      ipCounter = 199;
      return post("/oauth/introspect", { token: LIVE_TOKEN }, headers);
    };
    for (let i = 0; i < 30; i += 1) {
      const res = await sameSource({ "x-api-key": VALID_API_KEY });
      expect(res.statusCode).toBe(403);
    }

    validateApiKeyMock.mockImplementation(async () => ({
      valid: true,
      user_id: USER_ID,
      key_uuid: "key-uuid",
    }));
    const served = await sameSource({ "x-api-key": VALID_API_KEY });
    expect(served.statusCode).toBe(200);
    expect(served.body?.active).toBe(true);
  });
});
