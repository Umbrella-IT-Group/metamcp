/**
 * What an ANONYMOUS caller can learn from, and reach through, `/metamcp`.
 *
 * Two defects on the same surface, found by reading this fork's source rather
 * than by probing it, and fixed together because they compose into one
 * capability: map the estate, then walk in.
 *
 * CONDITION 1 (`api-key-oauth.middleware`) used to `next()` an endpoint whose
 * `enable_api_key_auth` and `enable_oauth` were both off, which published that
 * namespace's whole tool set with no credential, no audit actor and no rate
 * limit, off a pair of checkboxes. It now refuses unless the deployment says
 * `ALLOW_UNAUTHENTICATED_ENDPOINTS=true`.
 *
 * `lookup-endpoint-middleware` used to answer an unknown endpoint name with
 * `404 No endpoint found with name: <name>` while a real one continued to a
 * 401, and that 401 named the endpoint's auth mode. Together: a free
 * does-this-exist oracle plus a fingerprint of the door, at any rate the
 * caller liked. Every response an anonymous caller can obtain is now the same
 * response.
 *
 * Driven as real express middleware against fake req/res, the same way
 * `api-key-disabled-account.test.ts` does it, because the repositories reach
 * `db/index`, which throws without DATABASE_URL. The suites from "over HTTP"
 * down run both middlewares behind a real socket in their production order, so
 * status, body and headers are what a client receives.
 */

import type { Server } from "node:http";
import type { AddressInfo } from "node:net";

import { DatabaseEndpoint } from "@repo/zod-types";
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

const {
  validateApiKeyMock,
  isDisabledMock,
  findRoleByIdMock,
  hasEndpointGrantMock,
  getAccessTokenMock,
  findByNameMock,
  loggerMock,
} = vi.hoisted(() => ({
  validateApiKeyMock: vi.fn(),
  isDisabledMock: vi.fn(),
  findRoleByIdMock: vi.fn(),
  hasEndpointGrantMock: vi.fn(),
  getAccessTokenMock: vi.fn(),
  findByNameMock: vi.fn(),
  loggerMock: {
    debug: vi.fn(),
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
  },
}));

vi.mock("@/utils/logger", () => ({ default: loggerMock }));

vi.mock("../db/repositories/api-keys.repo", () => ({
  ApiKeysRepository: class {
    validateApiKey = validateApiKeyMock;
  },
}));

vi.mock("../db/repositories/users.repo", () => ({
  usersRepository: {
    isDisabled: isDisabledMock,
    findRoleById: findRoleByIdMock,
  },
}));

vi.mock("../db/repositories/oauth.repo", () => ({
  oauthRepository: { getAccessToken: getAccessTokenMock },
}));

// The access-group gate (migration 0033) reaches `access-groups.repo` from
// `lib/endpoint-access-control`, which puts it on this middleware's module-load
// import chain and therefore on db/index — same reason oauth.repo is mocked
// above. Only the restricted endpoint of the HTTP suites ever reaches it.
vi.mock("../db/repositories/access-groups.repo", () => ({
  accessGroupsRepository: { hasEndpointGrant: hasEndpointGrantMock },
}));

vi.mock("../db/repositories/endpoints.repo", () => ({
  endpointsRepository: { findByName: findByNameMock },
}));

const { authenticateApiKey, __resetUnauthenticatedEndpointWarnings } =
  await import("./api-key-oauth.middleware");
const { createLookupEndpoint, lookupEndpoint, __resetEndpointProbeReporting } =
  await import("./lookup-endpoint-middleware");
const { auditContextMiddleware } = await import("./audit-context.middleware");
const { AuthRateLimiter } = await import("../lib/auth-rate-limiter");
const { __resetEndpointAccessCacheForTesting } = await import(
  "../lib/endpoint-access-control"
);
const { setAuditSinkForTesting } = await import("@/lib/audit/audit-emitter");
const { __resetAnonymousDenialBudgetForTesting } = await import(
  "@/lib/audit/anonymous-denial-budget"
);

const ENDPOINT_UUID = "11111111-1111-4111-8111-111111111111";
const API_KEY = "sk_mt_livekey000000";

const makeEndpoint = (
  overrides: Partial<DatabaseEndpoint> = {},
): DatabaseEndpoint => ({
  uuid: ENDPOINT_UUID,
  name: "autotask",
  description: null,
  namespace_uuid: "33333333-3333-4333-8333-333333333333",
  enable_api_key_auth: true,
  require_scoped_api_key: false,
  enable_oauth: false,
  // Access-group gate off (migration 0033 default), so these fixtures keep
  // asserting pre-0033 behaviour exactly.
  restricted: false,
  created_at: new Date("2026-07-01T00:00:00Z"),
  updated_at: new Date("2026-07-01T00:00:00Z"),
  user_id: null,
  ...overrides,
});

interface FakeRes {
  statusCode: number;
  body: Record<string, unknown> | undefined;
  headers: Record<string, string>;
  status(code: number): FakeRes;
  json(payload: Record<string, unknown>): FakeRes;
  set(name: string, value: string): FakeRes;
}

function makeRes(): FakeRes {
  const res: FakeRes = {
    statusCode: 200,
    body: undefined,
    headers: {},
    status(code) {
      res.statusCode = code;
      return res;
    },
    json(payload) {
      res.body = payload;
      return res;
    },
    set(name, value) {
      res.headers[name] = value;
      return res;
    },
  };
  return res;
}

// Unique per request so the middleware's in-memory failed-attempt rate limiter
// (module scope, shared process-wide) can never let one test's traffic fail
// another's.
let ipCounter = 0;

function makeReq(options: {
  endpoint?: DatabaseEndpoint;
  endpointName?: string;
  headers?: Record<string, string>;
  auditClientIp?: string;
}): express.Request {
  ipCounter += 1;
  const endpointName =
    options.endpointName ?? options.endpoint?.name ?? "autotask";
  return {
    method: "POST",
    url: "/mcp",
    // What Express hands a route under `app.use("/metamcp", ...)`. The 401's
    // `resource_metadata` is built from these two, so without them every
    // challenge here would take the unscoped fallback and the comparisons
    // below would never see the path-scoped URL a real request gets.
    baseUrl: "/metamcp",
    path: `/${endpointName}/mcp`,
    headers: options.headers ?? {},
    query: {},
    params: { endpoint_name: endpointName },
    protocol: "https",
    get: () => "mcp.example.com",
    ip: `10.0.0.${ipCounter}`,
    socket: { remoteAddress: `10.0.0.${ipCounter}` },
    auditClientIp: options.auditClientIp,
    endpoint: options.endpoint,
    endpointName: options.endpoint?.name,
    namespaceUuid: options.endpoint?.namespace_uuid,
  } as unknown as express.Request;
}

/** Run authenticateApiKey once: was the request SERVED, and what came back? */
async function authenticate(options: {
  endpoint?: DatabaseEndpoint;
  headers?: Record<string, string>;
}): Promise<{ served: boolean; res: FakeRes }> {
  const req = makeReq(options);
  const res = makeRes();
  let served = false;
  await authenticateApiKey(req, res as unknown as express.Response, () => {
    served = true;
  });
  return { served, res };
}

/** Run a lookup middleware once against a name. */
async function lookup(options: {
  endpointName: string;
  auditClientIp?: string;
  middleware?: ReturnType<typeof createLookupEndpoint>;
}): Promise<{ served: boolean; res: FakeRes }> {
  const req = makeReq(options);
  const res = makeRes();
  let served = false;
  const middleware = options.middleware ?? createLookupEndpoint();
  await middleware(req, res as unknown as express.Response, () => {
    served = true;
  });
  return { served, res };
}

/**
 * A response as an anonymous caller can compare it. `timestamp` is dropped
 * because it is a clock reading, not a signal about the endpoint; every
 * assertion that uses this also asserts a timestamp was present.
 */
function comparable(res: FakeRes) {
  const { timestamp: _timestamp, ...rest } = res.body ?? {};
  return { status: res.statusCode, headers: res.headers, body: rest };
}

beforeEach(() => {
  vi.clearAllMocks();
  __resetUnauthenticatedEndpointWarnings();
  __resetEndpointProbeReporting();
  delete process.env.ALLOW_UNAUTHENTICATED_ENDPOINTS;
  isDisabledMock.mockResolvedValue(false);
});

afterEach(() => {
  delete process.env.ALLOW_UNAUTHENTICATED_ENDPOINTS;
});

describe("CONDITION 1: an endpoint with both auth toggles off", () => {
  const bothOff = () =>
    makeEndpoint({ enable_api_key_auth: false, enable_oauth: false });

  it("is REFUSED with a 401 when ALLOW_UNAUTHENTICATED_ENDPOINTS is unset", async () => {
    const { served, res } = await authenticate({ endpoint: bothOff() });

    expect(served).toBe(false);
    expect(res.statusCode).toBe(401);
    expect(res.body).toMatchObject({ error: "authentication_required" });
  });

  it.each(["false", "1", "yes", "TRUE", "True", ""])(
    "stays refused when the flag is %o rather than the exact string true",
    async (value) => {
      process.env.ALLOW_UNAUTHENTICATED_ENDPOINTS = value;

      const { served, res } = await authenticate({ endpoint: bothOff() });

      // A gate that removes authentication must not be openable by a
      // near-miss spelling.
      expect(served).toBe(false);
      expect(res.statusCode).toBe(401);
    },
  );

  it("is served without authentication when the flag is exactly true", async () => {
    process.env.ALLOW_UNAUTHENTICATED_ENDPOINTS = "true";

    const { served, res } = await authenticate({ endpoint: bothOff() });

    expect(served).toBe(true);
    expect(res.statusCode).toBe(200);
  });

  it.each(["true", undefined])(
    "a restricted endpoint is REFUSED with the same 401, even when the flag is %o",
    async (flag) => {
      if (flag !== undefined) {
        process.env.ALLOW_UNAUTHENTICATED_ENDPOINTS = flag;
      }
      const restricted = makeEndpoint({
        enable_api_key_auth: false,
        enable_oauth: false,
        restricted: true,
      });

      const { served, res } = await authenticate({ endpoint: restricted });
      const open = await authenticate({ endpoint: bothOff() });

      // Restriction is an access-group rule and there is no caller to judge,
      // so the anonymous branch is never taken. The refusal is the one every
      // other unauthenticated endpoint gets: same status, body and headers.
      expect(served).toBe(false);
      expect(res.statusCode).toBe(401);
      expect(res.body).toMatchObject({ error: "authentication_required" });
      if (flag === undefined) {
        expect(comparable(res)).toEqual(comparable(open.res));
      }
    },
  );

  it("names the endpoint in a warning so the misconfiguration is visible", async () => {
    await authenticate({ endpoint: bothOff() });

    const warned = loggerMock.warn.mock.calls.map(String).join("\n");
    expect(warned).toContain("autotask");
    expect(warned).toContain(ENDPOINT_UUID);
    expect(warned).toContain("NO authentication configured");
  });

  it("warns once per endpoint rather than once per request", async () => {
    // The refused endpoint is unauthenticated, so the caller sets the request
    // rate. One warning per request would hand them the log file.
    await authenticate({ endpoint: bothOff() });
    await authenticate({ endpoint: bothOff() });
    await authenticate({ endpoint: bothOff() });

    expect(loggerMock.warn).toHaveBeenCalledTimes(1);
  });

  it("does not refuse an endpoint that HAS authentication configured", async () => {
    // The guard must not be satisfiable by refusing everyone.
    validateApiKeyMock.mockResolvedValue({
      valid: true,
      user_id: null,
      key_uuid: "44444444-4444-4444-8444-444444444444",
    });

    const { served } = await authenticate({
      endpoint: makeEndpoint({ enable_api_key_auth: true }),
      headers: { "x-api-key": API_KEY },
    });

    expect(served).toBe(true);
  });
});

describe("endpoint-name enumeration: every anonymous answer is the same answer", () => {
  it("answers an unknown name exactly as it answers an unauthenticated real one", async () => {
    // Compared at the SAME request URL, with only the database's answer
    // changed, because that is the oracle: the 401's `resource_metadata` is
    // the path-scoped discovery URL (RFC 9728 §5.1), built from the request
    // path, so two different names differ by the name they asked for and
    // nothing else, whether or not either exists.
    //
    // The real endpoint, unauthenticated. This is what a connector sees on its
    // first request, and it is the shape everything else must match.
    findByNameMock.mockResolvedValue(makeEndpoint({ enable_oauth: true }));
    const realLookup = await lookup({ endpointName: "autotask" });
    expect(realLookup.served).toBe(true);
    const real = await authenticate({
      endpoint: makeEndpoint({ enable_oauth: true }),
    });

    // The same name, now absent from the table.
    findByNameMock.mockResolvedValue(undefined);
    const invented = await lookup({ endpointName: "autotask" });

    expect(invented.served).toBe(false);
    expect(comparable(invented.res)).toEqual(comparable(real.res));
    expect(invented.res.body?.timestamp).toEqual(expect.any(String));
    expect(real.res.body?.timestamp).toEqual(expect.any(String));
    expect(real.res.body?.resource_metadata).toBe(
      "https://mcp.example.com/.well-known/oauth-protected-resource/metamcp/autotask/mcp",
    );
  });

  it("does not admit the name is unknown; the name appears only as the path the caller asked for", async () => {
    // Before path-scoped challenges this asserted the name never appeared at
    // all. It now appears in exactly one place, the scoped discovery URL,
    // which is built from the request path and is the same for a real
    // endpoint at that URL (previous case), so it says nothing the caller did
    // not send. What must still never appear is anything that depends on the
    // lookup: a "not found", the name in prose, an extra field.
    findByNameMock.mockResolvedValue(undefined);

    const { res } = await lookup({ endpointName: "secret-client-endpoint" });

    expect(Object.keys(res.body ?? {}).sort()).toEqual([
      "error",
      "error_description",
      "resource_metadata",
      "timestamp",
    ]);
    expect(res.body?.resource_metadata).toBe(
      "https://mcp.example.com/.well-known/oauth-protected-resource/metamcp/secret-client-endpoint/mcp",
    );
    const { resource_metadata: _pointer, ...rest } = res.body ?? {};
    const serialized = JSON.stringify(rest);
    expect(serialized).not.toContain("secret-client-endpoint");
    expect(JSON.stringify(res.body)).not.toContain("not found");
    expect(JSON.stringify(res.body)).not.toContain("No endpoint found");
  });

  it("keeps the real reason in the log, where the caller cannot read it", async () => {
    findByNameMock.mockResolvedValue(undefined);

    await lookup({
      endpointName: "secret-client-endpoint",
      auditClientIp: "203.0.113.7",
    });

    const warned = loggerMock.warn.mock.calls.map(String).join("\n");
    expect(warned).toContain("secret-client-endpoint");
    expect(warned).toContain("203.0.113.7");
  });

  it("does not disclose the endpoint's auth mode", async () => {
    // Three different door configurations, one indistinguishable answer, so a
    // probe cannot pick the weakest endpoint to attack.
    const apiKeyOnly = await authenticate({
      endpoint: makeEndpoint({
        enable_api_key_auth: true,
        enable_oauth: false,
      }),
    });
    const oauthOnly = await authenticate({
      endpoint: makeEndpoint({
        enable_api_key_auth: false,
        enable_oauth: true,
      }),
    });
    const both = await authenticate({
      endpoint: makeEndpoint({ enable_api_key_auth: true, enable_oauth: true }),
    });

    for (const refusal of [apiKeyOnly, oauthOnly, both]) {
      expect(refusal.served).toBe(false);
      expect(refusal.res.statusCode).toBe(401);
      const serialized = JSON.stringify(refusal.res.body);
      expect(serialized).not.toContain("X-API-Key");
      expect(serialized).not.toContain("api_key");
      expect(serialized).not.toContain("Bearer");
    }

    const bodyOf = (r: { res: FakeRes }) => comparable(r.res).body;
    expect(bodyOf(apiKeyOnly)).toEqual(bodyOf(oauthOnly));
    expect(bodyOf(oauthOnly)).toEqual(bodyOf(both));
  });

  it("still serves a VALID authenticated request to a real endpoint", async () => {
    // The property that makes the rest of this safe to ship: nothing about a
    // correct connector's request changed.
    const endpoint = makeEndpoint({ enable_api_key_auth: true });
    findByNameMock.mockResolvedValue(endpoint);
    validateApiKeyMock.mockResolvedValue({
      valid: true,
      user_id: null,
      key_uuid: "44444444-4444-4444-8444-444444444444",
    });

    const looked = await lookup({ endpointName: "autotask" });
    const authed = await authenticate({
      endpoint,
      headers: { "x-api-key": API_KEY },
    });

    expect(looked.served).toBe(true);
    expect(authed.served).toBe(true);
    expect(authed.res.statusCode).toBe(200);
  });
});

describe("endpoint-name probe rate limiting", () => {
  it("throttles a run of unknown-name probes from one client IP", async () => {
    const middleware = createLookupEndpoint({
      limiter: new AuthRateLimiter(2, 60_000),
    });
    findByNameMock.mockResolvedValue(undefined);

    const first = await lookup({
      endpointName: "guess-1",
      auditClientIp: "203.0.113.7",
      middleware,
    });
    const second = await lookup({
      endpointName: "guess-2",
      auditClientIp: "203.0.113.7",
      middleware,
    });
    const third = await lookup({
      endpointName: "guess-3",
      auditClientIp: "203.0.113.7",
      middleware,
    });

    expect(first.res.statusCode).toBe(401);
    expect(second.res.statusCode).toBe(401);
    expect(third.res.statusCode).toBe(429);
    expect(third.res.headers["Retry-After"]).toBeDefined();
  });

  it("refuses NAME-INDEPENDENTLY once tripped, so 429-versus-401 is not a new oracle", async () => {
    const middleware = createLookupEndpoint({
      limiter: new AuthRateLimiter(1, 60_000),
    });
    findByNameMock.mockResolvedValue(undefined);
    await lookup({
      endpointName: "guess-1",
      auditClientIp: "203.0.113.8",
      middleware,
    });

    // A name that DOES exist, from the same exhausted caller.
    findByNameMock.mockResolvedValue(makeEndpoint());
    const real = await lookup({
      endpointName: "autotask",
      auditClientIp: "203.0.113.8",
      middleware,
    });

    expect(real.res.statusCode).toBe(429);
    // And the database was never asked, so a burned-out scanner cannot keep
    // spending a query per guess.
    expect(findByNameMock).toHaveBeenCalledTimes(1);
  });

  it("does not spend another client's budget", async () => {
    const middleware = createLookupEndpoint({
      limiter: new AuthRateLimiter(1, 60_000),
    });
    findByNameMock.mockResolvedValue(undefined);
    await lookup({
      endpointName: "guess-1",
      auditClientIp: "203.0.113.9",
      middleware,
    });

    const other = await lookup({
      endpointName: "guess-2",
      auditClientIp: "198.51.100.4",
      middleware,
    });

    expect(other.res.statusCode).toBe(401);
  });

  it("exempts callers with no CF-Connecting-IP rather than bucketing them together", async () => {
    // In-container traffic and local development carry no such header.
    // Collapsing them into one shared bucket is the outage this keying exists
    // to avoid; see trpc-rate-limit.middleware.
    const middleware = createLookupEndpoint({
      limiter: new AuthRateLimiter(1, 60_000),
    });
    findByNameMock.mockResolvedValue(undefined);

    for (let i = 0; i < 5; i += 1) {
      const { res } = await lookup({
        endpointName: `guess-${i}`,
        middleware,
      });
      expect(res.statusCode).toBe(401);
    }
  });
});

/** Every endpoint the HTTP suites know, one per shape of the front door. */
const REAL_ENDPOINTS = Object.fromEntries(
  (
    [
      ["real-oauth", { enable_api_key_auth: false, enable_oauth: true }],
      ["real-key", { enable_api_key_auth: true, enable_oauth: false }],
      ["real-both", { enable_api_key_auth: true, enable_oauth: true }],
      [
        "real-restricted",
        { enable_api_key_auth: true, enable_oauth: true, restricted: true },
      ],
    ] as const
  ).map(([name, auth], index) => [
    name,
    makeEndpoint({
      name,
      uuid: `1111111${index}-1111-4111-8111-111111111111`,
      ...auth,
    }),
  ]),
);

const LIVE_TOKEN = "mcp_token_live";
const EXPIRED_TOKEN = "mcp_token_expired";
const HOUR_MS = 60 * 60 * 1000;

const bearer = (token: string) => ({ authorization: `Bearer ${token}` });

let gateway: Server;
let gatewayUrl: string;

/** One request to `/metamcp/<name>/mcp`, as a client behind `address`. */
async function call(
  name: string,
  headers: Record<string, string> = {},
  address = `203.0.113.${(ipCounter += 1)}`,
): Promise<{
  status: number;
  headers: Record<string, string>;
  body: Record<string, unknown>;
}> {
  const response = await fetch(`${gatewayUrl}/metamcp/${name}/mcp`, {
    method: "POST",
    headers: { "cf-connecting-ip": address, ...headers },
  });
  return {
    status: response.status,
    headers: Object.fromEntries(response.headers),
    body: (await response.json()) as Record<string, unknown>,
  };
}

beforeAll(async () => {
  const router = express.Router();
  router.post(
    "/:endpoint_name/mcp",
    lookupEndpoint,
    authenticateApiKey,
    (_req, res) => {
      res.json({ served: true });
    },
  );
  const app = express();
  app.use(auditContextMiddleware);
  app.use("/metamcp", router);
  await new Promise<void>((resolve) => {
    gateway = app.listen(0, "127.0.0.1", resolve);
  });
  gatewayUrl = `http://127.0.0.1:${(gateway.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((resolve) => gateway.close(() => resolve()));
});

const KEYS: Record<string, Record<string, unknown>> = {
  [API_KEY]: { valid: true, user_id: "user-1", key_uuid: "key-1" },
  sk_mt_scoped_elsewhere: {
    valid: true,
    user_id: "user-1",
    key_uuid: "key-2",
    endpoint_uuid: "99999999-9999-4999-8999-999999999999",
  },
  sk_mt_locked_out: { valid: true, user_id: "user-locked", key_uuid: "key-3" },
  sk_mt_admin_plane: { valid: false, admin_plane: true, key_uuid: "key-4" },
  sk_mt_wrong_address: { valid: false, ip_denied: true, key_uuid: "key-5" },
};

const TOKEN_USERS: Record<string, string> = {
  [LIVE_TOKEN]: "user-1",
  [EXPIRED_TOKEN]: "user-1",
  mcp_token_locked_out: "user-locked",
  mcp_token_no_group: "user-no-group",
};

/** The healthy database the HTTP suites start from. */
function seedDatabase(): void {
  __resetEndpointAccessCacheForTesting();
  findByNameMock.mockImplementation(
    async (name: string) => REAL_ENDPOINTS[name],
  );
  validateApiKeyMock.mockImplementation(
    async (key: string) => KEYS[key] ?? { valid: false },
  );
  getAccessTokenMock.mockImplementation(async (token: string) =>
    TOKEN_USERS[token]
      ? {
          user_id: TOKEN_USERS[token],
          client_id: "client-1",
          family_id: "family-1",
          scope: "mcp",
          expires_at: new Date(
            Date.now() + (token === EXPIRED_TOKEN ? -HOUR_MS : HOUR_MS),
          ),
        }
      : null,
  );
  isDisabledMock.mockImplementation(
    async (userId: string) => userId === "user-locked",
  );
  findRoleByIdMock.mockResolvedValue("member");
  hasEndpointGrantMock.mockImplementation(
    async (userId: string) => userId !== "user-no-group",
  );
}

describe("over HTTP: a fault of ours is never answered as a bad credential", () => {
  beforeEach(seedDatabase);

  // A 401 makes a client drop its token or start a sign-in, so a read that
  // failed has to look like a server fault, whichever read it was.
  const dbFault = () =>
    Object.assign(new Error("Failed query: select ... params: digest"), {
      query: "select ...",
      params: ["digest"],
      code: "57P01",
    });

  it.each([
    [
      "token read, OAuth only",
      "real-oauth",
      bearer(LIVE_TOKEN),
      getAccessTokenMock,
    ],
    [
      "token read, both methods",
      "real-both",
      bearer(LIVE_TOKEN),
      getAccessTokenMock,
    ],
    [
      "key read, key only",
      "real-key",
      { "x-api-key": API_KEY },
      validateApiKeyMock,
    ],
    [
      "key read, both methods",
      "real-both",
      bearer(API_KEY),
      validateApiKeyMock,
    ],
    [
      "account read for a token",
      "real-oauth",
      bearer(LIVE_TOKEN),
      isDisabledMock,
    ],
    [
      "account read for a key",
      "real-key",
      { "x-api-key": API_KEY },
      isDisabledMock,
    ],
    [
      "role read for a token",
      "real-restricted",
      bearer(LIVE_TOKEN),
      findRoleByIdMock,
    ],
    [
      "group read for a key",
      "real-restricted",
      bearer(API_KEY),
      hasEndpointGrantMock,
    ],
  ])("%s", async (_name, endpoint, headers, failingRead) => {
    expect((await call(endpoint, headers)).status).toBe(200);
    __resetEndpointAccessCacheForTesting();
    failingRead.mockRejectedValue(dbFault());

    const answer = await call(endpoint, headers);

    expect(answer.status).toBe(500);
    expect(answer.body).toEqual({
      error: "Internal server error",
      message: "Failed to validate authentication",
      timestamp: expect.any(String),
    });
    expect(answer.headers).not.toHaveProperty("www-authenticate");
    expect(loggerMock.error.mock.calls).toEqual([
      ["Error in authentication middleware:", "Error (code=57P01)"],
    ]);
  });

  it("endpoint read", async () => {
    findByNameMock.mockRejectedValue(dbFault());

    const answer = await call("real-oauth", bearer(LIVE_TOKEN));

    expect(answer.status).toBe(500);
    expect(answer.body).toMatchObject({
      error: "Internal server error",
      message: "Failed to lookup endpoint",
    });
    expect(answer.headers).not.toHaveProperty("www-authenticate");
    expect(loggerMock.error).toHaveBeenCalledTimes(1);
  });

  it.each(["real-oauth", "real-both"])(
    "failed token reads on %s spend no failed-attempt budget",
    async (endpoint) => {
      const address = `198.51.100.${(ipCounter += 1)}`;
      getAccessTokenMock.mockRejectedValue(dbFault());
      for (let i = 0; i < 25; i += 1) {
        const answer = await call(endpoint, bearer(LIVE_TOKEN), address);
        expect(answer.status).toBe(500);
      }

      seedDatabase();
      expect((await call(endpoint, bearer(LIVE_TOKEN), address)).status).toBe(
        200,
      );
      // The first bad credential from this address, so inside its budget.
      expect(
        (await call(endpoint, bearer("mcp_token_made_up"), address)).status,
      ).toBe(401);
    },
  );
});

describe("over HTTP: one address, many callers", () => {
  beforeEach(seedDatabase);

  const MADE_UP_KEY = { "x-api-key": "sk_mt_made_up" };
  const REAL_NAMES = Object.keys(REAL_ENDPOINTS);

  /** An answer as a caller can compare it, without its clock readings. */
  const asSeen = (answer: Awaited<ReturnType<typeof call>>) => {
    const { timestamp: _timestamp, ...body } = answer.body;
    // `etag` is a hash of the body, so it follows the timestamp.
    const { date: _date, etag: _etag, ...headers } = answer.headers;
    return { status: answer.status, headers, body };
  };

  /** An address that has just walked 20 names, each answered as below the limit. */
  async function addressOverLimit(): Promise<string> {
    const address = `198.51.100.${(ipCounter += 1)}`;
    for (let i = 0; i < 20; i += 1) {
      const answer = await call(`guess-${i}`, MADE_UP_KEY, address);
      expect(answer.status).toBe(401);
    }
    findByNameMock.mockClear();
    return address;
  }

  it("a client retrying one dead address costs its neighbours nothing", async () => {
    const address = `198.51.100.${(ipCounter += 1)}`;
    for (let i = 0; i < 60; i += 1) {
      const retry = await call("removed", { "x-api-key": API_KEY }, address);
      expect(retry.status).toBe(401);
      expect(retry.headers).toHaveProperty("www-authenticate");
    }

    // A neighbour with a credential, and one about to sign in.
    const signedIn = await call("real-oauth", bearer(LIVE_TOKEN), address);
    expect(signedIn.status).toBe(200);
    const newcomer = await call("real-oauth", {}, address);
    expect(newcomer.status).toBe(401);
    expect(newcomer.headers).toHaveProperty("www-authenticate");
  });

  it("a walk over different names is still refused after the twentieth", async () => {
    const address = await addressOverLimit();

    const refused = await call("guess-20", MADE_UP_KEY, address);
    expect(refused.status).toBe(429);
    expect(refused.headers["retry-after"]).toBe("300");
    expect(refused.body).toEqual({
      error: "too_many_requests",
      error_description:
        "Too many failed authentication attempts. Please try again later.",
      timestamp: expect.any(String),
    });
    // Another address is not affected.
    expect((await call("guess-20", MADE_UP_KEY)).status).toBe(401);
  });

  it.each([
    [
      "live token",
      bearer(LIVE_TOKEN),
      ["real-oauth", "real-both", "real-restricted"],
    ],
    [
      "live key",
      { "x-api-key": API_KEY },
      ["real-key", "real-both", "real-restricted"],
    ],
    ["live key as a bearer", bearer(API_KEY), ["real-key", "real-both"]],
  ])(
    "past the limit a %s is served as always",
    async (_name, headers, names) => {
      const address = await addressOverLimit();
      for (const name of names) {
        const answer = await call(name, headers, address);
        expect(answer.status).toBe(200);
        expect(answer.body).toEqual({ served: true });
      }
    },
  );

  it("past the limit an expired token gets its renewing 401, on any name", async () => {
    const belowLimit = asSeen(await call("real-oauth", bearer(EXPIRED_TOKEN)));
    expect(belowLimit.status).toBe(401);
    const address = await addressOverLimit();

    for (const name of [...REAL_NAMES, "invented"]) {
      const answer = await call(name, bearer(EXPIRED_TOKEN), address);
      expect(asSeen(answer)).toEqual(belowLimit);
    }
    expect(findByNameMock).not.toHaveBeenCalled();
  });

  it.each<[string, Record<string, string>]>([
    ["no credential", {}],
    ["a made-up key", MADE_UP_KEY],
    ["a made-up key as a bearer", bearer("sk_mt_made_up")],
    ["a made-up token", bearer("mcp_token_made_up")],
    ["an admin-plane key", bearer("sk_mt_admin_plane")],
    ["a key refused for its address", bearer("sk_mt_wrong_address")],
  ])(
    "past the limit %s never gets the name looked at",
    async (_name, headers) => {
      const address = await addressOverLimit();
      const invented = asSeen(await call("invented", headers, address));
      expect(invented.status).toBe(429);

      for (const name of REAL_NAMES) {
        expect(asSeen(await call(name, headers, address))).toEqual(invented);
      }
      expect(findByNameMock).not.toHaveBeenCalled();
    },
  );

  it.each<[string, Record<string, string>, string[]]>([
    [
      "key of another endpoint",
      bearer("sk_mt_scoped_elsewhere"),
      ["real-key", "real-both"],
    ],
    [
      "locked-out owner's key",
      bearer("sk_mt_locked_out"),
      ["real-key", "real-both"],
    ],
    [
      "locked-out user's token",
      bearer("mcp_token_locked_out"),
      ["real-oauth", "real-both"],
    ],
    [
      "user outside the group",
      bearer("mcp_token_no_group"),
      ["real-restricted"],
    ],
    ["key where only sign-in works", bearer(API_KEY), ["real-oauth"]],
    ["token where only keys work", bearer(LIVE_TOKEN), ["real-key"]],
  ])(
    "past the limit a %s is refused like an unknown name",
    async (_name, headers, names) => {
      const address = await addressOverLimit();
      const invented = asSeen(await call("invented", headers, address));
      expect(invented.status).toBe(429);

      for (const name of names) {
        // Below the limit the refusal is the specific one, so the case is real.
        expect([401, 403]).toContain((await call(name, headers)).status);
        expect(asSeen(await call(name, headers, address))).toEqual(invented);
      }
    },
  );

  it.each([
    ["token", getAccessTokenMock, "Failed to lookup endpoint"],
    ["account", isDisabledMock, "Failed to validate authentication"],
  ])(
    "past the limit a failed %s read is a 500, logged once",
    async (_name, failingRead, message) => {
      const address = await addressOverLimit();
      failingRead.mockRejectedValue(new Error("timeout expired"));

      const answer = await call("real-oauth", bearer(LIVE_TOKEN), address);

      expect(answer.status).toBe(500);
      expect(answer.body).toMatchObject({
        error: "Internal server error",
        message,
      });
      expect(loggerMock.error).toHaveBeenCalledTimes(1);
    },
  );

  it("past the limit the address policy of a key is still asked", async () => {
    const address = await addressOverLimit();
    validateApiKeyMock.mockClear();

    await call("real-key", bearer("sk_mt_wrong_address"), address);

    expect(validateApiKeyMock).toHaveBeenCalledTimes(1);
    expect(validateApiKeyMock).toHaveBeenCalledWith("sk_mt_wrong_address", {
      clientIp: address,
      surface: "data_plane",
      audit: expect.objectContaining({ actor_ip: address }),
    });
  });

  describe("the audit row past the limit", () => {
    let rows: Record<string, unknown>[];

    /** The rows one call writes, once the detached emit has run. */
    async function rowsOf(
      name: string,
      headers: Record<string, string>,
      address: string,
    ) {
      __resetAnonymousDenialBudgetForTesting();
      await new Promise((resolve) => setTimeout(resolve, 0));
      rows = [];
      expect((await call(name, headers, address)).status).toBe(429);
      await new Promise((resolve) => setTimeout(resolve, 0));
      return rows;
    }

    beforeEach(() => {
      rows = [];
      setAuditSinkForTesting(async (event) => {
        rows.push(event as unknown as Record<string, unknown>);
      });
    });
    afterEach(() => {
      setAuditSinkForTesting(undefined);
      __resetAnonymousDenialBudgetForTesting();
    });

    it.each([
      ["a made-up key", "sk_mt_made_up"],
      ["a made-up token", "mcp_token_made_up"],
    ])(
      "%s leaves one, on a real and an invented name",
      async (_name, token) => {
        const address = await addressOverLimit();

        for (const name of ["real-both", "invented"]) {
          const written = await rowsOf(name, bearer(token), address);
          expect(written).toHaveLength(1);
          expect(written[0]).toMatchObject({
            action: "mcp.auth.ratelimited",
            outcome: "denied",
            actor_type: "anonymous",
            actor_ip: address,
            http_status: 429,
            target_id: null,
            detail: {
              reason: "too_many_failed_attempts",
              endpoint_name: null,
              credential: { last4: token.slice(-4) },
            },
          });
          expect(JSON.stringify(written)).not.toContain(token);
        }
      },
    );

    it("a caller with no credential leaves none", async () => {
      const address = await addressOverLimit();
      expect(await rowsOf("real-both", {}, address)).toEqual([]);
    });

    it("a key refused for its address leaves none here, the policy writes its own", async () => {
      const address = await addressOverLimit();
      expect(
        await rowsOf("real-both", bearer("sk_mt_wrong_address"), address),
      ).toEqual([]);
    });
  });
});
