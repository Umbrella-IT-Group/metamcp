/**
 * The stolen-key detector: audit emission on the MCP bearer path.
 *
 * Under credential-theft abuse this middleware — the layer every API key and
 * every OAuth bearer token passes through — wrote NOTHING when it refused a
 * credential. Not a log line, not a counter. A stolen key being tried against
 * endpoint after endpoint looked exactly like no traffic at all. These tests
 * pin that every refusal now produces a durable row, that the row identifies
 * the credential WITHOUT storing it, and — the property that outranks all the
 * others — that a broken audit sink changes nothing about what the caller
 * gets back.
 *
 * Driven as real express middleware against fake req/res, same harness as
 * api-key-disabled-account.test.ts. The real emitter is used (only its sink is
 * swapped) so the fire-and-forget machinery is under test, not mocked away.
 */

import { DatabaseEndpoint } from "@repo/zod-types";
import express from "express";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { validateApiKeyMock, isDisabledMock, loggerMock } = vi.hoisted(() => ({
  validateApiKeyMock: vi.fn(),
  isDisabledMock: vi.fn(),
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
  usersRepository: { isDisabled: isDisabledMock },
}));

// The middleware validates a bearer token by reading the token row directly,
// so oauth.repo is on the module-load import chain and reaches db/index like
// the other two. No
// test in this file takes the OAuth branch — every endpoint here has
// enable_oauth false — so the lookup answering `null` is never reached.
vi.mock("../db/repositories/oauth.repo", () => ({
  oauthRepository: { getAccessToken: vi.fn().mockResolvedValue(null) },
}));

// The access-group gate (migration 0033) reaches `access-groups.repo` from
// `lib/endpoint-access-control`, which puts it on this middleware's module-load
// import chain and therefore on db/index — same reason oauth.repo is mocked
// above. Every endpoint in this file has `restricted: false`, so the gate
// returns before it would ever call this.
vi.mock("../db/repositories/access-groups.repo", () => ({
  accessGroupsRepository: {
    hasEndpointGrant: vi.fn().mockResolvedValue(false),
  },
}));

const { authenticateApiKey } = await import("./api-key-oauth.middleware");
const { setAuditSinkForTesting } = await import("@/lib/audit/audit-emitter");
const {
  __resetAnonymousDenialBudgetForTesting,
  ANONYMOUS_DENIAL_CEILING_PER_WINDOW,
} = await import("@/lib/audit/anonymous-denial-budget");

type AuditRow = {
  action: string;
  outcome: string;
  actor_type: string;
  actor_id?: string | null;
  actor_ip?: string | null;
  request_id?: string | null;
  http_status?: number | null;
  target_id?: string | null;
  detail?: Record<string, unknown>;
};

const ENDPOINT_UUID = "11111111-1111-4111-8111-111111111111";
const KEY_UUID = "44444444-4444-4444-8444-444444444444";
const API_KEY = "sk_mt_livekey000000";
const CLIENT_IP = "203.0.113.7";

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
  status(code: number): FakeRes;
  json(payload: Record<string, unknown>): FakeRes;
  set(): FakeRes;
}

function makeRes(): FakeRes {
  const res: FakeRes = {
    statusCode: 200,
    body: undefined,
    status(code) {
      res.statusCode = code;
      return res;
    },
    json(payload) {
      res.body = payload;
      return res;
    },
    set() {
      return res;
    },
  };
  return res;
}

// Unique per request so the middleware's module-scoped failed-attempt limiter
// cannot let one test's traffic rate-limit another's.
let ipCounter = 0;

async function authenticate(options: {
  endpoint?: DatabaseEndpoint;
  headers?: Record<string, string>;
  query?: Record<string, string>;
  clientIp?: string;
}): Promise<{ served: boolean; res: FakeRes }> {
  ipCounter += 1;
  // One caller identity drives both the limiter key and the audit attribution,
  // exactly as production does — audit-context.middleware derives auditClientIp
  // from this same header. getAuthRateLimitIdentifier keys on it, so this is
  // the field that must be unique per request; passing an explicit clientIp is
  // how the 429 test puts several requests in one bucket.
  const clientIp = options.clientIp ?? `198.51.100.${ipCounter}`;
  const req = {
    method: "POST",
    url: `/mcp?${new URLSearchParams(options.query)}`,
    headers: {
      "user-agent": "claude-mcp/1.0",
      "cf-connecting-ip": clientIp,
      ...(options.headers ?? {}),
    },
    query: options.query ?? {},
    protocol: "https",
    get: () => "mcp.example.com",
    // Deliberately NOT varied. This is the single loopback address production
    // sees for every caller behind the tunnel, so pinning it here means a
    // regression back to keying the limiter on req.ip collapses these requests
    // into one bucket and turns this suite red.
    ip: "127.0.0.1",
    socket: { remoteAddress: "127.0.0.1" },
    endpoint: options.endpoint ?? makeEndpoint(),
    endpointName: "autotask",
    namespaceUuid: "33333333-3333-4333-8333-333333333333",
    // Stamped by audit-context.middleware in production.
    auditRequestId: "req-under-test",
    auditClientIp: clientIp,
  } as unknown as express.Request;

  const res = makeRes();
  let served = false;

  await authenticateApiKey(req, res as unknown as express.Response, () => {
    served = true;
  });

  return { served, res };
}

let rows: AuditRow[];

/** Flush the detached promise chain `emit()` schedules. */
const flush = () => new Promise((resolve) => setTimeout(resolve, 0));

beforeEach(() => {
  vi.clearAllMocks();
  rows = [];
  setAuditSinkForTesting(async (event) => {
    rows.push(event as AuditRow);
  });
  isDisabledMock.mockResolvedValue(false);
  __resetAnonymousDenialBudgetForTesting();
});

afterEach(() => {
  setAuditSinkForTesting(undefined);
  vi.restoreAllMocks();
});

describe("mcp.auth.denied — refused credentials", () => {
  it("401 invalid api key: one row, fingerprinted, actor anonymous", async () => {
    validateApiKeyMock.mockResolvedValue({ valid: false });

    // Pinned rather than left to the per-request default so the actor_ip
    // assertion below reads a known value.
    const { res } = await authenticate({
      headers: { "x-api-key": API_KEY },
      clientIp: CLIENT_IP,
    });
    await flush();

    expect(res.statusCode).toBe(401);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      action: "mcp.auth.denied",
      outcome: "denied",
      // Nothing resolved, so claiming an actor would be a fabrication.
      actor_type: "anonymous",
      actor_id: null,
      actor_ip: CLIENT_IP,
      request_id: "req-under-test",
      http_status: 401,
      target_id: ENDPOINT_UUID,
    });
    expect(rows[0].detail).toMatchObject({
      reason: "invalid_api_key",
      auth_method: "api_key",
    });
  });

  it("NEVER writes the presented credential — only sha256 + last 4", async () => {
    validateApiKeyMock.mockResolvedValue({ valid: false });

    await authenticate({ headers: { "x-api-key": API_KEY } });
    await flush();

    const serialized = JSON.stringify(rows);
    expect(serialized).not.toContain(API_KEY);
    expect(serialized).not.toContain("livekey");
    expect(
      (rows[0].detail as { credential: { sha256: string; last4: string } })
        .credential,
    ).toEqual({
      sha256: expect.stringMatching(/^[0-9a-f]{64}$/),
      last4: "0000",
    });
  });

  it("403 endpoint access denied: binds the row to the key uuid", async () => {
    // A key scoped to a DIFFERENT endpoint — the credential is real, so there
    // is an actor to name.
    validateApiKeyMock.mockResolvedValue({
      valid: true,
      key_uuid: KEY_UUID,
      user_id: "user-owner",
      endpoint_uuid: "99999999-9999-4999-8999-999999999999",
    });

    const { res } = await authenticate({ headers: { "x-api-key": API_KEY } });
    await flush();

    expect(res.statusCode).toBe(403);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      action: "mcp.auth.denied",
      actor_type: "api_key",
      actor_id: KEY_UUID,
      http_status: 403,
    });
    expect(rows[0].detail).toMatchObject({ reason: "endpoint_access_denied" });
  });

  it("403 disabled account: recorded as account_disabled", async () => {
    validateApiKeyMock.mockResolvedValue({
      valid: true,
      key_uuid: KEY_UUID,
      user_id: "user-owner",
      endpoint_uuid: null,
    });
    isDisabledMock.mockResolvedValue(true);

    const { res } = await authenticate({ headers: { "x-api-key": API_KEY } });
    await flush();

    expect(res.statusCode).toBe(403);
    expect(rows[0]).toMatchObject({
      action: "mcp.auth.denied",
      actor_type: "api_key",
      actor_id: KEY_UUID,
    });
    expect(rows[0].detail).toMatchObject({ reason: "account_disabled" });
  });

  it("401 with no credential at all is still recorded (endpoint scanning)", async () => {
    const { res } = await authenticate({ headers: {} });
    await flush();

    expect(res.statusCode).toBe(401);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      action: "mcp.auth.denied",
      actor_type: "anonymous",
      http_status: 401,
    });
    // Tagged so the routine MCP discovery handshake can be excluded from a
    // query in one predicate, rather than excluded at the source.
    expect(rows[0].detail).toMatchObject({ reason: "no_credential" });
  });

  it("serves a valid credential and writes NOTHING", async () => {
    validateApiKeyMock.mockResolvedValue({
      valid: true,
      key_uuid: KEY_UUID,
      user_id: null,
      endpoint_uuid: null,
    });

    const { served } = await authenticate({
      headers: { "x-api-key": API_KEY },
    });
    await flush();

    expect(served).toBe(true);
    expect(rows).toEqual([]);
  });
});

describe("mcp.auth.ratelimited — 429", () => {
  it("uses its own action so a brute force is queryable on one predicate", async () => {
    validateApiKeyMock.mockResolvedValue({ valid: false });
    const clientIp = "198.51.100.99";

    // One caller has to make all of these for the budget to run out. The
    // allowance is 20 failures a minute per (caller, endpoint), the
    // constructor argument in lib/auth-rate-limiter: the middleware checks
    // with isCurrentlyLimited and only then records, so one failed request
    // costs one count. The boundary is asserted rather than overshot — a
    // regression to record-then-ask would halve the allowance and the
    // twentieth attempt below would already be a 429.
    for (let attempt = 0; attempt < 20; attempt += 1) {
      await authenticate({ headers: { "x-api-key": API_KEY }, clientIp });
    }
    await flush();

    const twentieth = rows[rows.length - 1];
    expect(twentieth).toMatchObject({
      action: "mcp.auth.denied",
      http_status: 401,
    });

    await authenticate({ headers: { "x-api-key": API_KEY }, clientIp });
    await flush();

    const last = rows[rows.length - 1];
    expect(last).toMatchObject({
      action: "mcp.auth.ratelimited",
      outcome: "denied",
      http_status: 429,
    });
    expect(last.detail).toMatchObject({ reason: "too_many_failed_attempts" });
  });
});

describe("THE SAFETY PROPERTY — a broken audit sink changes nothing", () => {
  it("a sink that THROWS still returns the normal 401", async () => {
    validateApiKeyMock.mockResolvedValue({ valid: false });
    setAuditSinkForTesting(() => {
      throw new Error("audit sink exploded");
    });

    const { served, res } = await authenticate({
      headers: { "x-api-key": API_KEY },
    });
    await flush();

    expect(served).toBe(false);
    expect(res.statusCode).toBe(401);
    expect(res.body).toMatchObject({
      error: "invalid_api_key",
      error_description: "The provided API key is invalid or expired",
    });
  });

  it("a sink that REJECTS (database down) still returns the normal 403", async () => {
    validateApiKeyMock.mockResolvedValue({
      valid: true,
      key_uuid: KEY_UUID,
      user_id: "user-owner",
      endpoint_uuid: "99999999-9999-4999-8999-999999999999",
    });
    setAuditSinkForTesting(() => Promise.reject(new Error("ECONNREFUSED")));

    const { res } = await authenticate({ headers: { "x-api-key": API_KEY } });
    await flush();

    expect(res.statusCode).toBe(403);
    expect(res.body).toMatchObject({ error: "Access denied" });
  });

  it("a throwing sink does not block a VALID credential either", async () => {
    validateApiKeyMock.mockResolvedValue({
      valid: true,
      key_uuid: KEY_UUID,
      user_id: null,
      endpoint_uuid: null,
    });
    setAuditSinkForTesting(() => {
      throw new Error("audit sink exploded");
    });

    const { served, res } = await authenticate({
      headers: { "x-api-key": API_KEY },
    });
    await flush();

    expect(served).toBe(true);
    expect(res.statusCode).toBe(200);
  });
});

describe("anonymous refusals are bounded; refusals tied to a resolved actor are not", () => {
  const realNow = Date.now();
  const clockAt = (offsetMs: number) =>
    vi.spyOn(Date, "now").mockReturnValue(realNow + offsetMs);

  it("a burst on one key, even with a different credential each time, writes one row and the same answers", async () => {
    validateApiKeyMock.mockResolvedValue({ valid: false });
    clockAt(0);

    const results: FakeRes[] = [];
    for (let attempt = 0; attempt < 15; attempt += 1) {
      const { res } = await authenticate({
        headers: { "x-api-key": `sk_mt_rotating${attempt}` },
        clientIp: CLIENT_IP,
      });
      results.push(res);
    }
    await flush();

    // The response never changes: same status, same body, every time.
    for (const res of results) {
      expect(res.statusCode).toBe(401);
      expect(res.body).toMatchObject({ error: "invalid_api_key" });
    }
    expect(rows).toHaveLength(1);
    expect(rows[0].detail).toMatchObject({
      reason: "invalid_api_key",
      suppressed_since_last: 0,
      dropped_by_ceiling: 0,
    });

    // The next row for the key, a window later, says how many were swallowed.
    clockAt(61_000);
    const { res } = await authenticate({
      headers: { "x-api-key": "sk_mt_rotating-later" },
      clientIp: CLIENT_IP,
    });
    await flush();

    expect(res.statusCode).toBe(401);
    expect(rows).toHaveLength(2);
    expect(rows[1].detail).toMatchObject({
      reason: "invalid_api_key",
      suppressed_since_last: 14,
      dropped_by_ceiling: 0,
    });
  });

  it("the no-credential discovery 401 collapses per address, endpoint and reason", async () => {
    clockAt(0);
    const other = makeEndpoint({
      uuid: "22222222-2222-4222-8222-222222222222",
      name: "other",
    });

    for (let attempt = 0; attempt < 5; attempt += 1) {
      await authenticate({ headers: {}, clientIp: CLIENT_IP });
    }
    // A different endpoint, and a different address, are different keys.
    await authenticate({ headers: {}, clientIp: CLIENT_IP, endpoint: other });
    await authenticate({ headers: {}, clientIp: "198.51.100.200" });
    await flush();

    expect(rows).toHaveLength(3);
    expect(rows.map((r) => r.target_id)).toEqual([
      ENDPOINT_UUID,
      "22222222-2222-4222-8222-222222222222",
      ENDPOINT_UUID,
    ]);
  });

  it("many distinct addresses are capped by the hourly ceiling, and the next row after it says how many were dropped", async () => {
    clockAt(0);
    const ceiling = ANONYMOUS_DENIAL_CEILING_PER_WINDOW.mcp_auth;
    const extra = 25;

    for (let caller = 0; caller < ceiling + extra; caller += 1) {
      const { res } = await authenticate({
        headers: {},
        clientIp: `203.0.113.${caller % 250}-${Math.floor(caller / 250)}`,
      });
      // Past the ceiling the caller still gets the discovery answer.
      expect(res.statusCode).toBe(401);
    }
    await flush();
    expect(rows).toHaveLength(ceiling);

    // A new hour: the first row written reports what the ceiling dropped.
    clockAt(60 * 60 * 1000 + 1);
    await authenticate({ headers: {}, clientIp: "198.51.100.201" });
    await flush();

    expect(rows).toHaveLength(ceiling + 1);
    expect(rows[ceiling].detail).toMatchObject({
      reason: "no_credential",
      dropped_by_ceiling: extra,
    });
  });

  it("the 429 written for an anonymous caller is bounded too, under its own reason", async () => {
    validateApiKeyMock.mockResolvedValue({ valid: false });
    clockAt(0);

    // 20 failures use the budget, the rest are answered 429. An address no
    // other case uses, because the failed-attempt limiter is process-wide.
    const statuses: number[] = [];
    for (let attempt = 0; attempt < 30; attempt += 1) {
      const { res } = await authenticate({
        headers: { "x-api-key": API_KEY },
        clientIp: "198.51.100.180",
      });
      statuses.push(res.statusCode);
    }
    await flush();

    expect(statuses.filter((s) => s === 401)).toHaveLength(20);
    expect(statuses.filter((s) => s === 429)).toHaveLength(10);
    // One row per reason for the key: the first 401 and the first 429.
    expect(rows.map((r) => [r.action, r.http_status])).toEqual([
      ["mcp.auth.denied", 401],
      ["mcp.auth.ratelimited", 429],
    ]);
  });

  it("a refusal tied to a resolved key is written every time", async () => {
    validateApiKeyMock.mockResolvedValue({
      valid: true,
      key_uuid: KEY_UUID,
      user_id: "user-owner",
      endpoint_uuid: "99999999-9999-4999-8999-999999999999",
    });
    clockAt(0);

    for (let attempt = 0; attempt < 12; attempt += 1) {
      const { res } = await authenticate({
        headers: { "x-api-key": API_KEY },
        clientIp: CLIENT_IP,
      });
      expect(res.statusCode).toBe(403);
    }
    await flush();

    expect(rows).toHaveLength(12);
    for (const row of rows) {
      expect(row).toMatchObject({ actor_type: "api_key", actor_id: KEY_UUID });
      // The budget fields belong to rows the budget governs.
      expect(row.detail).not.toHaveProperty("suppressed_since_last");
    }
  });

  it("an anonymous flood does not suppress the rows of a resolved key", async () => {
    clockAt(0);
    validateApiKeyMock.mockResolvedValue({ valid: false });
    for (let attempt = 0; attempt < 10; attempt += 1) {
      await authenticate({ headers: {}, clientIp: CLIENT_IP });
    }

    validateApiKeyMock.mockResolvedValue({
      valid: true,
      key_uuid: KEY_UUID,
      user_id: "user-owner",
      endpoint_uuid: "99999999-9999-4999-8999-999999999999",
    });
    await authenticate({
      headers: { "x-api-key": API_KEY },
      clientIp: CLIENT_IP,
    });
    await flush();

    expect(rows.map((r) => r.actor_type)).toEqual(["anonymous", "api_key"]);
  });
});

describe("an API key in the query string", () => {
  it.each(["api_key", "apikey"])(
    "?%s= is not read, even for a row still flagged for it, and is never written down",
    async (parameter) => {
      validateApiKeyMock.mockResolvedValue({
        valid: true,
        key_uuid: KEY_UUID,
        user_id: "user-owner",
        endpoint_uuid: ENDPOINT_UUID,
      });

      // The database column that used to switch query-string keys on still
      // exists; a row carrying it must behave like any other.
      const flagged = { use_query_param_auth: true };
      const { served, res } = await authenticate({
        endpoint: makeEndpoint(flagged as Partial<DatabaseEndpoint>),
        query: { [parameter]: API_KEY },
      });
      await flush();

      expect(served).toBe(false);
      expect(res.statusCode).toBe(401);
      expect(validateApiKeyMock).not.toHaveBeenCalled();
      expect(rows).toHaveLength(1);
      expect(rows[0].detail).toMatchObject({ reason: "no_credential" });
      expect(
        JSON.stringify([
          rows,
          res.body,
          loggerMock.debug.mock.calls,
          loggerMock.info.mock.calls,
          loggerMock.warn.mock.calls,
          loggerMock.error.mock.calls,
        ]),
      ).not.toContain(API_KEY);
    },
  );
});
