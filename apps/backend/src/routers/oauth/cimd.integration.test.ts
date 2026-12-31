/**
 * A client identified by a published metadata document (CIMD), end to end
 * against a REAL Postgres: real authorization and token routers, real
 * better-auth, real repositories, the real resolver and guard. Only DNS and
 * the socket are faked, below the guard.
 *
 * Pinned:
 *  - authorize reads the document, stores the client and refuses it, because it
 *    is on the web and has no secret;
 *  - for a code and tokens issued before that rule, removing the allowlist
 *    entry makes consent info, the decision, the token exchange (RFC 7636
 *    Appendix B verifier) and the refresh refuse, consumes and rotates nothing,
 *    and the same requests work again once the entry is back;
 *  - a document that adds a redirect URI is picked up once.
 *
 * Opt-in via TEST_DATABASE_URL, pointed at a disposable, migrated database:
 *
 *   cd apps/backend
 *   DATABASE_URL=<url> npx drizzle-kit migrate
 *   TEST_DATABASE_URL=<url> npx vitest run \
 *     src/routers/oauth/cimd.integration.test.ts
 */
import { randomBytes } from "node:crypto";
import type { AddressInfo } from "node:net";

import express from "express";
import { Client } from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import { INTEGRATION_DB_LOCK_KEY } from "../../db/repositories/integration-db-lock";
import { openSignupForFixtures } from "../../db/repositories/integration-open-signup";

const TEST_DATABASE_URL = process.env.TEST_DATABASE_URL;
const describeIfDb = describe.skipIf(!TEST_DATABASE_URL);

const quiet = { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() };
vi.mock("@/utils/logger", () => ({ default: quiet }));

const RUN = Date.now().toString(36);
const EMAIL = `itest-cimd-${RUN}@example.test`;
const PASSWORD = `itest-throwaway-password-${RUN}`;
const ORIGIN = "http://127.0.0.1:1";
const CIMD_ID = `https://cimd-itest-${RUN}.example.com/oauth/client.json`;
const HOSTED = "https://claude.ai/api/mcp/auth_callback";
const SECOND_HOSTED = "https://claude.com/api/mcp/auth_callback";
// RFC 7636 Appendix B.
const VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const ALLOWLIST_ENV = "OAUTH_CIMD_ALLOWED_CLIENTS";
const T0 = Date.UTC(2026, 10, 12, 12, 0, 0);

describeIfDb("client metadata document client (real Postgres)", () => {
  let base: string;
  let server: import("node:http").Server;
  let suiteLock: Client;
  let db: typeof import("../../db/index").db;
  let schema: typeof import("../../db/schema");
  let drizzle: typeof import("drizzle-orm");
  let cimd: typeof import("./cimd");
  let cimdConfig: typeof import("./cimd-config");
  let consentToken: typeof import("./consent-token");
  let userId = "";
  let sessionCookie = "";
  let ipCounter = 0;
  let now = T0;
  let documentRedirects: string[] = [HOSTED];
  let fetchCount = 0;

  const nextIp = () => `203.0.113.${(++ipCounter % 250) + 1}`;
  const cookiesOf = (res: Response) =>
    (res.headers.getSetCookie?.() ?? []).map((c) => c.split(";")[0]);

  const baseFetch = vi.fn(async () => {
    fetchCount += 1;
    return new Response(
      JSON.stringify({
        client_id: CIMD_ID,
        client_name: "Itest Connector",
        redirect_uris: documentRedirects,
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
      }),
      { status: 200 },
    );
  });
  const lookup = vi.fn(async () => ["93.184.216.34"]);

  const allow = (value: string) => {
    process.env[ALLOWLIST_ENV] = value;
    cimdConfig.resetCimdConfigForTesting();
  };

  function authorizeUrl(redirectUri = HOSTED) {
    return (
      `${base}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(CIMD_ID)}` +
      `&redirect_uri=${encodeURIComponent(redirectUri)}` +
      `&code_challenge=${CHALLENGE}&code_challenge_method=S256&state=st`
    );
  }

  async function authorize(redirectUri = HOSTED) {
    return fetch(authorizeUrl(redirectUri), {
      redirect: "manual",
      headers: { cookie: sessionCookie, "cf-connecting-ip": nextIp() },
    });
  }

  /**
   * A consent request as /oauth/authorize signed them for such a client before
   * it refused them all. What was issued then lives on, so the checks behind
   * authorize still have to hold.
   */
  function signedBefore() {
    const cid = randomBytes(9).toString("base64url");
    const csrf = randomBytes(32).toString("base64url");
    const areq = consentToken.signConsentRequest({
      client_id: CIMD_ID,
      redirect_uri: HOSTED,
      scope: "mcp",
      code_challenge: CHALLENGE,
      code_challenge_method: "S256",
      user_id: userId,
      cid,
      csrf,
      exp: Date.now() + 60_000,
    });
    return {
      areq,
      cookie: `${consentToken.consentCsrfCookieName(false, cid)}=${csrf}`,
    };
  }

  async function consentInfo(areq: string) {
    const res = await fetch(
      `${base}/oauth/consent/info?areq=${encodeURIComponent(areq)}`,
      { headers: { cookie: sessionCookie, "cf-connecting-ip": nextIp() } },
    );
    return {
      status: res.status,
      body: (await res.json()) as Record<string, unknown>,
    };
  }

  async function decide(signed: ReturnType<typeof signedBefore>) {
    return fetch(`${base}/oauth/authorize/decision`, {
      method: "POST",
      redirect: "manual",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: `${sessionCookie}; ${signed.cookie}`,
        "cf-connecting-ip": nextIp(),
      },
      body: new URLSearchParams({
        areq: signed.areq,
        decision: "approve",
      }).toString(),
    });
  }

  async function token(params: Record<string, string>) {
    const res = await fetch(`${base}/oauth/token`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        "cf-connecting-ip": nextIp(),
      },
      body: new URLSearchParams(params).toString(),
    });
    return {
      status: res.status,
      body: (await res.json()) as Record<string, string | undefined>,
    };
  }

  /** Approve; returns the code the client's callback receives. */
  async function obtainCode(): Promise<string> {
    const decision = await decide(signedBefore());
    expect(decision.status).toBe(302);
    const code = new URL(
      decision.headers.get("location") as string,
    ).searchParams.get("code");
    expect(code).toBeTruthy();
    return code as string;
  }

  const exchange = (code: string) =>
    token({
      grant_type: "authorization_code",
      code,
      client_id: CIMD_ID,
      redirect_uri: HOSTED,
      code_verifier: VERIFIER,
    });

  const clientRow = async () => {
    const [row] = await db
      .select()
      .from(schema.oauthClientsTable)
      .where(drizzle.eq(schema.oauthClientsTable.client_id, CIMD_ID));
    return row ?? null;
  };

  const tokenRows = () =>
    db
      .select()
      .from(schema.oauthAccessTokensTable)
      .where(drizzle.eq(schema.oauthAccessTokensTable.client_id, CIMD_ID));

  const codeRows = () =>
    db
      .select()
      .from(schema.oauthAuthorizationCodesTable)
      .where(
        drizzle.eq(schema.oauthAuthorizationCodesTable.client_id, CIMD_ID),
      );

  /** The audit writer is detached; wait for the rows. */
  async function resolveAudit(expected: number) {
    for (let attempt = 0; attempt < 100; attempt++) {
      const rows = await db
        .select()
        .from(schema.auditLogTable)
        .where(
          drizzle.and(
            drizzle.eq(schema.auditLogTable.action, "oauth.cimd.resolve"),
            drizzle.eq(schema.auditLogTable.target_id, CIMD_ID),
          ),
        );
      if (rows.length >= expected) return rows;
      await new Promise((r) => setTimeout(r, 20));
    }
    return [];
  }

  async function resetClient() {
    await db
      .delete(schema.oauthClientsTable)
      .where(drizzle.eq(schema.oauthClientsTable.client_id, CIMD_ID));
    cimd.resetCimdStateForTesting();
    cimd.setCimdClockForTesting(() => now);
    cimd.setCimdTransportForTesting({ lookup, baseFetch });
    documentRedirects = [HOSTED];
    fetchCount = 0;
  }

  beforeAll(async () => {
    process.env.DATABASE_URL = TEST_DATABASE_URL;
    process.env.BETTER_AUTH_SECRET = `itest-throwaway-secret-${RUN}`;
    process.env.APP_URL = ORIGIN;
    suiteLock = new Client({ connectionString: TEST_DATABASE_URL });
    await suiteLock.connect();
    await suiteLock.query(
      `SELECT pg_advisory_lock(${INTEGRATION_DB_LOCK_KEY})`,
    );

    ({ db } = await import("../../db/index"));
    await openSignupForFixtures(db);
    schema = await import("../../db/schema");
    drizzle = await import("drizzle-orm");
    cimd = await import("./cimd");
    cimdConfig = await import("./cimd-config");
    consentToken = await import("./consent-token");
    const { auth } = await import("../../auth");
    const utils = await import("./utils");
    const { auditContextMiddleware } = await import(
      "../../middleware/audit-context.middleware"
    );
    const { default: authorizationRouter } = await import("./authorization");
    const { default: tokenRouter } = await import("./token");

    await db
      .delete(schema.usersTable)
      .where(drizzle.eq(schema.usersTable.email, EMAIL));
    const signup = await auth.handler(
      new Request(`${ORIGIN}/api/auth/sign-up/email`, {
        method: "POST",
        headers: { "content-type": "application/json", origin: ORIGIN },
        body: JSON.stringify({
          email: EMAIL,
          password: PASSWORD,
          name: "itest",
        }),
      }),
    );
    expect(signup.status).toBe(200);
    sessionCookie = cookiesOf(signup).join("; ");
    userId = ((await signup.json()) as { user: { id: string } }).user.id;

    const app = express();
    app.use(auditContextMiddleware);
    app.use(utils.securityHeaders);
    app.use(utils.jsonParsingMiddleware);
    app.use(utils.urlencodedParsingMiddleware);
    app.use(authorizationRouter);
    app.use(tokenRouter);
    await new Promise<void>((resolve) => {
      server = app.listen(0, "127.0.0.1", resolve);
    });
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    allow(CIMD_ID);
    await resetClient();
  }, 60_000);

  afterAll(async () => {
    delete process.env[ALLOWLIST_ENV];
    cimd?.resetCimdStateForTesting();
    await new Promise((resolve) => server?.close(resolve));
    if (db) {
      await db
        .delete(schema.oauthClientsTable)
        .where(drizzle.eq(schema.oauthClientsTable.client_id, CIMD_ID));
      await db
        .delete(schema.usersTable)
        .where(drizzle.eq(schema.usersTable.email, EMAIL));
      const { pool } = await import("../../db/index");
      await pool.end();
    }
    await suiteLock?.query(
      `SELECT pg_advisory_unlock(${INTEGRATION_DB_LOCK_KEY})`,
    );
    await suiteLock?.end();
  });

  it("stores the client of a listed document, and refuses it at authorize", async () => {
    allow(CIMD_ID);
    await resetClient();

    const authorized = await authorize();
    expect(authorized.status).toBe(400);
    expect(await authorized.json()).toEqual(
      cimdConfig.CIMD_CLIENT_REFUSED_ERROR,
    );
    expect(fetchCount).toBe(1);
    expect(await clientRow()).toMatchObject({
      registration_source: "cimd",
      approval_status: "approved",
      approved_by: null,
      token_endpoint_auth_method: "none",
      client_secret: null,
      redirect_uris: [HOSTED],
      client_name: "Itest Connector",
    });

    const audit = await resolveAudit(1);
    expect(audit).toHaveLength(1);
    expect(audit[0]).toMatchObject({
      outcome: "success",
      actor_type: "anonymous",
      detail: { result: "created", host: `cimd-itest-${RUN}.example.com` },
    });
    expect(JSON.stringify(audit[0].detail)).not.toContain("Itest Connector");
  });

  it("refuses everything when the entry is removed, burns nothing, and works again when it is back", async () => {
    allow(CIMD_ID);
    await resetClient();
    await authorize(); // stores the client

    // A code outstanding, and a token pair issued from another code.
    const outstanding = await obtainCode();
    const issued = await exchange(await obtainCode());
    expect(issued.status).toBe(200);
    const before = await tokenRows();
    expect(before).toHaveLength(1);
    expect(await codeRows()).toHaveLength(1);

    allow("https://other-itest.example.org/client.json");

    const refusedAuthorize = await authorize();
    expect(refusedAuthorize.status).toBe(400);
    expect(await refusedAuthorize.json()).toEqual(
      cimdConfig.CIMD_CLIENT_REFUSED_ERROR,
    );

    const exchangeRefused = await exchange(outstanding);
    expect(exchangeRefused.status).toBe(400);
    expect(exchangeRefused.body.error).toBe("unauthorized_client");
    // The code was not consumed.
    expect(await codeRows()).toHaveLength(1);

    const refreshRefused = await token({
      grant_type: "refresh_token",
      refresh_token: issued.body.refresh_token as string,
    });
    expect(refreshRefused.status).toBe(400);
    expect(refreshRefused.body.error).toBe("unauthorized_client");
    // The token row is exactly as it was: not rotated, not deleted.
    expect(await tokenRows()).toEqual(before);

    // Consent info for a request signed while the entry existed.
    allow(CIMD_ID);
    const signed = signedBefore();
    allow("https://other-itest.example.org/client.json");
    expect((await consentInfo(signed.areq)).status).toBe(403);
    const decisionRefused = await decide(signed);
    expect(decisionRefused.status).toBe(403);
    expect(await codeRows()).toHaveLength(1);

    allow(CIMD_ID);
    expect((await exchange(outstanding)).status).toBe(200);
    const refreshedAgain = await token({
      grant_type: "refresh_token",
      refresh_token: issued.body.refresh_token as string,
    });
    expect(refreshedAgain.status).toBe(200);
  });

  it("picks up a redirect URI the document added, once", async () => {
    allow(CIMD_ID);
    await resetClient();
    await authorize();
    expect(fetchCount).toBe(1);

    // Not listed yet: the row is fresh, so one refresh looks for it, and the
    // request is refused for its callback.
    now += 60_000;
    const missing = await authorize(SECOND_HOSTED);
    expect(missing.status).toBe(400);
    expect(await missing.json()).toMatchObject({
      error_description: "redirect_uri is not registered for this client",
    });
    expect(fetchCount).toBe(2);

    // The document now lists it; a minute later the refresh picks it up, and
    // the request after that is answered from the stored row. Neither is
    // refused for its callback any more, only for what the client is.
    documentRedirects = [HOSTED, SECOND_HOSTED];
    now += 61_000;
    for (let i = 0; i < 2; i += 1) {
      const added = await authorize(SECOND_HOSTED);
      expect(await added.json()).toEqual(cimdConfig.CIMD_CLIENT_REFUSED_ERROR);
      expect(fetchCount).toBe(3);
    }
    expect((await clientRow())?.redirect_uris).toEqual([HOSTED, SECOND_HOSTED]);
  });
});
