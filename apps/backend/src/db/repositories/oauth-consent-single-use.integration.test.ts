/**
 * One signed consent request mints at most one authorization code, against a
 * REAL Postgres (migration 0048, `oauth_consumed_consent_requests`).
 *
 * What is pinned, through the real authorization and token routers, the real
 * repositories and the real better-auth instance:
 *
 *  - two submissions of the same signed request at the same moment mint exactly
 *    one code (the per-user lock serializes them and the second finds the
 *    first's marker);
 *  - a submission after the first code was redeemed mints nothing: the marker
 *    outlives the code for the whole request lifetime;
 *  - a code insert that fails rolls the marker back with it, so the request is
 *    still usable and a retry mints one code;
 *  - a denial, which mints nothing, does not use the request up;
 *  - `cleanupExpired` reaps an expired marker and keeps a live one;
 *  - the migration's table, primary key and cascade are what the code assumes.
 *
 * Opt-in via TEST_DATABASE_URL, pointed at a disposable, migrated database:
 *
 *   cd apps/backend
 *   DATABASE_URL=<url> npx drizzle-kit migrate
 *   TEST_DATABASE_URL=<url> npx vitest run \
 *     src/db/repositories/oauth-consent-single-use.integration.test.ts
 */

import { createHash, randomBytes } from "node:crypto";
import type { AddressInfo } from "node:net";

import express from "express";
import { Client } from "pg";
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

import { INTEGRATION_DB_LOCK_KEY } from "./integration-db-lock";

const TEST_DATABASE_URL = process.env.TEST_DATABASE_URL;
const describeIfDb = describe.skipIf(!TEST_DATABASE_URL);

const quiet = { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() };
vi.mock("@/utils/logger", () => ({ default: quiet }));

const RUN = Date.now().toString(36);
// The better-auth account created in beforeAll; its id is assigned there.
let USER_ID = "";
const EMAIL = `itest-consent-once-${RUN}@example.test`;
const PASSWORD = `itest-throwaway-password-${RUN}`;
const CLIENT_ID = `mcp_client_itest_consent_${RUN}`;
// Loopback, so an approval answers with a page that carries the code.
const REDIRECT_URI = "http://127.0.0.1:53682/callback";
const APP_ORIGIN = "http://127.0.0.1:1";

type Db = typeof import("../index").db;
type Schema = typeof import("../schema");

describeIfDb("one consent request, one code (real Postgres)", () => {
  let db: Db;
  let schema: Schema;
  let eq: typeof import("drizzle-orm").eq;
  let sql: typeof import("drizzle-orm").sql;
  let oauthRepository: typeof import("./oauth.repo").oauthRepository;
  let resetConsentLimiter: () => void;
  let auth: typeof import("../../auth").auth;
  let server: import("node:http").Server;
  let base: string;
  let suiteLock: Client;
  let ipCounter = 0;

  const nextIp = () => `2001:db8:5d::${(++ipCounter).toString(16)}`;

  // ---------------------------------------------------------------- helpers

  async function startFlow() {
    const signin = await auth.handler(
      new Request(`${APP_ORIGIN}/api/auth/sign-in/email`, {
        method: "POST",
        headers: { "content-type": "application/json", origin: APP_ORIGIN },
        body: JSON.stringify({ email: EMAIL, password: PASSWORD }),
      }),
    );
    expect(signin.status).toBe(200);
    const sessionCookie = (signin.headers.getSetCookie?.() ?? [])
      .map((c) => c.split(";")[0])
      .join("; ");
    const verifier = randomBytes(32).toString("base64url");
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    const authorize = await fetch(
      `${base}/oauth/authorize?response_type=code&client_id=${CLIENT_ID}` +
        `&redirect_uri=${encodeURIComponent(REDIRECT_URI)}` +
        `&code_challenge=${challenge}&code_challenge_method=S256&state=s`,
      {
        redirect: "manual",
        headers: { cookie: sessionCookie, "cf-connecting-ip": nextIp() },
      },
    );
    expect(authorize.status).toBe(302);
    const areq = new URL(
      authorize.headers.get("location") as string,
    ).searchParams.get("areq") as string;
    const csrfCookie = (authorize.headers.getSetCookie?.() ?? [])
      .map((c) => c.split(";")[0])
      .join("; ");
    return { sessionCookie, csrfCookie, areq, verifier };
  }

  async function decide(
    flow: Awaited<ReturnType<typeof startFlow>>,
    decision: "approve" | "deny" = "approve",
  ) {
    const res = await fetch(`${base}/oauth/authorize/decision`, {
      method: "POST",
      redirect: "manual",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: `${flow.sessionCookie}; ${flow.csrfCookie}`,
        "cf-connecting-ip": nextIp(),
      },
      body: new URLSearchParams({ areq: flow.areq, decision }).toString(),
    });
    const text = await res.text();
    const code = /<code>(mcp_code_[A-Za-z0-9_-]+)<\/code>/.exec(text)?.[1];
    return { status: res.status, code };
  }

  async function redeem(code: string, verifier: string) {
    const res = await fetch(`${base}/oauth/token`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        "cf-connecting-ip": nextIp(),
      },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        code_verifier: verifier,
      }).toString(),
    });
    return { status: res.status };
  }

  async function codesForUser() {
    return db
      .select({ code: schema.oauthAuthorizationCodesTable.code })
      .from(schema.oauthAuthorizationCodesTable)
      .where(eq(schema.oauthAuthorizationCodesTable.user_id, USER_ID));
  }

  async function markersForUser() {
    return db
      .select({
        request_id: schema.oauthConsumedConsentRequestsTable.request_id,
        expires_at: schema.oauthConsumedConsentRequestsTable.expires_at,
      })
      .from(schema.oauthConsumedConsentRequestsTable)
      .where(eq(schema.oauthConsumedConsentRequestsTable.user_id, USER_ID));
  }

  // ------------------------------------------------------------ lifecycle

  beforeAll(async () => {
    process.env.DATABASE_URL = TEST_DATABASE_URL;
    process.env.BETTER_AUTH_SECRET = `itest-throwaway-secret-${RUN}`;
    process.env.APP_URL = APP_ORIGIN;

    suiteLock = new Client({ connectionString: TEST_DATABASE_URL });
    await suiteLock.connect();
    await suiteLock.query(
      `SELECT pg_advisory_lock(${INTEGRATION_DB_LOCK_KEY})`,
    );

    ({ db } = await import("../index"));
    schema = await import("../schema");
    ({ eq, sql } = await import("drizzle-orm"));
    ({ oauthRepository } = await import("./oauth.repo"));
    ({ auth } = await import("../../auth"));
    const utils = await import("../../routers/oauth/utils");
    resetConsentLimiter = utils.resetConsentDecisionRateLimitForTests;
    const { default: tokenRouter } = await import("../../routers/oauth/token");
    const { default: authorizationRouter } = await import(
      "../../routers/oauth/authorization"
    );

    await db
      .delete(schema.usersTable)
      .where(eq(schema.usersTable.email, EMAIL));
    await db
      .delete(schema.oauthClientsTable)
      .where(eq(schema.oauthClientsTable.client_id, CLIENT_ID));

    const signup = await auth.handler(
      new Request(`${APP_ORIGIN}/api/auth/sign-up/email`, {
        method: "POST",
        headers: { "content-type": "application/json", origin: APP_ORIGIN },
        body: JSON.stringify({
          email: EMAIL,
          password: PASSWORD,
          name: "itest",
        }),
      }),
    );
    expect(signup.status).toBe(200);
    USER_ID = ((await signup.json()) as { user: { id: string } }).user.id;
    expect(USER_ID).not.toBe("");

    await db.insert(schema.oauthClientsTable).values({
      client_id: CLIENT_ID,
      client_name: "itest public client",
      redirect_uris: [REDIRECT_URI],
      token_endpoint_auth_method: "none",
      approval_status: "approved",
    } as typeof schema.oauthClientsTable.$inferInsert);

    const app = express();
    app.use(utils.jsonParsingMiddleware);
    app.use(utils.urlencodedParsingMiddleware);
    app.use(authorizationRouter);
    app.use(tokenRouter);
    app.use(
      (
        _err: unknown,
        _req: express.Request,
        res: express.Response,
        _next: express.NextFunction,
      ) => {
        res.status(500).json({ error: "server_error" });
      },
    );
    await new Promise<void>((resolve) => {
      server = app.listen(0, "127.0.0.1", resolve);
    });
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  }, 60_000);

  beforeEach(async () => {
    resetConsentLimiter();
    await db
      .delete(schema.oauthAccessTokensTable)
      .where(eq(schema.oauthAccessTokensTable.user_id, USER_ID));
    await db
      .delete(schema.oauthAuthorizationCodesTable)
      .where(eq(schema.oauthAuthorizationCodesTable.user_id, USER_ID));
    await db
      .delete(schema.oauthSpentAuthorizationCodesTable)
      .where(eq(schema.oauthSpentAuthorizationCodesTable.user_id, USER_ID));
    await db
      .delete(schema.oauthConsumedConsentRequestsTable)
      .where(eq(schema.oauthConsumedConsentRequestsTable.user_id, USER_ID));
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  afterAll(async () => {
    await new Promise((resolve) => server?.close(resolve));
    if (db) {
      await db
        .delete(schema.usersTable)
        .where(eq(schema.usersTable.email, EMAIL));
      await db
        .delete(schema.oauthClientsTable)
        .where(eq(schema.oauthClientsTable.client_id, CLIENT_ID));
      const { pool } = await import("../index");
      await pool.end();
    }
    await suiteLock?.query(
      `SELECT pg_advisory_unlock(${INTEGRATION_DB_LOCK_KEY})`,
    );
    await suiteLock?.end();
  });

  // ------------------------------------------------------------- the router

  describe("the consent decision", () => {
    it("mints one code for one approval and records the request as used", async () => {
      const flow = await startFlow();

      const first = await decide(flow);

      expect(first.status).toBe(200);
      expect(first.code).toBeDefined();
      expect(await codesForUser()).toHaveLength(1);
      const markers = await markersForUser();
      expect(markers).toHaveLength(1);
      // Kept past the request's own ten-minute lifetime.
      expect(markers[0].expires_at.getTime()).toBeGreaterThan(
        Date.now() + 10 * 60 * 1000,
      );
    });

    it("mints exactly one code when the same request is submitted twice at once", async () => {
      const flow = await startFlow();

      const results = await Promise.all([decide(flow), decide(flow)]);

      const minted = results.filter((r) => r.code !== undefined);
      const refused = results.filter((r) => r.code === undefined);
      expect(minted).toHaveLength(1);
      expect(refused).toHaveLength(1);
      expect(refused[0].status).toBe(403);
      expect(await codesForUser()).toHaveLength(1);
      expect(await markersForUser()).toHaveLength(1);
    });

    it("mints exactly one code when many submissions race", async () => {
      const flow = await startFlow();

      const results = await Promise.all(
        Array.from({ length: 6 }, () => decide(flow)),
      );

      expect(results.filter((r) => r.code !== undefined)).toHaveLength(1);
      expect(await codesForUser()).toHaveLength(1);
    });

    it("mints nothing on a retry after the first code was redeemed", async () => {
      const flow = await startFlow();
      const first = await decide(flow);
      expect(first.code).toBeDefined();
      const redeemed = await redeem(first.code as string, flow.verifier);
      expect(redeemed.status).toBe(200);
      // Redeeming consumes the code row; the marker is what is left to say the
      // request was used.
      expect(await codesForUser()).toHaveLength(0);

      const retry = await decide(flow);

      expect(retry.status).toBe(403);
      expect(retry.code).toBeUndefined();
      expect(await codesForUser()).toHaveLength(0);
      expect(await markersForUser()).toHaveLength(1);
    });

    it("keeps the request usable when the code insert fails, and a retry mints once", async () => {
      const flow = await startFlow();
      const original = oauthRepository.setAuthCode.bind(oauthRepository);
      let failed = false;
      vi.spyOn(oauthRepository, "setAuthCode").mockImplementation(
        async (...args) => {
          if (!failed) {
            failed = true;
            throw new Error("simulated code insert failure");
          }
          return original(...args);
        },
      );

      const broken = await decide(flow);

      expect(broken.status).toBe(500);
      expect(broken.code).toBeUndefined();
      // The marker went down with the failed transaction.
      expect(await markersForUser()).toHaveLength(0);
      expect(await codesForUser()).toHaveLength(0);

      const retry = await decide(flow);

      expect(retry.status).toBe(200);
      expect(retry.code).toBeDefined();
      expect(await codesForUser()).toHaveLength(1);
      expect(await markersForUser()).toHaveLength(1);
    });

    it("does not use the request up on a denial", async () => {
      const flow = await startFlow();

      const denied = await decide(flow, "deny");
      expect(denied.status).toBe(302);
      expect(await markersForUser()).toHaveLength(0);

      // Same flow, same cookies: a denial clears nothing server-side, and a
      // later approval of the same signed request still mints once.
      const approved = await decide(flow);
      expect(approved.status).toBe(200);
      expect(await codesForUser()).toHaveLength(1);
    });

    it("lets a fresh request mint after an earlier one was used", async () => {
      const first = await startFlow();
      expect((await decide(first)).code).toBeDefined();

      const second = await startFlow();
      const minted = await decide(second);

      expect(minted.code).toBeDefined();
      expect(await markersForUser()).toHaveLength(2);
    });
  });

  // ---------------------------------------------------------- the repository

  describe("the repository", () => {
    it("reports true for the first consume of an id and false afterwards", async () => {
      const id = `rid-${randomBytes(6).toString("hex")}`;
      const expiresAt = Date.now() + 60_000;

      expect(
        await oauthRepository.consumeConsentRequest(id, USER_ID, expiresAt),
      ).toBe(true);
      expect(
        await oauthRepository.consumeConsentRequest(id, USER_ID, expiresAt),
      ).toBe(false);
      expect(
        await oauthRepository.consumeConsentRequest(
          `${id}-other`,
          USER_ID,
          expiresAt,
        ),
      ).toBe(true);
    });

    it("releases the id when the surrounding transaction rolls back", async () => {
      const id = `rid-${randomBytes(6).toString("hex")}`;
      const expiresAt = Date.now() + 60_000;

      await expect(
        oauthRepository.withUserLock(USER_ID, async (tx) => {
          expect(
            await oauthRepository.consumeConsentRequest(
              id,
              USER_ID,
              expiresAt,
              tx,
            ),
          ).toBe(true);
          throw new Error("rollback");
        }),
      ).rejects.toThrow("rollback");

      expect(
        await oauthRepository.consumeConsentRequest(id, USER_ID, expiresAt),
      ).toBe(true);
    });

    it("cleanupExpired reaps an expired marker and keeps a live one", async () => {
      const expired = `rid-expired-${randomBytes(6).toString("hex")}`;
      const live = `rid-live-${randomBytes(6).toString("hex")}`;
      await oauthRepository.consumeConsentRequest(
        expired,
        USER_ID,
        Date.now() - 1000,
      );
      await oauthRepository.consumeConsentRequest(
        live,
        USER_ID,
        Date.now() + 60_000,
      );

      await oauthRepository.cleanupExpired();

      const ids = (await markersForUser()).map((m) => m.request_id);
      expect(ids).toContain(live);
      expect(ids).not.toContain(expired);
    });
  });

  // ------------------------------------------------------------- the schema

  describe("migration 0048", () => {
    it("created the table with the user cascade the code relies on", async () => {
      const { rows } = await db.execute<{
        table_name: string | null;
        delete_rule: string;
      }>(sql`
        SELECT to_regclass('oauth_consumed_consent_requests')::text AS table_name,
               (SELECT rc.delete_rule
                  FROM information_schema.referential_constraints rc
                  JOIN information_schema.table_constraints tc
                    ON tc.constraint_name = rc.constraint_name
                 WHERE tc.table_name = 'oauth_consumed_consent_requests'
                 LIMIT 1) AS delete_rule
      `);

      expect(rows[0].table_name).toBe("oauth_consumed_consent_requests");
      expect(rows[0].delete_rule).toBe("CASCADE");
    });
  });
});
