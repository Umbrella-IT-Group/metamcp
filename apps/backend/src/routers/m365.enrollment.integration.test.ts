/**
 * The M365 enrollment callback against a REAL Postgres and the real repositories.
 *
 * The code exchange is a network round trip of unbounded length. A revoke, a
 * disable or a delete that lands during it must win: the grant Microsoft just
 * issued is not kept, a grant that already existed is not re-activated or
 * overwritten, and a fresh sign-in after a revoke (a NEW session) cannot finish
 * an enrollment that began on the old one. A stubbed repository agrees with
 * itself, so each of these is driven through the real transaction:
 *
 *  - the admin change happens INSIDE the exchange stub, which is the moment it
 *    matters, using the real `usersRepository` methods;
 *  - the lock cases hold a competing transaction open (a revoke that has taken
 *    the user's credential lock and deleted the sessions, a disable that has
 *    locked the account row) and prove the callback queues behind it, by
 *    watching pg_locks rather than by timing, then refuses once it commits.
 *    The re-check is only worth anything if it runs UNDER those locks.
 *
 * Opt-in via TEST_DATABASE_URL, pointed at a disposable, migrated database:
 *
 *   cd apps/backend
 *   DATABASE_URL=<url> npx drizzle-kit migrate
 *   TEST_DATABASE_URL=<url> npx vitest run \
 *     src/routers/m365.enrollment.integration.test.ts
 */
import { randomBytes, randomUUID } from "node:crypto";
import type { Server } from "node:http";

import { eq, inArray } from "drizzle-orm";
import express from "express";
import { Client, type PoolClient } from "pg";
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

import { INTEGRATION_DB_LOCK_KEY } from "../db/repositories/integration-db-lock";
import { encryptRefreshToken } from "../lib/m365/crypto";
import logger from "../utils/logger";

const TEST_DATABASE_URL = process.env.TEST_DATABASE_URL;
const KEK = randomBytes(32);
const realFetch = globalThis.fetch;

const { getSessionMock } = vi.hoisted(() => ({ getSessionMock: vi.fn() }));
vi.mock("@/auth", () => ({ auth: { api: { getSession: getSessionMock } } }));

describe.skipIf(!TEST_DATABASE_URL)(
  "M365 enrollment callback against a real Postgres",
  () => {
    type Db = (typeof import("../db/index"))["db"];
    type Pool = (typeof import("../db/index"))["pool"];
    type Schema = typeof import("../db/schema");
    type UsersRepo =
      (typeof import("../db/repositories/users.repo"))["usersRepository"];

    let db: Db;
    let pool: Pool;
    let schema: Schema;
    let usersRepo: UsersRepo;
    let resetPending: () => void;
    let suiteLock: PoolClient;
    let observer: Client;
    let holder: Client;
    let server: Server;
    let baseUrl: string;
    let userId: string;
    let adminId: string;
    let sessionId: string;
    let onExchange: () => Promise<void>;
    let exchangeCalls: number;
    const created: string[] = [];

    async function createUser(role = "member"): Promise<string> {
      const id = randomUUID();
      await db.insert(schema.usersTable).values({
        id,
        name: "m365 enrollment fixture",
        email: `m365-enroll-${id}@example.com`,
        role,
      });
      created.push(id);
      return id;
    }

    async function createSession(forUser = userId): Promise<string> {
      const id = randomUUID();
      await db.insert(schema.sessionsTable).values({
        id,
        token: randomUUID(),
        userId: forUser,
        expiresAt: new Date(Date.now() + 60 * 60 * 1000),
      });
      return id;
    }

    /** What better-auth would answer for the cookie the browser sends. */
    function browserHoldsSession(id: string) {
      sessionId = id;
      getSessionMock.mockResolvedValue({
        user: { id: userId, email: `m365-enroll-${userId}@example.com` },
        session: { id },
      });
    }

    async function rowOf() {
      const [row] = await db
        .select()
        .from(schema.m365UserTokensTable)
        .where(eq(schema.m365UserTokensTable.user_id, userId));
      return row;
    }

    async function startEnrollment(): Promise<string> {
      const response = await realFetch(`${baseUrl}/m365/enroll`, {
        redirect: "manual",
      });
      expect(response.status).toBe(302);
      const state = new URL(
        response.headers.get("location") ?? "",
      ).searchParams.get("state");
      expect(state).toBeTruthy();
      return state ?? "";
    }

    const callback = (state: string) =>
      realFetch(
        `${baseUrl}/m365/callback?code=authcode&state=${encodeURIComponent(state)}`,
      );

    function exchangeBody() {
      const payload = Buffer.from(
        JSON.stringify({
          oid: "oid-new",
          tid: "tid-1",
          preferred_username: `m365-enroll-${userId}@example.com`,
        }),
      ).toString("base64url");
      return JSON.stringify({
        access_token: "graph-at",
        refresh_token: "entra-rt-new",
        id_token: `x.${payload}.y`,
        scope: "User.Read",
      });
    }

    /** Wait (no sleep) until some other backend is queued on a lock. */
    async function waitForQueuedWaiter(): Promise<void> {
      for (let attempt = 0; attempt < 200_000; attempt++) {
        const { rows } = await observer.query<{ n: number }>(
          `SELECT count(*)::int AS n FROM pg_locks l
            WHERE NOT l.granted AND l.pid <> pg_backend_pid()`,
        );
        if ((rows[0]?.n ?? 0) >= 1) return;
      }
      throw new Error("the callback never queued behind the open transaction");
    }

    async function existingGrant(): Promise<string> {
      const ciphertext = encryptRefreshToken("entra-rt-old", KEK, "k1");
      await db.insert(schema.m365UserTokensTable).values({
        user_id: userId,
        entra_oid: "oid-old",
        tenant_id: "tid-1",
        entra_upn: "old@example.com",
        rt_ciphertext: ciphertext,
        kek_id: "k1",
        scopes_granted: "User.Read",
        status: "active",
      });
      return ciphertext;
    }

    beforeAll(async () => {
      process.env.DATABASE_URL = TEST_DATABASE_URL;
      ({ db, pool } = await import("../db/index"));
      schema = await import("../db/schema");
      ({ usersRepository: usersRepo } = await import(
        "../db/repositories/users.repo"
      ));
      const routerModule = await import("./m365");
      resetPending = routerModule.__resetPendingEnrollmentsForTesting;

      suiteLock = await pool.connect();
      await suiteLock.query("SELECT pg_advisory_lock($1)", [
        INTEGRATION_DB_LOCK_KEY,
      ]);
      observer = new Client({ connectionString: TEST_DATABASE_URL });
      await observer.connect();
      holder = new Client({ connectionString: TEST_DATABASE_URL });
      await holder.connect();

      const app = express();
      app.use(express.json());
      app.use(routerModule.default);
      await new Promise<void>((resolve) => {
        server = app.listen(0, "127.0.0.1", resolve);
      });
      const address = server.address();
      if (typeof address !== "object" || !address) throw new Error("no port");
      baseUrl = `http://127.0.0.1:${address.port}`;

      // Entra's token endpoint is the only outbound call; everything else (the
      // test's own requests to this server) goes through the real fetch.
      globalThis.fetch = (async (url: string | URL, init?: RequestInit) => {
        if (String(url).includes("login.microsoftonline.com")) {
          exchangeCalls += 1;
          await onExchange();
          return new Response(exchangeBody(), { status: 200 });
        }
        return realFetch(url as never, init as never);
      }) as typeof fetch;
    });

    beforeEach(async () => {
      userId = await createUser();
      adminId = await createUser("admin");
      browserHoldsSession(await createSession());
      resetPending();
      exchangeCalls = 0;
      onExchange = async () => undefined;
      vi.stubEnv("M365_TENANT_ID", "tid-1");
      vi.stubEnv("M365_CLIENT_ID", "cid-1");
      vi.stubEnv("M365_CLIENT_SECRET", "secret-1");
      vi.stubEnv("M365_TOKEN_KEK", KEK.toString("base64"));
      vi.stubEnv("APP_URL", "https://mcp.example.com");
      vi.stubEnv("M365_ENVELOPE_WRITE_VERSION", "");
      vi.stubEnv("M365_ENVELOPE_STRICT", "");
      for (const level of ["info", "warn", "error"] as const) {
        vi.spyOn(logger, level).mockImplementation(() => undefined);
      }
    });

    afterEach(async () => {
      vi.unstubAllEnvs();
      vi.restoreAllMocks();
      try {
        await holder.query("ROLLBACK");
      } catch {
        // No open transaction.
      }
      // Sessions and token rows cascade with their user.
      if (created.length > 0) {
        await db
          .delete(schema.usersTable)
          .where(inArray(schema.usersTable.id, created.splice(0)));
      }
    });

    afterAll(async () => {
      globalThis.fetch = realFetch;
      try {
        await suiteLock?.query("SELECT pg_advisory_unlock($1)", [
          INTEGRATION_DB_LOCK_KEY,
        ]);
      } finally {
        suiteLock?.release();
        await observer?.end();
        await holder?.end();
        await new Promise((resolve) => server?.close(resolve));
        await pool?.end();
      }
    });

    // ------------------------------------------------------------ baseline

    it("stores the grant for a live session and an enabled account", async () => {
      const response = await callback(await startEnrollment());

      expect(response.status).toBe(200);
      const row = await rowOf();
      expect(row?.status).toBe("active");
      expect(row?.entra_oid).toBe("oid-new");
      expect(row?.rt_ciphertext).not.toContain("entra-rt-new");
    });

    it("replaces an existing grant, switching accounts, for a live session", async () => {
      await existingGrant();
      const response = await callback(await startEnrollment());

      expect(response.status).toBe(200);
      expect((await rowOf())?.entra_oid).toBe("oid-new");
    });

    // ------------------------------------------- changes DURING the exchange

    it("a revoke during the exchange keeps the new grant out", async () => {
      onExchange = async () => {
        await usersRepo.revokeAccess(userId);
      };

      const response = await callback(await startEnrollment());

      expect(exchangeCalls).toBe(1);
      expect(response.status).toBe(403);
      expect(await rowOf()).toBeUndefined();
    });

    it("a revoke during the exchange does not re-activate or overwrite an existing grant", async () => {
      const before = await existingGrant();
      onExchange = async () => {
        const summary = await usersRepo.revokeAccess(userId);
        expect(summary.m365_tokens_revoked).toBe(1);
      };

      const response = await callback(await startEnrollment());

      expect(response.status).toBe(403);
      const row = await rowOf();
      // Still the revoke's result: not active, and not the grant Microsoft just
      // issued.
      expect(row?.status).toBe("reauth_required");
      expect(row?.rt_ciphertext).toBe(before);
      expect(row?.entra_oid).toBe("oid-old");
    });

    it("a disable during the exchange keeps the new grant out", async () => {
      const before = await existingGrant();
      onExchange = async () => {
        await usersRepo.setDisabled(userId, true, adminId);
      };

      const response = await callback(await startEnrollment());

      expect(response.status).toBe(403);
      const row = await rowOf();
      expect(row?.rt_ciphertext).toBe(before);
      expect(row?.entra_oid).toBe("oid-old");
    });

    it("a delete during the exchange is a clean refusal, not a server error", async () => {
      onExchange = async () => {
        expect(await usersRepo.deleteById(userId)).toBe(true);
      };

      const response = await callback(await startEnrollment());

      expect(response.status).toBe(403);
      expect(await response.text()).toContain("session ended");
      expect(await rowOf()).toBeUndefined();
    });

    it("a fresh sign-in after a revoke cannot finish an enrollment begun on the old session", async () => {
      const state = await startEnrollment();
      const oldSession = sessionId;
      await usersRepo.revokeAccess(userId);
      // The user signs back in: the same account, a NEW session.
      const fresh = await createSession();
      expect(fresh).not.toBe(oldSession);
      browserHoldsSession(fresh);

      const response = await callback(state);

      // Refused before the exchange is even attempted.
      expect(response.status).toBe(403);
      expect(exchangeCalls).toBe(0);
      expect(await rowOf()).toBeUndefined();

      // A flow begun on the new session completes normally.
      const next = await callback(await startEnrollment());
      expect(next.status).toBe(200);
      expect((await rowOf())?.status).toBe("active");
    });

    it("a revoke that lands before the callback's write, with the exchange already done, is judged under the lock", async () => {
      // The revoke has taken the user's credential lock and deleted the session
      // rows but has not committed. The callback's pre-exchange session check
      // still sees a live session (the delete is not visible yet), so only a
      // re-check made after waiting for the lock can refuse.
      const state = await startEnrollment();
      await holder.query("BEGIN");
      await holder.query(
        "SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))",
        ["metamcp.oauth.user", userId],
      );
      await holder.query("DELETE FROM sessions WHERE user_id = $1", [userId]);

      const pending = callback(state);
      await waitForQueuedWaiter();
      await holder.query("COMMIT");
      const response = await pending;

      expect(response.status).toBe(403);
      expect(await rowOf()).toBeUndefined();
    });

    it("a disable that has locked the account row is waited for, then honoured", async () => {
      const state = await startEnrollment();
      await holder.query("BEGIN");
      await holder.query("SELECT id FROM users WHERE id = $1 FOR UPDATE", [
        userId,
      ]);
      await holder.query("UPDATE users SET disabled = true WHERE id = $1", [
        userId,
      ]);

      const pending = callback(state);
      await waitForQueuedWaiter();
      await holder.query("COMMIT");
      const response = await pending;

      expect(response.status).toBe(403);
      expect(await rowOf()).toBeUndefined();
    });
  },
);
