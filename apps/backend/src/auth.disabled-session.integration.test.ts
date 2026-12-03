/**
 * A locked account's existing session cookie against the REAL better-auth
 * handler, the real relay, a real cookie and a real Postgres.
 *
 * auth-disabled-session.test.ts drives the hook over every path with the
 * session lookup replaced. This file is the end-to-end statement: sign in as a
 * real account, lock it, and show that its own cookie no longer reaches the
 * profile and credential routes, while sign-out, the signed-out `get-session`
 * answer and everyone else's sign-in (including through the locked account's
 * stale cookie, as in a shared browser) are untouched.
 *
 * Opt-in via TEST_DATABASE_URL, pointed at a disposable, migrated database:
 *
 *   cd apps/backend
 *   DATABASE_URL=<url> npx drizzle-kit migrate
 *   TEST_DATABASE_URL=<url> npx vitest run \
 *     src/auth.disabled-session.integration.test.ts
 */
import { randomUUID } from "node:crypto";
import type { Server } from "node:http";

import { hashPassword } from "better-auth/crypto";
import { eq, inArray } from "drizzle-orm";
import express from "express";
import type { PoolClient } from "pg";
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

import { INTEGRATION_DB_LOCK_KEY } from "./db/repositories/integration-db-lock";

const TEST_DATABASE_URL = process.env.TEST_DATABASE_URL;
const APP_URL = "http://localhost:12008";
const PASSWORD = "correct horse battery staple 1!";

vi.mock("./lib/audit/auth-hook-audit", () => ({
  emitSignupDenied: vi.fn(),
  emitSignupCreated: vi.fn(),
  emitSessionCreated: vi.fn(),
  emitSessionRevoked: vi.fn(),
}));

describe.skipIf(!TEST_DATABASE_URL)(
  "a disabled account's session against the real better-auth handler",
  () => {
    type Db = (typeof import("./db/index"))["db"];
    type Pool = (typeof import("./db/index"))["pool"];
    type Schema = typeof import("./db/schema");

    let db: Db;
    let pool: Pool;
    let schema: Schema;
    let suiteLock: PoolClient;
    let server: Server;
    let baseUrl: string;
    let setAuditSink: (typeof import("./lib/audit/audit-emitter"))["setAuditSinkForTesting"];
    const created: string[] = [];

    async function createAccount(): Promise<{ id: string; email: string }> {
      const id = randomUUID();
      const email = `disabled-session-${id}@example.test`;
      await db.insert(schema.usersTable).values({
        id,
        name: "Fixture",
        email,
        role: "member",
        emailVerified: true,
      });
      await db.insert(schema.accountsTable).values({
        id: randomUUID(),
        accountId: id,
        providerId: "credential",
        userId: id,
        password: await hashPassword(PASSWORD),
      });
      created.push(id);
      return { id, email };
    }

    function api(
      path: string,
      init: { method?: string; body?: unknown; cookie?: string } = {},
    ) {
      return fetch(`${baseUrl}/api/auth${path}`, {
        method: init.method ?? "POST",
        headers: {
          "content-type": "application/json",
          origin: APP_URL,
          ...(init.cookie ? { cookie: init.cookie } : {}),
        },
        body:
          init.method === "GET" ? undefined : JSON.stringify(init.body ?? {}),
      });
    }

    /** Sign in over HTTP; returns the Cookie header a browser would send back. */
    async function signIn(email: string): Promise<string> {
      const response = await api("/sign-in/email", {
        body: { email, password: PASSWORD },
      });
      expect(response.status).toBe(200);
      const cookie = response.headers
        .getSetCookie()
        .map((line) => line.split(";")[0])
        .join("; ");
      expect(cookie).toContain("session_token=");
      return cookie;
    }

    const lock = (id: string) =>
      db
        .update(schema.usersTable)
        .set({ disabled: true })
        .where(eq(schema.usersTable.id, id));

    beforeAll(async () => {
      process.env.DATABASE_URL = TEST_DATABASE_URL;
      process.env.BETTER_AUTH_SECRET ??= "test-secret-not-a-real-key";
      process.env.APP_URL = APP_URL;
      ({ db, pool } = await import("./db/index"));
      schema = await import("./db/schema");
      ({ setAuditSinkForTesting: setAuditSink } = await import(
        "./lib/audit/audit-emitter"
      ));
      const { authApiRelay } = await import("./routers/auth-relay");

      suiteLock = await pool.connect();
      await suiteLock.query("SELECT pg_advisory_lock($1)", [
        INTEGRATION_DB_LOCK_KEY,
      ]);

      const app = express();
      app.use(express.json());
      app.use(authApiRelay);
      await new Promise<void>((resolve) => {
        server = app.listen(0, "127.0.0.1", resolve);
      });
      const address = server.address();
      if (typeof address !== "object" || !address) throw new Error("no port");
      baseUrl = `http://127.0.0.1:${address.port}`;
    });

    beforeEach(() => {
      setAuditSink(async () => undefined);
    });

    afterEach(async () => {
      setAuditSink(undefined);
      if (created.length > 0) {
        await db
          .delete(schema.usersTable)
          .where(inArray(schema.usersTable.id, created.splice(0)));
      }
    });

    afterAll(async () => {
      try {
        await suiteLock?.query("SELECT pg_advisory_unlock($1)", [
          INTEGRATION_DB_LOCK_KEY,
        ]);
      } finally {
        suiteLock?.release();
        await new Promise((resolve) => server?.close(resolve));
        await pool?.end();
      }
    });

    it("an enabled account signs in with a password and edits its own profile", async () => {
      const { id, email } = await createAccount();
      const cookie = await signIn(email);

      const update = await api("/update-user", {
        cookie,
        body: { name: "Renamed" },
      });
      expect(update.status).toBe(200);
      const [row] = await db
        .select({ name: schema.usersTable.name })
        .from(schema.usersTable)
        .where(eq(schema.usersTable.id, id));
      expect(row?.name).toBe("Renamed");
    });

    it("a signed-out get-session still answers 200 null", async () => {
      const response = await api("/get-session", { method: "GET" });
      expect(response.status).toBe(200);
      expect(await response.json()).toBeNull();
    });

    it("refuses update-user, change-password and unlink-account once the account is locked", async () => {
      const { id, email } = await createAccount();
      const cookie = await signIn(email);
      await lock(id);

      const update = await api("/update-user", {
        cookie,
        body: { name: "Locked Out Edit" },
      });
      expect(update.status).toBe(403);
      expect(await update.json()).toMatchObject({
        message: "This account has been disabled.",
      });

      const change = await api("/change-password", {
        cookie,
        body: { currentPassword: PASSWORD, newPassword: "another one 22!!" },
      });
      expect(change.status).toBe(403);

      const unlink = await api("/unlink-account", {
        cookie,
        body: { providerId: "credential" },
      });
      expect(unlink.status).toBe(403);

      // Nothing was written.
      const [user] = await db
        .select({ name: schema.usersTable.name })
        .from(schema.usersTable)
        .where(eq(schema.usersTable.id, id));
      expect(user?.name).toBe("Fixture");
      const accounts = await db
        .select({ password: schema.accountsTable.password })
        .from(schema.accountsTable)
        .where(eq(schema.accountsTable.userId, id));
      expect(accounts).toHaveLength(1);
    });

    it("refuses a profile update when the session lookup fails", async () => {
      const { id, email } = await createAccount();
      const cookie = await signIn(email);
      await lock(id);

      const { auth } = await import("./auth");
      const { internalAdapter } = await auth.$context;
      const lookup = vi
        .spyOn(internalAdapter, "findSession")
        .mockRejectedValueOnce(new Error("transient session read failure"));
      try {
        const update = await api("/update-user", {
          cookie,
          body: { name: "Locked Out Edit" },
        });
        const [user] = await db
          .select({ name: schema.usersTable.name })
          .from(schema.usersTable)
          .where(eq(schema.usersTable.id, id));

        expect(update.status).toBe(500);
        expect(user?.name).toBe("Fixture");
        expect(lookup).toHaveBeenCalledTimes(1);
      } finally {
        lookup.mockRestore();
      }
    });

    it("a locked account can still sign out, and get-session answers as before", async () => {
      const { id, email } = await createAccount();
      const cookie = await signIn(email);
      await lock(id);

      const session = await api("/get-session", { method: "GET", cookie });
      expect(session.status).toBe(200);
      expect(await session.json()).toMatchObject({ user: { id } });

      const out = await api("/sign-out", { cookie });
      expect(out.status).toBe(200);
      const left = await db
        .select({ id: schema.sessionsTable.id })
        .from(schema.sessionsTable)
        .where(eq(schema.sessionsTable.userId, id));
      expect(left).toHaveLength(0);
    });

    it("a locked account cannot sign in again", async () => {
      const { id, email } = await createAccount();
      await lock(id);
      const response = await api("/sign-in/email", {
        body: { email, password: PASSWORD },
      });
      expect(response.status).toBe(403);
      expect(await response.json()).toMatchObject({
        message: "This account has been disabled.",
      });
    });

    it("a locked account's stale cookie does not stop someone else signing in", async () => {
      const locked = await createAccount();
      const staleCookie = await signIn(locked.email);
      await lock(locked.id);
      const other = await createAccount();

      // The shared-browser case: the other person's sign-in request carries the
      // locked account's cookie. It must be served, and must open a session for
      // the other person.
      const response = await api("/sign-in/email", {
        cookie: staleCookie,
        body: { email: other.email, password: PASSWORD },
      });
      expect(response.status).toBe(200);
      expect(await response.json()).toMatchObject({
        user: { id: other.id },
      });
    });
  },
);
