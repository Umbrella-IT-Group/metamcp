/**
 * What the startup account handling does to REAL accounts: the real
 * better-auth instance from ../auth and the real `initializeEnvironmentConfiguration`
 * and `convergeConfiguredAdmins`, against a real Postgres. The module-mocked
 * twin (`bootstrap.order.test.ts`) pins the statements the entrypoint issues;
 * this file pins what a row, a hash, a session and a key look like afterwards.
 *
 *  - `BOOTSTRAP_RECREATE_USER` replaces the password of the existing account
 *    in place: same id, still disabled, still unverified, sessions revoked, the
 *    key it owns untouched (allowed CIDRs, policy mode, plane and scope);
 *  - it refuses, changing nothing, while basic auth is disabled;
 *  - a row bootstrap adopts by email stays unverified, so the administrator
 *    promotion skips it; a row bootstrap creates is verified and is promoted.
 *
 * Opt-in via TEST_DATABASE_URL, pointed at a disposable, migrated database:
 *
 *   cd apps/backend
 *   DATABASE_URL=<url> npx drizzle-kit migrate
 *   TEST_DATABASE_URL=<url> npx vitest run src/lib/bootstrap.accounts.integration.test.ts
 */
import { randomUUID } from "node:crypto";

import { Client } from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import { INTEGRATION_DB_LOCK_KEY } from "../db/repositories/integration-db-lock";

const TEST_DATABASE_URL = process.env.TEST_DATABASE_URL;
const describeIfDb = describe.skipIf(!TEST_DATABASE_URL);

const quiet = { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() };
vi.mock("@/utils/logger", () => ({ default: quiet }));
// The audit sink is its own concern (and its own pool); nothing here asserts
// on it.
vi.mock("./audit/admin-event", () => ({ emitAdminEvent: vi.fn() }));

const RUN = Date.now().toString(36);
const ORIGIN = "http://127.0.0.1:1";
const OLD_PASSWORD = `itest-old-password-${RUN}`;
const NEW_PASSWORD = `itest-new-password-${RUN}`;
const BASIC_AUTH_OFF_PASSWORD = `itest-refused-password-${RUN}`;

const BOOTSTRAP_ENV = [
  "BOOTSTRAP_USER_EMAIL",
  "BOOTSTRAP_USER_PASSWORD",
  "BOOTSTRAP_RECREATE_USER",
  "BOOTSTRAP_WARN_PASSWORD_CHANGE",
  "BOOTSTRAP_DISABLE_REGISTRATION_UI",
  "BOOTSTRAP_DISABLE_REGISTRATION_SSO",
] as const;

describeIfDb("startup account handling (real Postgres)", () => {
  let auth: typeof import("../auth").auth;
  let db: typeof import("../db/index").db;
  let schema: typeof import("../db/schema");
  let eq: typeof import("drizzle-orm").eq;
  let initializeEnvironmentConfiguration: typeof import("./bootstrap.service").initializeEnvironmentConfiguration;
  let convergeConfiguredAdmins: typeof import("./admin-converge").convergeConfiguredAdmins;
  let setBootstrapSignupAllowed: typeof import("./bootstrap-signup-override").setBootstrapSignupAllowed;
  let suiteLock: Client;
  const createdEmails: string[] = [];
  const savedConfig = new Map<string, string | undefined>();
  const savedEnv: Record<string, string | undefined> = {};
  const CONFIG_KEYS = [
    "DISABLE_SIGNUP",
    "DISABLE_SSO_SIGNUP",
    "DISABLE_BASIC_AUTH",
  ];

  const emailFor = (label: string) => {
    const email = `itest-bootstrap-${label}-${RUN}@example.test`;
    createdEmails.push(email);
    return email;
  };

  async function setConfig(key: string, value: string) {
    await db
      .insert(schema.configTable)
      .values({ id: key, value })
      .onConflictDoUpdate({
        target: [schema.configTable.id],
        set: { value },
      });
  }

  async function userByEmail(email: string) {
    const [user] = await db
      .select()
      .from(schema.usersTable)
      .where(eq(schema.usersTable.email, email));
    return user;
  }

  async function authCall(path: string, body: unknown) {
    return await auth.handler(
      new Request(`${ORIGIN}/api/auth${path}`, {
        method: "POST",
        headers: new Headers({
          "content-type": "application/json",
          origin: ORIGIN,
        }),
        body: JSON.stringify(body),
      }),
    );
  }

  /** Sign an account up the way an operator would, then sign in so it holds sessions. */
  async function createAccountWithSession(email: string, password: string) {
    setBootstrapSignupAllowed(true);
    try {
      const signUp = await authCall("/sign-up/email", {
        email,
        password,
        name: "itest account",
      });
      expect(signUp.status).toBe(200);
    } finally {
      setBootstrapSignupAllowed(false);
    }
    const signIn = await authCall("/sign-in/email", { email, password });
    expect(signIn.status).toBe(200);
    return await userByEmail(email);
  }

  async function credentialHash(userId: string) {
    const [account] = await db
      .select()
      .from(schema.accountsTable)
      .where(eq(schema.accountsTable.userId, userId));
    return account?.password ?? null;
  }

  async function passwordVerifies(userId: string, password: string) {
    const hash = await credentialHash(userId);
    if (!hash) return false;
    const context = await auth.$context;
    return await context.password.verify({ hash, password });
  }

  async function sessionCount(userId: string) {
    const rows = await db
      .select()
      .from(schema.sessionsTable)
      .where(eq(schema.sessionsTable.userId, userId));
    return rows.length;
  }

  function bootstrapEnv(email: string, password: string, recreate: boolean) {
    process.env.BOOTSTRAP_USER_EMAIL = email;
    process.env.BOOTSTRAP_USER_PASSWORD = password;
    process.env.BOOTSTRAP_RECREATE_USER = recreate ? "true" : "false";
    process.env.BOOTSTRAP_WARN_PASSWORD_CHANGE = "false";
    process.env.BOOTSTRAP_DISABLE_REGISTRATION_UI = "true";
    process.env.BOOTSTRAP_DISABLE_REGISTRATION_SSO = "true";
  }

  beforeAll(async () => {
    process.env.DATABASE_URL = TEST_DATABASE_URL;
    process.env.BETTER_AUTH_SECRET = `itest-throwaway-secret-${RUN}`;
    process.env.APP_URL = ORIGIN;
    for (const key of BOOTSTRAP_ENV) savedEnv[key] = process.env[key];
    suiteLock = new Client({ connectionString: TEST_DATABASE_URL });
    await suiteLock.connect();
    await suiteLock.query(
      `SELECT pg_advisory_lock(${INTEGRATION_DB_LOCK_KEY})`,
    );

    ({ db } = await import("../db/index"));
    schema = await import("../db/schema");
    ({ eq } = await import("drizzle-orm"));
    ({ auth } = await import("../auth"));
    ({ initializeEnvironmentConfiguration } = await import(
      "./bootstrap.service"
    ));
    ({ convergeConfiguredAdmins } = await import("./admin-converge"));
    ({ setBootstrapSignupAllowed } = await import(
      "./bootstrap-signup-override"
    ));

    // The suite writes the global registration rows; put them back after.
    for (const key of CONFIG_KEYS) {
      const [row] = await db
        .select()
        .from(schema.configTable)
        .where(eq(schema.configTable.id, key));
      savedConfig.set(key, row?.value);
    }
  }, 60_000);

  afterAll(async () => {
    if (db) {
      for (const email of createdEmails) {
        await db
          .delete(schema.usersTable)
          .where(eq(schema.usersTable.email, email));
      }
      for (const [key, value] of savedConfig) {
        if (value === undefined) {
          await db
            .delete(schema.configTable)
            .where(eq(schema.configTable.id, key));
        } else {
          await setConfig(key, value);
        }
      }
      for (const email of createdEmails) {
        await db
          .delete(schema.configTable)
          .where(
            eq(
              schema.configTable.id,
              `BOOTSTRAP_USER_PASSWORD_FINGERPRINT_${email}`,
            ),
          );
      }
      const { pool } = await import("../db/index");
      await pool.end();
    }
    for (const key of BOOTSTRAP_ENV) {
      if (savedEnv[key] === undefined) delete process.env[key];
      else process.env[key] = savedEnv[key];
    }
    await suiteLock?.query(
      `SELECT pg_advisory_unlock(${INTEGRATION_DB_LOCK_KEY})`,
    );
    await suiteLock?.end();
  });

  it("replaces the password of a disabled account in place and leaves its id, flags and keys alone", async () => {
    const email = emailFor("recreate");
    await setConfig("DISABLE_BASIC_AUTH", "false");
    const before = await createAccountWithSession(email, OLD_PASSWORD);
    // Sign-up and sign-in each open one.
    expect(await sessionCount(before.id)).toBeGreaterThan(0);

    // Lock the account and give it a key carrying every policy column the old
    // delete-and-recreate dropped.
    await db
      .update(schema.usersTable)
      .set({ disabled: true, disabled_at: new Date() })
      .where(eq(schema.usersTable.id, before.id));
    const keyName = `itest-key-${RUN}`;
    await db.insert(schema.apiKeysTable).values({
      name: keyName,
      key_hash: `itest-hash-${randomUUID()}`,
      last4: "abcd",
      user_id: before.id,
      is_active: true,
      allowed_cidrs: ["203.0.113.0/24"],
      ip_policy_mode: "enforce",
      admin_plane: true,
      admin_plane_scope: "operator",
    });
    const keyBefore = (
      await db
        .select()
        .from(schema.apiKeysTable)
        .where(eq(schema.apiKeysTable.user_id, before.id))
    )[0];

    bootstrapEnv(email, NEW_PASSWORD, true);
    await initializeEnvironmentConfiguration();

    const after = await userByEmail(email);
    expect(after.id).toBe(before.id);
    expect(after.disabled).toBe(true);
    expect(after.emailVerified).toBe(false);
    expect(after.role).toBe("member");

    expect(await passwordVerifies(before.id, NEW_PASSWORD)).toBe(true);
    expect(await passwordVerifies(before.id, OLD_PASSWORD)).toBe(false);
    // The old sessions were revoked with the old password.
    expect(await sessionCount(before.id)).toBe(0);

    const keyAfter = (
      await db
        .select()
        .from(schema.apiKeysTable)
        .where(eq(schema.apiKeysTable.user_id, before.id))
    )[0];
    expect(keyAfter).toEqual(keyBefore);
    expect(keyAfter).toMatchObject({
      name: keyName,
      allowed_cidrs: ["203.0.113.0/24"],
      ip_policy_mode: "enforce",
      admin_plane: true,
      admin_plane_scope: "operator",
    });

    // A second boot with the same configuration changes nothing further.
    const hashAfterFirst = await credentialHash(before.id);
    await initializeEnvironmentConfiguration();
    expect(await credentialHash(before.id)).toBe(hashAfterFirst);
  });

  it("refuses to touch the account while basic auth is disabled", async () => {
    const email = emailFor("basic-off");
    await setConfig("DISABLE_BASIC_AUTH", "false");
    const before = await createAccountWithSession(email, OLD_PASSWORD);
    const hashBefore = await credentialHash(before.id);
    const sessionsBefore = await sessionCount(before.id);
    expect(sessionsBefore).toBeGreaterThan(0);
    await setConfig("DISABLE_BASIC_AUTH", "true");

    bootstrapEnv(email, BASIC_AUTH_OFF_PASSWORD, true);
    await initializeEnvironmentConfiguration();

    expect((await userByEmail(email)).id).toBe(before.id);
    expect(await credentialHash(before.id)).toBe(hashBefore);
    expect(await passwordVerifies(before.id, OLD_PASSWORD)).toBe(true);
    // Not signed out either: nothing was changed.
    expect(await sessionCount(before.id)).toBe(sessionsBefore);
  });

  it("does not mark an adopted account verified, so the promotion skips it until it is", async () => {
    const email = emailFor("adopted");
    await setConfig("DISABLE_BASIC_AUTH", "false");
    const before = await createAccountWithSession(email, OLD_PASSWORD);
    expect(before.emailVerified).toBe(false);

    bootstrapEnv(email, OLD_PASSWORD, false);
    await initializeEnvironmentConfiguration();
    expect((await userByEmail(email)).emailVerified).toBe(false);

    const skipped = await convergeConfiguredAdmins({
      METAMCP_ADMIN_EMAIL: email,
    });
    expect(skipped.promoted).toEqual([]);
    expect(skipped.ineligible).toEqual([{ email, reason: "unverified" }]);
    expect((await userByEmail(email)).role).toBe("member");

    // Once the address is verified the same configuration promotes it.
    await db
      .update(schema.usersTable)
      .set({ emailVerified: true })
      .where(eq(schema.usersTable.id, before.id));
    const promoted = await convergeConfiguredAdmins({
      METAMCP_ADMIN_EMAIL: email,
    });
    expect(promoted.promoted).toEqual([before.id]);
    expect((await userByEmail(email)).role).toBe("admin");
  });

  it("verifies and promotes a new account with a mixed-case configured email", async () => {
    const email = emailFor("created");
    const configuredEmail = email.replace("created", "Created");
    await setConfig("DISABLE_SIGNUP", "true");
    await setConfig("DISABLE_BASIC_AUTH", "false");

    bootstrapEnv(configuredEmail, NEW_PASSWORD, false);
    await initializeEnvironmentConfiguration();

    const created = await userByEmail(email);
    expect(created).toBeDefined();
    expect(created.emailVerified).toBe(true);
    expect(await passwordVerifies(created.id, NEW_PASSWORD)).toBe(true);

    const promoted = await convergeConfiguredAdmins({
      METAMCP_ADMIN_EMAIL: configuredEmail,
    });
    expect(promoted.promoted).toEqual([created.id]);

    bootstrapEnv(configuredEmail, OLD_PASSWORD, true);
    await initializeEnvironmentConfiguration();
    expect((await userByEmail(email)).id).toBe(created.id);
    expect(await passwordVerifies(created.id, OLD_PASSWORD)).toBe(true);
  });

  it("keeps a closed gate closed for a visitor after the boot", async () => {
    bootstrapEnv(emailFor("gate"), NEW_PASSWORD, false);
    await initializeEnvironmentConfiguration();

    const visitor = emailFor("visitor");
    const response = await authCall("/sign-up/email", {
      email: visitor,
      password: NEW_PASSWORD,
      name: "visitor",
    });
    expect(response.ok).toBe(false);
    expect(await userByEmail(visitor)).toBeUndefined();
  });
});
