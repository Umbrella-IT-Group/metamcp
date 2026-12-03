/**
 * Module-mocked WIRING tests for the bootstrap entrypoint
 * (`initializeEnvironmentConfiguration`). These drive the REAL entrypoint
 * against a chain-stub `db` (same convention as
 * `api-keys.repo.member-scope.test.ts`; the Postgres-backed twin of the
 * account cases is `bootstrap.accounts.integration.test.ts`) and assert on
 * the ORDER and SHAPE of the statements it issues:
 *
 *  - `BOOTSTRAP_RECREATE_USER` replaces the credential of the EXISTING
 *    account in place: no account, key or user-row delete, no sign-up, no
 *    key rewrite, and it refuses (changing nothing) while basic auth is
 *    off. Only the entrypoint can show that no delete is ever issued;
 *  - a row bootstrap ADOPTS by email is not marked verified, and a row it
 *    creates is;
 *  - the registration controls resolve FAIL-CLOSED from an unset environment
 *    and leave an audit row when, and only when, a boot actually moves the
 *    effective state (a missing row is closed, so it moves nothing);
 *  - the controls are written FIRST, before validation can stop the pass and
 *    before any account is touched, and a failed write stops the pass rather
 *    than logging success;
 *  - the boot shape production runs (both controls set, no bootstrap user, no
 *    admin email) issues nothing but the two config writes;
 *  - the BOOTSTRAP SIGNUP EXEMPTION is opened around the user pass and closed
 *    in a `finally` after it, including when that pass throws. `ensureUser`
 *    signs a NEW user up through the very route DISABLE_SIGNUP closes, and the
 *    flag PERSISTS, so the stored `true` is what refuses and only the
 *    exemption lets bootstrap through. Only the entrypoint can show the
 *    flag's lifetime.
 *
 * Env-driven config: each test writes the BOOTSTRAP_* vars it needs and the
 * suite restores the original environment afterwards.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// auth.ts throws without BETTER_AUTH_SECRET and connects to postgres.
//
// `authCallLog` records, per sign-up call, the length of `statementLog` and
// whether the bootstrap exemption was open. Neither is visible in the
// statement log (`ensureUser` creates users through `auth.handler`, not
// through a logged insert), and both are safety properties: the first answers
// "which came first, the sign-up or the config write", the second answers
// "was bootstrap allowed through the gate that refuses everyone else".
const { authHandlerMock, authContextMock, authCallLog, credentialOps } =
  vi.hoisted(() => ({
    authHandlerMock: vi.fn(),
    // The slice of better-auth's `$context` the in-place credential update
    // uses. `credentialOps` records every write to it in order, as strings,
    // so a test can assert both WHAT was written and that nothing else was.
    authContextMock: {
      password: {
        hash: vi.fn(),
        verify: vi.fn(),
        config: { minPasswordLength: 8, maxPasswordLength: 128 },
      },
      internalAdapter: {
        findCredentialAccount: vi.fn(),
        updatePassword: vi.fn(),
        createAccount: vi.fn(),
        deleteUserSessions: vi.fn(),
      },
    },
    credentialOps: [] as string[],
    authCallLog: [] as {
      statementsAtCall: number;
      bootstrapSignupAllowed: boolean;
    }[],
  }));
vi.mock("../auth", () => ({
  auth: {
    handler: authHandlerMock,
    $context: Promise.resolve(authContextMock),
  },
}));

/**
 * Chain-stub db. Every `insert(table)` is recorded (with its values) into
 * `statementLog` in issue order — the assertion surface. Reads are routed
 * by TABLE IDENTITY (the real schema module is imported below; it is pure
 * drizzle-orm table definitions, no connection).
 */
type LoggedStatement = {
  op: "insert" | "delete" | "update";
  table: unknown;
  values?: Record<string, unknown>;
};
const { dbMock, statementLog, readFixtures } = vi.hoisted(() => {
  const statementLog: LoggedStatement[] = [];
  const readFixtures = {
    /** FIFO responses for db.query.usersTable.findFirst */
    usersFindFirstQueue: [] as (Record<string, unknown> | undefined)[],
    /** FIFO responses for db.query.apiKeysTable.findFirst */
    apiKeysFindFirstQueue: [] as (Record<string, unknown> | undefined)[],
    /**
     * FIFO responses for db.query.configTable.findFirst — the PRE-existing
     * config rows the registration-control audit compares against. Order is
     * the entrypoint's read order: DISABLE_SIGNUP, then DISABLE_SSO_SIGNUP,
     * then (guarded boot) the BOOTSTRAP_COMPLETE marker, or (an existing
     * user) the password fingerprint and, under BOOTSTRAP_RECREATE_USER,
     * DISABLE_BASIC_AUTH.
     * An exhausted queue yields `undefined` (the row does not exist), which
     * is the fresh-database case. An `Error` in the queue is a FAILED read
     * rather than a row — the only handle a test has on the catch inside
     * `readRegistrationFlag`.
     */
    configFindFirstQueue: [] as (Record<string, unknown> | Error | undefined)[],
    /**
     * What `DISABLE_SIGNUP` ALREADY holds in the database when this boot
     * starts. Distinct from `configFindFirstQueue`, which models the audit
     * comparison read: this one drives the signup GATE inside the stand-in
     * `auth.handler` below, and `true` is the boot-2+ state every restart of a
     * deployed gateway is in.
     */
    storedSignupDisabled: false,
    /** The credential account better-auth holds for the existing user, if any. */
    credentialAccount: undefined as { password: string } | undefined,
    /** What `password.verify` answers: does the stored hash match the configured password. */
    passwordMatches: false,
    /** Config keys whose upsert rejects, to model a failed registration write. */
    failConfigWrites: new Set<string>(),
    /** Response `auth.handler` resolves with (the Better Auth sign-up POST). */
    authHandlerResponse: {
      ok: true,
      text: async () => "",
    } as { ok: boolean; status?: number; text: () => Promise<string> },
  };

  // Import the real tables lazily inside the factory-safe closure — the
  // mock factory itself must not touch them, only the runtime calls do.
  const tableIs = (table: unknown, name: string) =>
    // drizzle stores the SQL name under a symbol; compare via the table's
    // own Symbol.for key to avoid importing drizzle internals here.
    (table as { [key: symbol]: unknown })?.[Symbol.for("drizzle:Name")] ===
    name;

  const insertChain = (table: unknown) => ({
    values: (values: Record<string, unknown>) => {
      statementLog.push({ op: "insert", table, values });
      const settled = Promise.resolve(undefined);
      return {
        then: settled.then.bind(settled),
        catch: settled.catch.bind(settled),
        onConflictDoUpdate: () =>
          tableIs(table, "config") &&
          readFixtures.failConfigWrites.has(String(values.id))
            ? Promise.reject(new Error("config write refused"))
            : Promise.resolve(undefined),
        returning: () =>
          Promise.resolve(
            tableIs(table, "namespaces") ? [{ uuid: "ns-uuid-1" }] : [{}],
          ),
      };
    },
  });

  const dbMock = {
    // TEST-EDIT (endpoint namespace gate):
    // each bootstrap endpoint is now written in its own transaction under the
    // gate (lib/bootstrap-endpoint-gate). The stand-in runs the callback on
    // this same double, so the endpoint insert lands in the same statement
    // log and the ordering assertions below keep their meaning.
    transaction: vi.fn(async (callback: (tx: unknown) => Promise<unknown>) =>
      callback(dbMock),
    ),
    insert: vi.fn(insertChain),
    // Logged like inserts and deletes: the config-supplied-key path REWRITES
    // an existing row's hash rather than inserting, so without this the only
    // observable of that branch would be its log line.
    update: vi.fn((table: unknown) => ({
      set: (values: Record<string, unknown>) => ({
        where: () => {
          statementLog.push({ op: "update", table, values });
          return Promise.resolve(undefined);
        },
      }),
    })),
    delete: vi.fn((table: unknown) => ({
      where: () => {
        statementLog.push({ op: "delete", table });
        return Promise.resolve(undefined);
      },
    })),
    select: vi.fn(() => ({
      from: () => {
        const fromResult = Promise.resolve([]) as Promise<unknown> & {
          leftJoin: () => unknown;
          where: () => Promise<unknown[]>;
        };
        fromResult.leftJoin = () => fromResult;
        fromResult.where = () => Promise.resolve([]);
        return fromResult;
      },
    })),
    query: {
      usersTable: {
        findFirst: vi.fn(() =>
          Promise.resolve(readFixtures.usersFindFirstQueue.shift()),
        ),
      },
      apiKeysTable: {
        findFirst: vi.fn(() =>
          Promise.resolve(readFixtures.apiKeysFindFirstQueue.shift()),
        ),
      },
      namespacesTable: { findFirst: vi.fn(() => Promise.resolve(undefined)) },
      endpointsTable: { findFirst: vi.fn(() => Promise.resolve(undefined)) },
      configTable: {
        findFirst: vi.fn(() => {
          const next = readFixtures.configFindFirstQueue.shift();
          return next instanceof Error
            ? Promise.reject(next)
            : Promise.resolve(next);
        }),
      },
    },
  };

  return { dbMock, statementLog, readFixtures };
});
vi.mock("../db", () => ({ db: dbMock }));
// The gate's lock and sibling question (db/repositories/endpoint-gate.repo)
// need a real database; here the namespace has no restricted endpoint, so
// every bootstrap create passes it. The gate is pinned against Postgres in
// admin-plane-rails.integration.test.ts.
vi.mock("../db/repositories/endpoint-gate.repo", () => ({
  endpointGateRepository: {
    lockNamespaces: vi.fn(async () => undefined),
    restrictedSiblingExists: vi.fn(async () => false),
    gatedSiblingExists: vi.fn(async () => false),
    lockEndpoint: vi.fn(async () => null),
    clearRestrictionKey: vi.fn(async () => undefined),
  },
}));

/**
 * One recorded `emitAdminEvent` call. `statementsAtEmit` is the length of
 * `statementLog` at emit time — the handle the ordering assertion uses to
 * prove the row was emitted AFTER its config write, not before it.
 */
type EmittedAdminEvent = {
  actor: unknown;
  event: Record<string, unknown>;
  statementsAtEmit: number;
};
const { emitAdminEventMock, emitLog } = vi.hoisted(() => ({
  emitAdminEventMock: vi.fn(),
  emitLog: [] as EmittedAdminEvent[],
}));
vi.mock("./audit/admin-event", () => ({ emitAdminEvent: emitAdminEventMock }));

import {
  apiKeysTable,
  configTable,
  endpointsTable,
  namespacesTable,
  usersTable,
} from "../db/schema";
import { apiKeyLast4, hashApiKey } from "./api-key-hash";
import { initializeEnvironmentConfiguration } from "./bootstrap.service";
// NOT mocked, deliberately: this module is half the fix under test, and the
// entrypoint's use of it is what these tests observe.
import {
  isBootstrapSignupAllowed,
  setBootstrapSignupAllowed,
} from "./bootstrap-signup-override";

const BOOTSTRAP_ENV_KEYS = [
  "BOOTSTRAP_USER_EMAIL",
  "BOOTSTRAP_USER_PASSWORD",
  "BOOTSTRAP_USER_NAME",
  "BOOTSTRAP_USERS",
  "BOOTSTRAP_RECREATE_USER",
  "BOOTSTRAP_PRESERVE_API_KEYS",
  "BOOTSTRAP_WARN_PASSWORD_CHANGE",
  "BOOTSTRAP_ONLY_FIRST_RUN",
  "BOOTSTRAP_DELETE_OTHER_USERS",
  "BOOTSTRAP_DISABLE_REGISTRATION_UI",
  "BOOTSTRAP_DISABLE_REGISTRATION_SSO",
  "BOOTSTRAP_API_KEYS",
  "BOOTSTRAP_NAMESPACES",
  "BOOTSTRAP_ENDPOINTS",
  "BOOTSTRAP_DEBUG",
] as const;
const savedEnv: Record<string, string | undefined> = {};

beforeEach(() => {
  vi.clearAllMocks();
  statementLog.length = 0;
  emitLog.length = 0;
  authCallLog.length = 0;
  // Re-applied per test rather than baked into the hoisted `vi.fn()`: the
  // suite's `restoreAllMocks` teardown drops implementations, and the recorder
  // needs `statementLog`, which only exists once the hoisted block has run.
  emitAdminEventMock.mockImplementation(
    (actor: unknown, event: Record<string, unknown>) => {
      emitLog.push({ actor, event, statementsAtEmit: statementLog.length });
    },
  );
  // Same reason, plus one more: the response has to come from a fixture the
  // tests mutate rather than from `mockResolvedValue`, because a resolved
  // value would replace this recorder.
  //
  // The `storedSignupDisabled` branch is a STAND-IN for `auth.ts`'s
  // `databaseHooks.user.create.before` gate, which cannot run here (`../auth`
  // is mocked wholesale — bootstrap will not drive a live better-auth
  // instance). It reproduces the one decision that matters, `refuse unless the
  // bootstrap exemption is open`, against the REAL exemption module, so these
  // tests bite on bootstrap's half of the fix: forget to open the exemption and
  // the recreate scenarios below fail exactly as production would.
  //
  // What it deliberately does NOT prove is that the real hook honours the
  // exemption. That is `src/auth-signup-gate.test.ts`, which drives the
  // configured hook itself. Change one file and change the other.
  authHandlerMock.mockImplementation(async () => {
    const bootstrapSignupAllowed = isBootstrapSignupAllowed();
    authCallLog.push({
      statementsAtCall: statementLog.length,
      bootstrapSignupAllowed,
    });
    if (readFixtures.storedSignupDisabled && !bootstrapSignupAllowed) {
      return {
        ok: false,
        status: 403,
        text: async () => "New user registration is currently disabled.",
      };
    }
    return readFixtures.authHandlerResponse;
  });
  readFixtures.authHandlerResponse = { ok: true, text: async () => "" };
  readFixtures.storedSignupDisabled = false;
  credentialOps.length = 0;
  authContextMock.password.hash.mockImplementation(
    async (password: string) => `hashed:${password}`,
  );
  authContextMock.password.verify.mockImplementation(
    async () => readFixtures.passwordMatches,
  );
  authContextMock.internalAdapter.findCredentialAccount.mockImplementation(
    async () => readFixtures.credentialAccount,
  );
  authContextMock.internalAdapter.deleteUserSessions.mockImplementation(
    async (userId: string) => {
      credentialOps.push(`deleteUserSessions:${userId}`);
    },
  );
  authContextMock.internalAdapter.updatePassword.mockImplementation(
    async (userId: string, hash: string) => {
      credentialOps.push(`updatePassword:${userId}:${hash}`);
    },
  );
  authContextMock.internalAdapter.createAccount.mockImplementation(
    async (account: {
      userId: string;
      providerId: string;
      password: string;
    }) => {
      credentialOps.push(
        `createAccount:${account.userId}:${account.providerId}:${account.password}`,
      );
    },
  );
  readFixtures.credentialAccount = undefined;
  readFixtures.passwordMatches = false;
  readFixtures.failConfigWrites = new Set();
  readFixtures.usersFindFirstQueue = [];
  readFixtures.apiKeysFindFirstQueue = [];
  readFixtures.configFindFirstQueue = [];
  for (const key of BOOTSTRAP_ENV_KEYS) {
    savedEnv[key] = process.env[key];
    delete process.env[key];
  }
  // Bootstrap logs loudly by design — keep test output quiet and the
  // console spies available for log-content assertions.
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(console, "warn").mockImplementation(() => {});
});

afterEach(() => {
  for (const key of BOOTSTRAP_ENV_KEYS) {
    if (savedEnv[key] === undefined) delete process.env[key];
    else process.env[key] = savedEnv[key];
  }
  // The exemption is process-global, so a regression that leaks it `true` would
  // otherwise disarm every gate assertion in the tests that follow. Each test
  // asserts the flag's final state itself, BEFORE this runs.
  setBootstrapSignupAllowed(false);
  vi.restoreAllMocks();
});

/**
 * Standard recreate scenario: one EXISTING, DISABLED user with a stored
 * password that differs from the configured one, one namespace, one endpoint.
 */
function arrangeRecreateScenario(options?: { apiKeysEnv?: string }) {
  process.env.BOOTSTRAP_USER_EMAIL = "admin@example.com";
  process.env.BOOTSTRAP_USER_PASSWORD = "hunter2hunter2";
  process.env.BOOTSTRAP_RECREATE_USER = "true";
  process.env.BOOTSTRAP_NAMESPACES = JSON.stringify([
    { name: "ns-a", is_public: true },
  ]);
  process.env.BOOTSTRAP_ENDPOINTS = JSON.stringify([
    { name: "ep-a", namespace: "ns-a", is_public: true },
  ]);
  if (options?.apiKeysEnv !== undefined) {
    process.env.BOOTSTRAP_API_KEYS = options.apiKeysEnv;
  }

  // ensureUser: the existing-user probe. The row is disabled and unverified
  // on purpose: both must come out of the boot exactly as they went in.
  readFixtures.usersFindFirstQueue = [
    {
      id: "existing-user-id",
      email: "admin@example.com",
      disabled: true,
      emailVerified: false,
    },
  ];
  readFixtures.credentialAccount = { password: "stale-hash" };
  readFixtures.passwordMatches = false;
}

/** A user that does not exist yet: the probe finds nothing, the re-read finds the new row. */
function arrangeNewUserScenario() {
  process.env.BOOTSTRAP_USER_EMAIL = "admin@example.com";
  process.env.BOOTSTRAP_USER_PASSWORD = "hunter2hunter2";
  readFixtures.usersFindFirstQueue = [
    undefined,
    { id: "new-user-id", email: "admin@example.com" },
  ];
}

const warnLinesOf = (): string[] =>
  (console.warn as unknown as ReturnType<typeof vi.fn>).mock.calls.map((call) =>
    String(call[0]),
  );

const deletes = () => statementLog.filter((s) => s.op === "delete");
const apiKeyWrites = () =>
  statementLog.filter(
    (s) => s.table === apiKeysTable && (s.op === "insert" || s.op === "update"),
  );
const userRowUpdates = () =>
  statementLog.filter((s) => s.op === "update" && s.table === usersTable);

describe("BOOTSTRAP_RECREATE_USER replaces the credential of the existing account in place", () => {
  it("rotates the password and nothing else: no delete, no sign-up, no key write, no change to the user row's state", async () => {
    arrangeRecreateScenario();

    await initializeEnvironmentConfiguration();

    // The credential was replaced for the SAME user id, sessions revoked first
    // (a failure between the two leaves the old password in force).
    expect(credentialOps).toEqual([
      "deleteUserSessions:existing-user-id",
      "updatePassword:existing-user-id:hashed:hunter2hunter2",
    ]);

    // Nothing was deleted: not the user, not its credential rows, not its keys.
    expect(deletes()).toEqual([]);
    // Nobody was signed up again.
    expect(authCallLog).toHaveLength(0);
    // No key was captured, rewritten or restored, so every column on every key
    // (allowed CIDRs, policy mode, plane, scope) is whatever it was.
    expect(apiKeyWrites()).toEqual([]);

    // The user row is touched only to keep the name and updated_at current;
    // the disabled flag, the id and the verification state are not in the SET.
    const updates = userRowUpdates();
    expect(updates).toHaveLength(1);
    expect(Object.keys(updates[0].values ?? {}).sort()).toEqual([
      "name",
      "updatedAt",
    ]);

    // The fingerprint was refreshed so the next boot can tell a changed
    // password from an unchanged one.
    expect(
      statementLog.some(
        (s) =>
          s.op === "insert" &&
          s.table === configTable &&
          String(s.values?.id).startsWith(
            "BOOTSTRAP_USER_PASSWORD_FINGERPRINT_",
          ),
      ),
    ).toBe(true);
  });

  it("gives an account that has no password credential one, in place", async () => {
    arrangeRecreateScenario();
    readFixtures.credentialAccount = undefined;

    await initializeEnvironmentConfiguration();

    expect(credentialOps).toEqual([
      "deleteUserSessions:existing-user-id",
      "createAccount:existing-user-id:credential:hashed:hunter2hunter2",
    ]);
    expect(deletes()).toEqual([]);
  });

  it("writes nothing and signs nobody out when the stored password already matches", async () => {
    arrangeRecreateScenario();
    readFixtures.passwordMatches = true;

    await initializeEnvironmentConfiguration();

    // A deployment that leaves the flag on must not revoke its administrator's
    // sessions on every restart.
    expect(credentialOps).toEqual([]);
    expect(deletes()).toEqual([]);
    expect(authCallLog).toHaveLength(0);
  });

  it("REFUSES, changing nothing, while basic auth is disabled", async () => {
    arrangeRecreateScenario();
    // Reads in order: DISABLE_SIGNUP, DISABLE_SSO_SIGNUP, the password
    // fingerprint, then DISABLE_BASIC_AUTH.
    readFixtures.configFindFirstQueue = [
      { value: "true" },
      { value: "true" },
      undefined,
      { value: "true" },
    ];

    await initializeEnvironmentConfiguration();

    expect(credentialOps).toEqual([]);
    expect(deletes()).toEqual([]);
    expect(authCallLog).toHaveLength(0);
    expect(apiKeyWrites()).toEqual([]);
    expect(
      warnLinesOf().find((line) => line.includes("DISABLE_BASIC_AUTH=true")),
    ).toContain("left unchanged");
    // The refusal did not drop the user from the pass: its endpoint was still
    // bootstrapped, so an owner-scoped key would still resolve.
    expect(
      statementLog.filter(
        (s) => s.op === "insert" && s.table === endpointsTable,
      ),
    ).toHaveLength(1);
  });

  it("REFUSES when the basic-auth setting cannot be read", async () => {
    arrangeRecreateScenario();
    readFixtures.configFindFirstQueue = [
      { value: "true" },
      { value: "true" },
      undefined,
      new Error("connection terminated unexpectedly"),
    ];

    await initializeEnvironmentConfiguration();

    expect(credentialOps).toEqual([]);
    expect(deletes()).toEqual([]);
    expect(
      warnLinesOf().find((line) =>
        line.includes("could not read DISABLE_BASIC_AUTH"),
      ),
    ).toBeDefined();
  });

  it("leaves the account as it was, and still finishes the boot, when the credential write fails", async () => {
    arrangeRecreateScenario();
    authContextMock.internalAdapter.updatePassword.mockRejectedValue(
      new Error("write failed"),
    );

    await expect(initializeEnvironmentConfiguration()).resolves.toBeUndefined();

    expect(deletes()).toEqual([]);
    expect(
      warnLinesOf().find((line) =>
        line.includes("failed to update the password"),
      ),
    ).toBeDefined();
    // No fingerprint for a credential that was not applied.
    expect(
      statementLog.some(
        (s) =>
          s.op === "insert" &&
          s.table === configTable &&
          String(s.values?.id).startsWith(
            "BOOTSTRAP_USER_PASSWORD_FINGERPRINT_",
          ),
      ),
    ).toBe(false);
  });

  it("leaves the account unchanged when the configured password is shorter than Better Auth accepts", async () => {
    arrangeRecreateScenario();
    process.env.BOOTSTRAP_USER_PASSWORD = "short";

    await initializeEnvironmentConfiguration();

    expect(credentialOps).toEqual([]);
    expect(deletes()).toEqual([]);
  });

  it("does nothing to an existing account when the flag is off (the default)", async () => {
    arrangeRecreateScenario();
    delete process.env.BOOTSTRAP_RECREATE_USER;

    await initializeEnvironmentConfiguration();

    expect(credentialOps).toEqual([]);
    expect(deletes()).toEqual([]);
    expect(authCallLog).toHaveLength(0);
  });

  it("says BOOTSTRAP_PRESERVE_API_KEYS is ignored now that keys are never deleted", async () => {
    process.env.BOOTSTRAP_PRESERVE_API_KEYS = "false";

    await initializeEnvironmentConfiguration();

    expect(
      warnLinesOf().find((line) =>
        line.includes("BOOTSTRAP_PRESERVE_API_KEYS is no longer used"),
      ),
    ).toBeDefined();
  });
});

describe("a row bootstrap adopts is not marked verified; a row it creates is", () => {
  it("leaves emailVerified out of the update for a pre-existing row", async () => {
    process.env.BOOTSTRAP_USER_EMAIL = "admin@example.com";
    process.env.BOOTSTRAP_USER_PASSWORD = "hunter2hunter2";
    readFixtures.usersFindFirstQueue = [
      { id: "adopted-id", email: "admin@example.com", emailVerified: false },
    ];

    await initializeEnvironmentConfiguration();

    const updates = userRowUpdates();
    expect(updates).toHaveLength(1);
    expect(updates[0].values).not.toHaveProperty("emailVerified");
    expect(authCallLog).toHaveLength(0);
  });

  it("marks the row verified when this boot created it", async () => {
    arrangeNewUserScenario();

    await initializeEnvironmentConfiguration();

    expect(authCallLog).toHaveLength(1);
    const updates = userRowUpdates();
    expect(updates).toHaveLength(1);
    expect(updates[0].values).toMatchObject({ emailVerified: true });
  });
});

/**
 * A well-formed operator-supplied key: 70 characters, the same shape the
 * repository mint emits.
 */
const CONFIGURED_KEY = `sk_mt_${"c3D4".repeat(16)}`;

describe("bootstrapApiKeys log line for a configured key", () => {
  it("a non-colliding config key keeps the normal masked-value log line", async () => {
    arrangeRecreateScenario({
      apiKeysEnv: JSON.stringify([
        {
          name: "unrelated-key",
          user_email: "admin@example.com",
          key: CONFIGURED_KEY,
        },
      ]),
    });
    readFixtures.apiKeysFindFirstQueue = [undefined];

    await initializeEnvironmentConfiguration();

    const logCalls = (
      console.log as unknown as ReturnType<typeof vi.fn>
    ).mock.calls.map((call) => String(call[0]));
    const createdLine = logCalls.find((line) =>
      line.includes('Created private API key "unrelated-key"'),
    );
    expect(createdLine).toBeDefined();
    expect(createdLine).toMatch(/: sk_mt_/);
    // Masked, never whole — the boot log must not carry a live credential.
    expect(createdLine).not.toContain(CONFIGURED_KEY);
  });
});

/**
 * `BOOTSTRAP_API_KEYS[].key` — the operator-supplied value, and the refusal
 * to invent one.
 *
 * Migration 0034 stores only a hash and the product has no rotate endpoint,
 * so a key bootstrap generates for itself is written to a row that no
 * surface can ever read back: the boot log would say "✓ Created" over a
 * credential that is unusable and unrepairable. These cases pin that
 * bootstrap refuses that outcome out loud, and that a supplied value reaches
 * the database through the SHARED hash helper (a local encoding here would
 * store a digest the authentication lookup never matches — a silent 401).
 */
describe("bootstrapApiKeys — operator-supplied key values", () => {
  function warnLines(): string[] {
    return (console.warn as unknown as ReturnType<typeof vi.fn>).mock.calls.map(
      (call) => String(call[0]),
    );
  }

  function logLines(): string[] {
    return (console.log as unknown as ReturnType<typeof vi.fn>).mock.calls.map(
      (call) => String(call[0]),
    );
  }

  /**
   * A plain boot: the configured user already exists, nothing is recreated,
   * no keys are preserved. Two `usersTable.findFirst` responses — the
   * existing-user probe, then the re-read `ensureUser` issues on every path
   * before it can return the id `userMap` is keyed on.
   */
  function arrangePlainBoot(apiKeysEnv: unknown[]) {
    process.env.BOOTSTRAP_USER_EMAIL = "admin@example.com";
    process.env.BOOTSTRAP_USER_PASSWORD = "hunter2hunter2";
    process.env.BOOTSTRAP_API_KEYS = JSON.stringify(apiKeysEnv);
    readFixtures.usersFindFirstQueue = [
      { id: "user-1", email: "admin@example.com" },
      { id: "user-1", email: "admin@example.com" },
    ];
  }

  function apiKeyInserts() {
    return statementLog.filter(
      (s) => s.op === "insert" && s.table === apiKeysTable,
    );
  }

  function apiKeyUpdates() {
    return statementLog.filter(
      (s) => s.op === "update" && s.table === apiKeysTable,
    );
  }

  it("writes the SUPPLIED value's hash and last4 — never a value of its own", async () => {
    arrangePlainBoot([
      {
        name: "connector",
        user_email: "admin@example.com",
        key: CONFIGURED_KEY,
      },
    ]);
    readFixtures.apiKeysFindFirstQueue = [undefined];

    await initializeEnvironmentConfiguration();

    expect(apiKeyInserts()).toHaveLength(1);
    // Through the shared helper, so the row this writes is the row
    // `validateApiKey` finds when the operator presents CONFIGURED_KEY.
    expect(apiKeyInserts()[0].values).toMatchObject({
      name: "connector",
      key_hash: hashApiKey(CONFIGURED_KEY),
      last4: apiKeyLast4(CONFIGURED_KEY),
      user_id: "user-1",
      is_active: true,
    });
  });

  it("SKIPS an entry with no key, loudly and with the remedy, writing nothing", async () => {
    // The regression: before this, bootstrap generated a value, stored its
    // hash, logged "✓ Created ... : sk_mt_abcd…wxyz", and the operator was
    // left holding a masked prefix of a credential no surface could return.
    arrangePlainBoot([{ name: "connector", user_email: "admin@example.com" }]);
    readFixtures.apiKeysFindFirstQueue = [undefined];

    await initializeEnvironmentConfiguration();

    expect(apiKeyInserts()).toHaveLength(0);
    const skipLine = warnLines().find((line) =>
      line.includes('Skipping API key "connector"'),
    );
    expect(skipLine).toBeDefined();
    expect(skipLine).toContain('must carry a "key" value');
    // Names the way out, both of them — a warning that only says "no" costs
    // the operator the same discovery this test exists to prevent.
    expect(skipLine).toContain('Add "key"');
    expect(skipLine).toContain("UI");
    // And nothing claimed success for it.
    expect(
      logLines().find((line) => line.includes('API key "connector"')),
    ).toBeUndefined();
  });

  it.each([
    ["empty", "", 'its "key" is empty'],
    ["too short", "sk_mt_tooshort", "shorter than 32 characters"],
    [
      "whitespace-padded",
      ` ${CONFIGURED_KEY} `,
      "leading or trailing whitespace",
    ],
  ])(
    "SKIPS a %s key rather than falling back to a generated one",
    async (_label, key, expectedReason) => {
      arrangePlainBoot([
        { name: "connector", user_email: "admin@example.com", key },
      ]);
      readFixtures.apiKeysFindFirstQueue = [undefined];

      await initializeEnvironmentConfiguration();

      // The fallback is the danger: a generated value would look like a
      // success while being unreadable, and the operator would never learn
      // their configured key was rejected.
      expect(apiKeyInserts()).toHaveLength(0);
      const skipLine = warnLines().find((line) =>
        line.includes('Skipping API key "connector"'),
      );
      expect(skipLine).toBeDefined();
      expect(skipLine).toContain(expectedReason);
    },
  );

  it("rewrites an EXISTING row when the configured value disagrees with the stored hash", async () => {
    // The only route back from a key nobody can read: rows minted before the
    // field existed hold an unreadable value, and there is no rotate
    // endpoint. Ignoring the config here would leave that row dead forever.
    arrangePlainBoot([
      {
        name: "connector",
        user_email: "admin@example.com",
        key: CONFIGURED_KEY,
      },
    ]);
    readFixtures.apiKeysFindFirstQueue = [
      {
        uuid: "key-uuid-1",
        name: "connector",
        key_hash: hashApiKey("sk_mt_some_older_unreadable_value"),
        last4: "alue",
        user_id: "user-1",
      },
    ];

    await initializeEnvironmentConfiguration();

    expect(apiKeyInserts()).toHaveLength(0);
    expect(apiKeyUpdates()).toHaveLength(1);
    expect(apiKeyUpdates()[0].values).toEqual({
      key_hash: hashApiKey(CONFIGURED_KEY),
      last4: apiKeyLast4(CONFIGURED_KEY),
    });
    const updatedLine = logLines().find((line) =>
      line.includes('API key "connector"'),
    );
    expect(updatedLine).toContain("updated to the value configured");
    expect(updatedLine).not.toContain(CONFIGURED_KEY); // masked, never whole
  });

  it("leaves an existing row alone when the configured value already matches", async () => {
    // Every restart re-reads the same config; a write per boot would churn
    // the row and make the audit trail lie about when the key last changed.
    arrangePlainBoot([
      {
        name: "connector",
        user_email: "admin@example.com",
        key: CONFIGURED_KEY,
      },
    ]);
    readFixtures.apiKeysFindFirstQueue = [
      {
        uuid: "key-uuid-1",
        name: "connector",
        key_hash: hashApiKey(CONFIGURED_KEY),
        last4: apiKeyLast4(CONFIGURED_KEY),
        user_id: "user-1",
      },
    ];

    await initializeEnvironmentConfiguration();

    expect(apiKeyInserts()).toHaveLength(0);
    expect(apiKeyUpdates()).toHaveLength(0);
    expect(
      logLines().find((line) => line.includes('API key "connector"')),
    ).toContain("already exists: sk_mt_…");
  });

  it("leaves an existing row alone when the entry declares no key at all", async () => {
    // The no-key refusal is about CREATING an unreadable credential. A key
    // that already exists is already working for whoever holds it, so an
    // entry that merely names it must not be treated as a request to
    // replace it.
    arrangePlainBoot([{ name: "connector", user_email: "admin@example.com" }]);
    readFixtures.apiKeysFindFirstQueue = [
      {
        uuid: "key-uuid-1",
        name: "connector",
        key_hash: hashApiKey(CONFIGURED_KEY),
        last4: apiKeyLast4(CONFIGURED_KEY),
        user_id: "user-1",
      },
    ];

    await initializeEnvironmentConfiguration();

    expect(apiKeyInserts()).toHaveLength(0);
    expect(apiKeyUpdates()).toHaveLength(0);
    expect(
      warnLines().find((line) => line.includes('Skipping API key "connector"')),
    ).toBeUndefined();
    expect(
      logLines().find((line) => line.includes('API key "connector"')),
    ).toContain("already exists: sk_mt_…");
  });
});

describe("registration controls — fail-closed defaults and audited boot-time flips", () => {
  /** Index of the `upsertConfig` write issued for one config key, or -1. */
  function configWriteIndex(key: string): number {
    return statementLog.findIndex(
      (s) =>
        s.op === "insert" && s.table === configTable && s.values?.id === key,
    );
  }

  function configWrite(key: string): Record<string, unknown> | undefined {
    const index = configWriteIndex(key);
    return index === -1 ? undefined : statementLog[index].values;
  }

  function warnLines(): string[] {
    return (console.warn as unknown as ReturnType<typeof vi.fn>).mock.calls.map(
      (call) => String(call[0]),
    );
  }

  function logLines(): string[] {
    return (console.log as unknown as ReturnType<typeof vi.fn>).mock.calls.map(
      (call) => String(call[0]),
    );
  }

  it("resolves BOTH controls to DISABLED when neither env var is set", async () => {
    // `beforeEach` deletes every BOOTSTRAP_* key, so this is the deploy that
    // never mentioned the variables at all — the case upstream leaves open.
    await initializeEnvironmentConfiguration();

    expect(configWrite("DISABLE_SIGNUP")).toMatchObject({ value: "true" });
    expect(configWrite("DISABLE_SSO_SIGNUP")).toMatchObject({ value: "true" });
  });

  it("still honours an explicit false — the default is a default, not an override", async () => {
    process.env.BOOTSTRAP_DISABLE_REGISTRATION_UI = "false";
    process.env.BOOTSTRAP_DISABLE_REGISTRATION_SSO = "false";

    await initializeEnvironmentConfiguration();

    expect(configWrite("DISABLE_SIGNUP")).toMatchObject({ value: "false" });
    expect(configWrite("DISABLE_SSO_SIGNUP")).toMatchObject({ value: "false" });
  });

  it("falls closed on an unparseable value — a typo must not reopen registration", async () => {
    process.env.BOOTSTRAP_DISABLE_REGISTRATION_UI = "flase";

    await initializeEnvironmentConfiguration();

    expect(configWrite("DISABLE_SIGNUP")).toMatchObject({ value: "true" });
  });

  it("emits one attributed row per flag that actually CHANGED, after the write", async () => {
    // Pre-existing rows say registration is OPEN; the unset env now resolves
    // to DISABLED, so both flags move. Queue order is the entrypoint's read
    // order: DISABLE_SIGNUP first, then DISABLE_SSO_SIGNUP.
    readFixtures.configFindFirstQueue = [
      { value: "false" },
      { value: "false" },
    ];

    await initializeEnvironmentConfiguration();

    expect(emitLog).toHaveLength(2);
    const [signup, ssoSignup] = emitLog;

    // No actor bundle: `admin-event.ts` stamps that `actor_type: "system"`,
    // which is the truth — no administrator is behind a container restart.
    expect(signup.actor).toBeUndefined();
    expect(signup.event).toEqual({
      action: "config.signup_disabled.set",
      target_type: "config_key",
      target_id: "DISABLE_SIGNUP",
      detail: { old_value: false, new_value: true, source: "bootstrap_env" },
    });
    expect(ssoSignup.actor).toBeUndefined();
    expect(ssoSignup.event).toEqual({
      action: "config.sso_signup_disabled.set",
      target_type: "config_key",
      target_id: "DISABLE_SSO_SIGNUP",
      detail: { old_value: false, new_value: true, source: "bootstrap_env" },
    });

    // Emitted AFTER the write it describes — a row claiming a flag moved, from
    // a boot whose write then threw, would be worse than no row at all.
    const writeIndex = configWriteIndex("DISABLE_SIGNUP");
    expect(writeIndex).toBeGreaterThanOrEqual(0);
    expect(signup.statementsAtEmit).toBeGreaterThan(writeIndex);
  });

  it("emits nothing when a restart re-asserts what is already stored", async () => {
    readFixtures.configFindFirstQueue = [{ value: "true" }, { value: "true" }];

    await initializeEnvironmentConfiguration();

    // The writes still happen — bootstrap re-asserts both flags every run ...
    expect(configWrite("DISABLE_SIGNUP")).toMatchObject({ value: "true" });
    expect(configWrite("DISABLE_SSO_SIGNUP")).toMatchObject({ value: "true" });
    // ... but they leave no rows, so the one restart that DID move a flag is
    // not buried under a row for every restart that did not.
    expect(emitAdminEventMock).not.toHaveBeenCalled();
    expect(emitLog).toHaveLength(0);
  });

  it("emits for the flag that moved and stays silent on the one that did not", async () => {
    // SSO already disabled, UI still open: exactly one flag changes.
    readFixtures.configFindFirstQueue = [{ value: "false" }, { value: "true" }];

    await initializeEnvironmentConfiguration();

    expect(emitLog.map((e) => e.event.action)).toEqual([
      "config.signup_disabled.set",
    ]);
  });

  it("writes the lock BEFORE creating the configured user, and the exemption still lets a fresh boot create its admin", async () => {
    // Fresh database, fail-closed defaults, one configured administrator.
    // `ensureUser` onboards through Better Auth's `/api/auth/sign-up/email`,
    // which `auth.ts`'s `user.create.before` hook refuses once the gate is
    // closed. The closed gate no longer depends on the user pass finishing
    // (validation or a failed user pass cannot leave it unwritten), so the
    // lock lands first and the exemption is what carries bootstrap through.
    arrangeNewUserScenario();

    await initializeEnvironmentConfiguration();

    expect(configWrite("DISABLE_SIGNUP")).toMatchObject({ value: "true" });
    expect(configWrite("DISABLE_SSO_SIGNUP")).toMatchObject({ value: "true" });

    expect(authCallLog).toHaveLength(1);
    expect(authCallLog[0].statementsAtCall).toBeGreaterThan(
      configWriteIndex("DISABLE_SIGNUP"),
    );
    expect(authCallLog[0].statementsAtCall).toBeGreaterThan(
      configWriteIndex("DISABLE_SSO_SIGNUP"),
    );
    expect(authCallLog[0].bootstrapSignupAllowed).toBe(true);
  });

  it("writes both controls BEFORE validation can stop the pass", async () => {
    // A placeholder bootstrap password in production makes `validateConfig`
    // throw, which ends the pass. The controls were being written after that
    // point, so a refused bootstrap left registration wherever it was.
    process.env.BOOTSTRAP_USER_EMAIL = "admin@example.com";
    process.env.BOOTSTRAP_USER_PASSWORD = "short";
    vi.stubEnv("NODE_ENV", "production");
    try {
      await expect(initializeEnvironmentConfiguration()).rejects.toThrow(
        /Refusing to create bootstrap user/,
      );
    } finally {
      vi.unstubAllEnvs();
    }

    expect(configWrite("DISABLE_SIGNUP")).toMatchObject({ value: "true" });
    expect(configWrite("DISABLE_SSO_SIGNUP")).toMatchObject({ value: "true" });
    // And that was all: no user was signed up or touched.
    expect(authCallLog).toHaveLength(0);
    expect(statementLog.every((s) => s.table === configTable)).toBe(true);
  });

  it("STOPS the pass when a registration write fails, instead of logging success", async () => {
    arrangeNewUserScenario();
    readFixtures.failConfigWrites = new Set(["DISABLE_SIGNUP"]);

    await expect(initializeEnvironmentConfiguration()).rejects.toThrow(
      /Registration controls not applied \(DISABLE_SIGNUP\)/,
    );

    // The other control was still attempted, so one failure does not leave
    // both unwritten.
    expect(configWriteIndex("DISABLE_SSO_SIGNUP")).toBeGreaterThanOrEqual(0);
    // No success line, no account work, and no audit row for the write that
    // did not happen.
    expect(
      logLines().find((line) => line.includes("Registration controls set")),
    ).toBeUndefined();
    expect(authCallLog).toHaveLength(0);
    expect(emitLog.map((e) => e.event.target_id)).not.toContain(
      "DISABLE_SIGNUP",
    );
  });

  it("a first boot against an empty table records nothing for a control that stays closed", async () => {
    // A missing row is CLOSED, so writing `true` into an empty table moves no
    // effective state. (Both reads are `undefined`: the fresh-database case.)
    await initializeEnvironmentConfiguration();

    expect(configWrite("DISABLE_SIGNUP")).toMatchObject({ value: "true" });
    expect(emitLog).toHaveLength(0);
  });

  it("a first boot that OPENS a control records it as moving from closed", async () => {
    process.env.BOOTSTRAP_DISABLE_REGISTRATION_UI = "false";

    await initializeEnvironmentConfiguration();

    expect(emitLog).toHaveLength(1);
    expect(emitLog[0].event).toMatchObject({
      action: "config.signup_disabled.set",
      detail: { old_value: true, new_value: false, source: "bootstrap_env" },
    });
  });

  it("still asserts both controls on a guarded (BOOTSTRAP_ONLY_FIRST_RUN) boot", async () => {
    process.env.BOOTSTRAP_ONLY_FIRST_RUN = "true";
    process.env.BOOTSTRAP_USER_EMAIL = "admin@example.com";
    process.env.BOOTSTRAP_USER_PASSWORD = "hunter2hunter2";
    // The two registration reads come first now, then the completion marker;
    // "true" sends the entrypoint down the early return. Both flags are stored
    // open so this boot moves them.
    readFixtures.configFindFirstQueue = [
      { value: "false" },
      { value: "false" },
      { value: "true" },
    ];

    await initializeEnvironmentConfiguration();

    // Genuinely the guarded path: a user WAS configured and was not created.
    expect(authCallLog).toHaveLength(0);
    expect(logLines()).toContain(
      "✅ Environment-based configuration initialized (guarded)",
    );

    // The controls are "applied every run" controls, and a guarded boot is
    // still a run: skipping them would leave registration wherever the last
    // unguarded boot (or an administrator) left it.
    expect(configWrite("DISABLE_SIGNUP")).toMatchObject({ value: "true" });
    expect(configWrite("DISABLE_SSO_SIGNUP")).toMatchObject({ value: "true" });
    // The audit half runs here too (both flags were stored open, so both moved).
    expect(emitLog.map((e) => e.event.action)).toEqual([
      "config.signup_disabled.set",
      "config.sso_signup_disabled.set",
    ]);
  });

  it("survives a failed read of the current value and records old_value: null", async () => {
    // The DISABLE_SIGNUP read throws; the DISABLE_SSO_SIGNUP read succeeds and
    // matches what this boot wants, so only the unreadable flag emits.
    readFixtures.configFindFirstQueue = [
      new Error("connection terminated unexpectedly"),
      { value: "true" },
    ];

    await initializeEnvironmentConfiguration();

    // The boot completed and the write still happened ...
    expect(logLines()).toContain(
      "✅ Environment-based configuration initialized successfully",
    );
    expect(configWrite("DISABLE_SIGNUP")).toMatchObject({ value: "true" });

    // ... the failed read was said out loud, because the row it produces is
    // degraded and the log line is what says why ...
    const warnLine = warnLines().find((line) =>
      line.includes("registration-control audit"),
    );
    expect(warnLine).toBeDefined();
    expect(warnLine).toContain("DISABLE_SIGNUP");

    // ... and exactly one row was emitted: `null` compares unequal to any
    // boolean, so an unreadable flag is assumed changed (over-reporting beats
    // losing the row that says registration reopened), while the flag that
    // read cleanly as already-true stayed silent.
    expect(emitLog).toHaveLength(1);
    expect(emitLog[0].event).toMatchObject({
      action: "config.signup_disabled.set",
      target_id: "DISABLE_SIGNUP",
      detail: { old_value: null, new_value: true, source: "bootstrap_env" },
    });
  });
});

describe("bootstrap signup exemption — a closed gate does not lock bootstrap out", () => {
  function warnLines(): string[] {
    return (console.warn as unknown as ReturnType<typeof vi.fn>).mock.calls.map(
      (call) => String(call[0]),
    );
  }

  it("lets a NEW administrator through on a boot where DISABLE_SIGNUP is ALREADY stored true", async () => {
    // Not a fresh database: a previous boot already wrote DISABLE_SIGNUP=true,
    // so the gate is closed before the entrypoint runs a single statement, and
    // a missing row now reads as closed too. A user that does not exist yet is
    // signed up through the route that gate refuses; without the exemption the
    // deploy comes up with no administrator.
    arrangeNewUserScenario();
    readFixtures.storedSignupDisabled = true;
    readFixtures.configFindFirstQueue = [{ value: "true" }, { value: "true" }];

    await initializeEnvironmentConfiguration();

    expect(authCallLog).toHaveLength(1);
    expect(warnLines().find((line) => line.includes("sign-up failed"))).toBe(
      undefined,
    );
    // ... and it got through because the exemption was open, not by accident.
    expect(authCallLog[0].bootstrapSignupAllowed).toBe(true);

    // And the boot still leaves registration closed. The exemption is for
    // bootstrap's own accounts, not a reopening.
    const signupWrite = statementLog.find(
      (s) =>
        s.op === "insert" &&
        s.table === configTable &&
        s.values?.id === "DISABLE_SIGNUP",
    );
    expect(signupWrite?.values).toMatchObject({ value: "true" });
  });

  it("needs no sign-up at all to keep an EXISTING administrator on a recreate boot", async () => {
    // The old recreate deleted the administrator and then depended on the
    // exemption to get it back. In place, a closed gate cannot matter.
    arrangeRecreateScenario();
    readFixtures.storedSignupDisabled = true;
    readFixtures.configFindFirstQueue = [{ value: "true" }, { value: "true" }];

    await initializeEnvironmentConfiguration();

    expect(authCallLog).toHaveLength(0);
    expect(deletes()).toEqual([]);
    expect(credentialOps).toContain(
      "updatePassword:existing-user-id:hashed:hunter2hunter2",
    );
  });

  it("closes the exemption once the user pass is done", async () => {
    // The flag must not outlive the pass. `index.ts` awaits this entrypoint
    // before `app.listen()`, so `false` here means no request can ever meet an
    // open exemption.
    arrangeNewUserScenario();
    readFixtures.storedSignupDisabled = true;

    await initializeEnvironmentConfiguration();

    expect(authCallLog[0].bootstrapSignupAllowed).toBe(true);
    expect(isBootstrapSignupAllowed()).toBe(false);
  });

  /**
   * `bootstrapUsers` guards each user individually, so the only way to make the
   * pass itself throw is to fail something ABOVE that guard: the banner it logs
   * before the loop. Contrived as an injection site, exact as a code path.
   */
  function throwOutOfBootstrapUsers() {
    process.env.BOOTSTRAP_USER_EMAIL = "admin@example.com";
    process.env.BOOTSTRAP_USER_PASSWORD = "hunter2hunter2";
    (console.log as unknown as ReturnType<typeof vi.fn>).mockImplementation(
      (line: unknown) => {
        if (String(line).includes("Bootstrapping")) {
          throw new Error("user pass exploded");
        }
      },
    );
  }

  it("closes the exemption even when the user pass THROWS", async () => {
    throwOutOfBootstrapUsers();

    // The entrypoint swallows it (bootstrap never fails a boot by itself) ...
    await expect(initializeEnvironmentConfiguration()).resolves.toBeUndefined();

    // ... having genuinely gone through the catch, so this is the throw path
    // and not a quiet success ...
    expect(
      warnLines().find((line) => line.includes("Users bootstrap failed")),
    ).toBeDefined();
    // ... before any sign-up was attempted ...
    expect(authCallLog).toHaveLength(0);
    // ... and the exemption is shut. A clear at the tail of the `try` leaves it
    // OPEN here, which is the regression this case is for.
    expect(isBootstrapSignupAllowed()).toBe(false);
  });

  it("closes the exemption even when the ERROR HANDLING itself throws", async () => {
    // This is what `finally` buys over a clear placed after the whole
    // try/catch. Today's catch swallows, so a trailing clear would still run on
    // the case above and the two placements look interchangeable. They are not:
    // let the catch's own logging fail (or let a future change rethrow) and a
    // trailing clear is skipped, leaving the gateway listening with the signup
    // gate held open for the life of the process.
    throwOutOfBootstrapUsers();
    (console.warn as unknown as ReturnType<typeof vi.fn>).mockImplementation(
      (line: unknown) => {
        if (String(line).includes("Users bootstrap failed")) {
          throw new Error("logging exploded");
        }
      },
    );

    // The boot fails outright here, which is allowed: `startup.ts` is what
    // decides whether a failed bootstrap stops the process (BOOTSTRAP_FAIL_HARD).
    await expect(initializeEnvironmentConfiguration()).rejects.toThrow(
      "logging exploded",
    );

    // What is NOT allowed is failing with the gate left open.
    expect(isBootstrapSignupAllowed()).toBe(false);
  });

  it("never opens the exemption on a guarded (BOOTSTRAP_ONLY_FIRST_RUN) boot", async () => {
    // The early return creates no users, so it must not touch the flag either.
    process.env.BOOTSTRAP_ONLY_FIRST_RUN = "true";
    process.env.BOOTSTRAP_USER_EMAIL = "admin@example.com";
    process.env.BOOTSTRAP_USER_PASSWORD = "hunter2hunter2";
    readFixtures.configFindFirstQueue = [
      { value: "true" },
      { value: "true" },
      { value: "true" },
    ];

    await initializeEnvironmentConfiguration();

    expect(authCallLog).toHaveLength(0);
    expect(isBootstrapSignupAllowed()).toBe(false);
  });
});

describe("the boot shape production runs", () => {
  it("issues only the two registration writes: no bootstrap user, no admin email, rows already closed", async () => {
    // Production sets BOOTSTRAP_DISABLE_REGISTRATION_UI and _SSO to true,
    // configures no bootstrap user and no administrator email, and its config
    // table already holds DISABLE_SIGNUP=true, DISABLE_SSO_SIGNUP=true and
    // DISABLE_BASIC_AUTH=true. This boot must change nothing but re-asserting
    // the two controls, and must leave no audit row.
    process.env.BOOTSTRAP_DISABLE_REGISTRATION_UI = "true";
    process.env.BOOTSTRAP_DISABLE_REGISTRATION_SSO = "true";
    readFixtures.configFindFirstQueue = [{ value: "true" }, { value: "true" }];

    await initializeEnvironmentConfiguration();

    expect(
      statementLog.map((s) => [s.op, s.table, s.values?.id, s.values?.value]),
    ).toEqual([
      ["insert", configTable, "DISABLE_SIGNUP", "true"],
      ["insert", configTable, "DISABLE_SSO_SIGNUP", "true"],
    ]);
    expect(authCallLog).toHaveLength(0);
    expect(credentialOps).toEqual([]);
    expect(emitAdminEventMock).not.toHaveBeenCalled();
    expect(isBootstrapSignupAllowed()).toBe(false);
    expect(
      (console.log as unknown as ReturnType<typeof vi.fn>).mock.calls.map(
        (call) => String(call[0]),
      ),
    ).toContain("✅ Environment-based configuration initialized successfully");
  });
});
