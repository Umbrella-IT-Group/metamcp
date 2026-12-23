import crypto from "node:crypto";

import { ConfigKeyEnum } from "@repo/zod-types";
import { eq, ne } from "drizzle-orm";

import { auth } from "../auth";
import { db } from "../db";
import { configTable, usersTable } from "../db/schema";
import { emitAdminEvent } from "./audit/admin-event";
import { setBootstrapSignupAllowed } from "./bootstrap-signup-override";
import { describeDbError } from "./db-error-summary";
import {
  MIN_BOOTSTRAP_PASSWORD_LENGTH,
  SHIPPED_PLACEHOLDER_AUTH_SECRET,
  SHIPPED_PLACEHOLDER_PASSWORDS,
  shouldRefuseBootstrapPasswordInProduction,
} from "./shipped-placeholders";

/**
 * Environment-based bootstrap for MetaMCP: the two registration controls, and
 * the first user from BOOTSTRAP_USER_EMAIL, BOOTSTRAP_USER_PASSWORD and
 * BOOTSTRAP_USER_NAME.
 */

type UserConfig = {
  email: string;
  password: string;
  name: string;
};

type EnvConfig = {
  // The first user. Undefined unless both its email and password are set.
  user: UserConfig | undefined;

  // User management
  deleteOtherUsers: boolean;

  // User lifecycle / safety
  recreateDefaultUser: boolean;
  warnOnPasswordChange: boolean;
  bootstrapOnlyOnFirstRun: boolean;

  // Registration controls
  disableUiRegistration: boolean;
  disableSsoRegistration: boolean;
};

const BOOTSTRAP_COMPLETE_KEY = "BOOTSTRAP_COMPLETE";
const BOOTSTRAP_USER_PASSWORD_FP_PREFIX =
  "BOOTSTRAP_USER_PASSWORD_FINGERPRINT_";

/**
 * Startup lists this gateway no longer reads. Named in one boot warning while
 * still set, so nobody takes a list for applied. Only the names are ever
 * printed: the values hold passwords and keys.
 */
const UNREAD_LISTS = [
  "BOOTSTRAP_USERS",
  "BOOTSTRAP_API_KEYS",
  "BOOTSTRAP_NAMESPACES",
  "BOOTSTRAP_ENDPOINTS",
];

function parseBool(value: string | undefined, def: boolean): boolean {
  if (value === undefined) return def;
  const v = value.trim().toLowerCase();
  if (["1", "true", "yes", "y", "on"].includes(v)) return true;
  if (["0", "false", "no", "n", "off"].includes(v)) return false;
  return def;
}

function nonEmpty(value: string | undefined): string | undefined {
  const v = value?.trim();
  return v ? v : undefined;
}

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

/** True when a list that is no longer read still holds something. */
function stillSet(name: string): boolean {
  const value = nonEmpty(process.env[name]);
  return value !== undefined && value !== "[]";
}

function parseEnvConfig(): EnvConfig {
  const email = nonEmpty(process.env.BOOTSTRAP_USER_EMAIL);
  const password = nonEmpty(process.env.BOOTSTRAP_USER_PASSWORD);

  return {
    // BOOTSTRAP_USERS used to override these variables. While it is still set
    // the accounts are left exactly as they are: applying a first user nobody
    // looked at, or deleting everyone the list kept, would be the removal's
    // doing and not the operator's.
    user:
      email && password && !stillSet("BOOTSTRAP_USERS")
        ? {
            email,
            password,
            name: nonEmpty(process.env.BOOTSTRAP_USER_NAME) ?? "Administrator",
          }
        : undefined,

    deleteOtherUsers: parseBool(
      process.env.BOOTSTRAP_DELETE_OTHER_USERS,
      false,
    ),

    recreateDefaultUser: parseBool(process.env.BOOTSTRAP_RECREATE_USER, false),
    warnOnPasswordChange: parseBool(
      process.env.BOOTSTRAP_WARN_PASSWORD_CHANGE,
      true,
    ),
    bootstrapOnlyOnFirstRun: parseBool(
      process.env.BOOTSTRAP_ONLY_FIRST_RUN,
      false,
    ),

    // Registration controls. Upstream defaults BOTH of these OPEN, so an
    // unset variable on a template-derived deploy silently re-opens
    // self-registration, an unauthenticated account-creation exposure on a
    // gateway whose whole access model assumes accounts are provisioned.
    // Absence is therefore read as DISABLED here, and `parseBool` returns the
    // default for an unparseable value as well as an undefined one, so a typo
    // (`BOOTSTRAP_DISABLE_REGISTRATION_UI=flase`) also fails closed rather
    // than opening the door.
    //
    // What keeps a fresh install from locking ITSELF out is the bootstrap
    // exemption (`lib/bootstrap-signup-override.ts`), not the order of the
    // writes: the first user is onboarded through the signup route while the
    // exemption is open, whatever the stored flag says. See
    // `applyRegistrationControls` for why the controls are written before
    // anything else. (`validateConfig`'s lockout warning does NOT cover a
    // disabled-WITH-a-first-user deploy: it only fires when `config.user` is
    // undefined.)
    //
    // The lock is written by a BOOTSTRAP-ENABLED deploy only. A
    // `BOOTSTRAP_ENABLE=false` deploy never reaches this entrypoint at all
    // (`startup.ts`) and writes no config row. `configService`'s readers
    // treat a missing row as CLOSED, so such a deploy refuses self-service
    // registration until an administrator opens it in the settings page (or
    // the row is written explicitly); upstream treated the missing row as open.
    disableUiRegistration: parseBool(
      process.env.BOOTSTRAP_DISABLE_REGISTRATION_UI,
      true,
    ),
    disableSsoRegistration: parseBool(
      process.env.BOOTSTRAP_DISABLE_REGISTRATION_SSO,
      true,
    ),
  };
}

async function upsertConfig(key: string, value: string, description?: string) {
  await db
    .insert(configTable)
    .values({
      id: key,
      value,
      description,
      updated_at: new Date(),
    })
    .onConflictDoUpdate({
      target: [configTable.id],
      set: { value, description, updated_at: new Date() },
    });
}

async function getConfigValue(key: string): Promise<string | null> {
  const row = await db.query.configTable.findFirst({
    where: eq(configTable.id, key),
  });
  return row?.value ?? null;
}

/**
 * Read a registration-control flag for the `old_value` half of an audit row,
 * in the SAME shape the UI setter records it (`trpc/config.impl.ts` ->
 * `previousValue`), so a bootstrap row and an administrator's row are
 * comparable in the ledger rather than two different encodings of the same
 * fact.
 *
 * A missing row is `true` (closed), not `null`: that is exactly what
 * `configService.isSignupDisabled()` reports for it, so the audit compares
 * the EFFECTIVE state before and after the boot. A first boot that writes
 * `true` into an empty table moves nothing and records nothing; a first boot
 * that writes `false` opens registration and records it. `null` is reserved
 * for a read that FAILED, which then compares unequal to any boolean and so
 * makes the change-detection assume-changed. Over-reporting one redundant row
 * after a database blip is the cheap failure; losing the row that says
 * registration was reopened at boot is not.
 */
async function readRegistrationFlag(key: string): Promise<boolean | null> {
  try {
    return (await getConfigValue(key)) !== "false";
  } catch (err) {
    // Said out loud, because the resulting audit row is degraded: it will
    // carry `old_value: null` and be emitted even if nothing moved, so the
    // log line is what tells an investigator the null is a failed read rather
    // than a state the flag was ever in.
    console.warn(
      `⚠️ Failed to read current ${key} for the registration-control audit; assuming changed:`,
      describeDbError(err),
    );
    return null;
  }
}

/**
 * Write one registration control and, only if the write succeeded and moved
 * the effective state, leave the same audit row the admin UI's setter leaves.
 * Throws when the write fails; the caller decides what that stops.
 */
async function writeRegistrationControl(
  key: string,
  next: boolean,
  description: string,
  action: string,
): Promise<void> {
  const previous = await readRegistrationFlag(key);
  await upsertConfig(key, next.toString(), description);
  // After the write, never before: a row claiming signup was reopened by a
  // call that then threw would be worse than no row at all.
  if (previous !== next) {
    emitAdminEvent(undefined, {
      action,
      target_type: "config_key",
      target_id: key,
      detail: {
        old_value: previous,
        new_value: next,
        source: "bootstrap_env",
      },
    });
  }
}

/**
 * Apply the two registration controls (applied every run), leaving an audit
 * row for any flag this boot actually moved.
 *
 * THIS RUNS FIRST, BEFORE `validateConfig` AND BEFORE ANY ACCOUNT IS TOUCHED.
 * Validation can stop the whole pass (a placeholder bootstrap password in
 * production throws), and a pass that stopped before this ran left whatever
 * the table held, or nothing, as the registration state. Writing the controls
 * first means a refused bootstrap still leaves registration where the
 * environment says it should be.
 *
 * WHAT LETS BOOTSTRAP CREATE ITS ADMINISTRATOR WHILE THE GATE IS CLOSED IS THE
 * EXEMPTION, NOT THE ORDER. `ensureUser` creates its account by POSTing to
 * Better Auth's own `/api/auth/sign-up/email` through `auth.handler`, which
 * runs the `databaseHooks.user.create.before` hook in `auth.ts`, and that hook
 * THROWS while the stored `DISABLE_SIGNUP` is `true` (or absent: a missing row
 * now reads as closed). The flag is stored `true` at the top of every boot
 * after the first, so no ordering could keep bootstrap out of its own refusal.
 * The exemption in `lib/bootstrap-signup-override.ts` is what does: the
 * entrypoint opens it around the bootstrap user pass and closes it in a
 * `finally`, so bootstrap can create its administrator whatever the stored
 * flag says, while every request that arrives over HTTP still meets the closed
 * gate. There is no reachable gap: the whole sequence runs inside
 * `initializeOnStartup()`, which `index.ts` awaits BEFORE `app.listen()`.
 *
 * These two writes are the same authority as the admin UI's signup toggles,
 * exercised by the environment instead of by a person: a container restart
 * carrying a changed (or newly absent) BOOTSTRAP_DISABLE_REGISTRATION_* can
 * flip who may create an account. They therefore emit the SAME per-key
 * `config.*.set` actions the UI setters emit (`trpc/config.impl.ts`), so an
 * investigation reads one timeline instead of correlating audit rows against
 * container logs. `source: "bootstrap_env"` is what separates the two
 * origins; the absent actor is what makes the row `actor_type: "system"`
 * rather than a phantom administrator.
 *
 * Only a genuine CHANGE is recorded. Bootstrap re-asserts both flags on EVERY
 * start, so emitting unconditionally would bury the one restart that moved a
 * flag under a row per restart that did not.
 *
 * A failed write throws (after both have been attempted) instead of logging
 * success: the caller's pass stops, and the log says which control was not
 * applied. The stored row is then whatever it was before, and a missing row
 * reads as closed.
 */
async function applyRegistrationControls(config: EnvConfig): Promise<void> {
  console.log("🔧 Setting registration controls...");
  const failed: string[] = [];

  const controls: Array<[string, boolean, string, string]> = [
    [
      ConfigKeyEnum.enum.DISABLE_SIGNUP,
      config.disableUiRegistration,
      "Whether new user signup is disabled",
      "config.signup_disabled.set",
    ],
    [
      ConfigKeyEnum.enum.DISABLE_SSO_SIGNUP,
      config.disableSsoRegistration,
      "Whether new user signup via SSO/OAuth is disabled",
      "config.sso_signup_disabled.set",
    ],
  ];
  for (const [key, next, description, action] of controls) {
    try {
      await writeRegistrationControl(key, next, description, action);
    } catch (err) {
      failed.push(key);
      console.error(
        `❌ Failed to set registration control ${key}:`,
        describeDbError(err),
      );
    }
  }

  if (failed.length > 0) {
    throw new Error(
      `Registration controls not applied (${failed.join(", ")}); bootstrap stopped before changing anything else.`,
    );
  }

  console.log(
    `✓ Registration controls set: UI=${!config.disableUiRegistration}, SSO=${!config.disableSsoRegistration}`,
  );
}

async function shouldSkipBootstrap(config: EnvConfig): Promise<boolean> {
  if (!config.bootstrapOnlyOnFirstRun) return false;

  try {
    const v = await getConfigValue(BOOTSTRAP_COMPLETE_KEY);
    if (v === "true") {
      console.log(
        "✓ Bootstrap already completed; BOOTSTRAP_ONLY_FIRST_RUN=true (skipping one-time bootstrap steps)",
      );
      return true;
    }
  } catch (err) {
    console.warn(
      "⚠️ Failed to read BOOTSTRAP_COMPLETE marker; proceeding with bootstrap.",
      describeDbError(err),
    );
  }

  return false;
}

async function markBootstrapComplete(): Promise<void> {
  try {
    await upsertConfig(
      BOOTSTRAP_COMPLETE_KEY,
      "true",
      "One-time bootstrap completion marker",
    );
  } catch (err) {
    console.warn(
      "⚠️ Failed to write BOOTSTRAP_COMPLETE marker:",
      describeDbError(err),
    );
  }
}

async function warnIfPasswordChanged(
  email: string,
  password: string,
  warnOnChange: boolean,
  hasExistingUser: boolean,
  recreateUser: boolean,
): Promise<void> {
  if (!warnOnChange) return;
  if (!hasExistingUser) return;

  try {
    const currentFp = sha256Hex(password);
    const fpKey = `${BOOTSTRAP_USER_PASSWORD_FP_PREFIX}${email}`;
    const previousFp = await getConfigValue(fpKey);

    if (previousFp && previousFp !== currentFp && !recreateUser) {
      console.warn(
        `⚠️ Password for ${email} appears to have changed since last applied.`,
      );
      console.warn(
        "⚠️ BOOTSTRAP_RECREATE_USER=false so the existing user's password will NOT be updated.",
      );
      console.warn(
        "⚠️ To force the environment password to apply, set BOOTSTRAP_RECREATE_USER=true.",
      );
    }
  } catch (err) {
    console.warn(
      `⚠️ Failed password-change detection for ${email} (ignored):`,
      describeDbError(err),
    );
  }
}

async function recordPasswordFingerprint(
  email: string,
  password: string,
): Promise<void> {
  try {
    const fpKey = `${BOOTSTRAP_USER_PASSWORD_FP_PREFIX}${email}`;
    await upsertConfig(
      fpKey,
      sha256Hex(password),
      `Fingerprint of last-applied password for ${email}`,
    );
  } catch (err) {
    console.warn(
      `⚠️ Failed to store password fingerprint for ${email}:`,
      describeDbError(err),
    );
  }
}

/**
 * How `BOOTSTRAP_RECREATE_USER` treated one existing account's credential.
 *   updated   - the password was replaced and the account's sessions revoked
 *   unchanged - the stored password already matches the configured one
 *   refused   - nothing was touched (basic auth is off, or its state could
 *               not be read)
 *   failed    - the update was attempted and errored; the old credential stays
 */
type CredentialOutcome = "updated" | "unchanged" | "refused" | "failed";

/**
 * Apply the configured password to an EXISTING account, in place.
 *
 * This is what `BOOTSTRAP_RECREATE_USER=true` does. It used to delete the
 * account and sign it up again, which gave the account a new id and cascaded
 * away everything hanging off the old one: the disabled flag (a locked account
 * came back enabled), user-owned endpoints, and the per-key IP allowlist,
 * policy mode and admin-plane scope that the key restore did not carry. It
 * could also leave a gateway with no administrator, when the sign-up that
 * followed the delete was refused. Replacing only the credential row keeps
 * the user row and everything that references it exactly as it was.
 *
 * Refused (nothing written) while basic auth is disabled: a password set then
 * could not be used to sign in, and an SSO-only administrator should not gain
 * a password credential as a side effect of a container restart. An
 * unreadable setting is treated as disabled, so the failure leaves the
 * account as it was.
 *
 * Re-asserting the same password writes nothing and revokes nothing, so a
 * deployment that leaves the flag on does not sign its administrator out on
 * every restart. A real change revokes the account's sessions, which is what
 * the delete used to do as a side effect.
 */
async function applyCredentialInPlace(
  userId: string,
  email: string,
  password: string,
): Promise<CredentialOutcome> {
  try {
    let basicAuthDisabled: boolean;
    try {
      basicAuthDisabled =
        (await getConfigValue(ConfigKeyEnum.enum.DISABLE_BASIC_AUTH)) ===
        "true";
    } catch (err) {
      console.warn(
        `⚠️ BOOTSTRAP_RECREATE_USER: could not read DISABLE_BASIC_AUTH, so the password for ${email} was left unchanged:`,
        describeDbError(err),
      );
      return "refused";
    }
    if (basicAuthDisabled) {
      console.warn(
        `⚠️ BOOTSTRAP_RECREATE_USER=true but DISABLE_BASIC_AUTH=true: the password for ${email} was left unchanged and the account was not touched (a password set now could not be used to sign in).`,
      );
      return "refused";
    }

    const authContext = await auth.$context;
    const { minPasswordLength, maxPasswordLength } =
      authContext.password.config;
    if (
      password.length < minPasswordLength ||
      password.length > maxPasswordLength
    ) {
      console.warn(
        `⚠️ BOOTSTRAP_RECREATE_USER: the configured password for ${email} is outside the length Better Auth accepts (${minPasswordLength} to ${maxPasswordLength} characters); the account was left unchanged.`,
      );
      return "failed";
    }

    const credential =
      await authContext.internalAdapter.findCredentialAccount(userId);
    if (
      credential?.password &&
      (await authContext.password.verify({
        hash: credential.password,
        password,
      }))
    ) {
      return "unchanged";
    }

    const hash = await authContext.password.hash(password);
    // Sessions first, then the write: a failure between them leaves the old
    // password in force rather than a new one beside live old sessions.
    await authContext.internalAdapter.deleteUserSessions(userId);
    if (credential) {
      await authContext.internalAdapter.updatePassword(userId, hash);
    } else {
      await authContext.internalAdapter.createAccount({
        userId,
        providerId: "credential",
        accountId: userId,
        password: hash,
      });
    }
    return "updated";
  } catch (err) {
    console.warn(
      `⚠️ BOOTSTRAP_RECREATE_USER: failed to update the password for ${email}; the account was left as it was:`,
      describeDbError(err),
    );
    return "failed";
  }
}

/**
 * Ensure the first user exists, and return its id when it does.
 *
 * An account that does not exist is signed up through Better Auth and marked
 * email-verified (the operator supplied its credential, and the administrator
 * promotion requires a verified account). An account that already exists is
 * ADOPTED as it is: its verification state is not changed, so naming an
 * address that someone else registered cannot turn that registration into a
 * verified one. With `BOOTSTRAP_RECREATE_USER=true` its password is replaced
 * in place (see `applyCredentialInPlace`).
 */
async function ensureUser(
  userConfig: UserConfig,
  config: EnvConfig,
): Promise<string | undefined> {
  const { email, password, name } = userConfig;
  const normalizedEmail = email.toLowerCase();

  console.log(`🔧 Initializing user: ${email}`);

  // Preserve an exact match for legacy rows. Better Auth stores new
  // accounts in lower case, so a mixed-case configuration must find that
  // row on subsequent boots too.
  let existing = await db.query.usersTable.findFirst({
    where: eq(usersTable.email, email),
  });
  if (!existing && normalizedEmail !== email) {
    existing = await db.query.usersTable.findFirst({
      where: eq(usersTable.email, normalizedEmail),
    });
  }

  await warnIfPasswordChanged(
    email,
    password,
    config.warnOnPasswordChange,
    !!existing,
    config.recreateDefaultUser,
  );

  let credentialOutcome: CredentialOutcome | undefined;
  if (existing && config.recreateDefaultUser) {
    credentialOutcome = await applyCredentialInPlace(
      existing.id,
      email,
      password,
    );
    if (credentialOutcome === "updated") {
      console.warn(
        `⚠️ BOOTSTRAP_RECREATE_USER=true: the password for ${email} was replaced in place; the account and its API keys are unchanged, and its existing sessions were revoked.`,
      );
    }
  }

  if (!existing) {
    // Create via Better Auth
    const request = new Request("http://internal/api/auth/sign-up/email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email,
        password,
        name,
      }),
    });

    const response = await auth.handler(request);
    if (!response.ok) {
      const body = await response.text().catch(() => "");
      console.warn(
        `⚠️ Better Auth sign-up failed for ${email} (${response.status}). Continuing startup. ${
          body ? `Response: ${body}` : ""
        }`,
      );
      return undefined;
    }
  }

  const user =
    existing ??
    (await db.query.usersTable.findFirst({
      where: eq(usersTable.email, normalizedEmail),
    }));

  if (!user) {
    console.warn(`⚠️ User ${email} not found after signup; skipping.`);
    return undefined;
  }

  // Keep metadata consistent. `emailVerified` is set only on the row this
  // call just created; an adopted row keeps whatever it had.
  try {
    await db
      .update(usersTable)
      .set({
        name,
        ...(existing ? {} : { emailVerified: true }),
        updatedAt: new Date(),
      })
      .where(eq(usersTable.id, user.id));
  } catch (err) {
    console.warn(
      `⚠️ Failed to update user metadata for ${email}:`,
      describeDbError(err),
    );
  }

  // Record the fingerprint when this boot created the account or confirmed
  // its credential, so the next boot can tell a changed password from an
  // unchanged one.
  if (
    !existing ||
    credentialOutcome === "updated" ||
    credentialOutcome === "unchanged"
  ) {
    await recordPasswordFingerprint(email, password);
  }

  console.log(`✓ User ready: ${email}`);
  return user.id;
}

async function maybeDeleteOtherUsers(
  config: EnvConfig,
  userId: string | undefined,
): Promise<void> {
  if (!config.deleteOtherUsers) return;
  if (!userId) {
    console.warn(
      "⚠️ BOOTSTRAP_DELETE_OTHER_USERS=true but no bootstrapped users found; skipping to avoid lockout.",
    );
    return;
  }

  console.warn(
    `⚠️ BOOTSTRAP_DELETE_OTHER_USERS=true — deleting all users except bootstrapped users`,
  );

  try {
    await db.delete(usersTable).where(ne(usersTable.id, userId));
    console.log("✓ Deleted other users");
  } catch (err) {
    console.warn("⚠️ Failed to delete other users:", describeDbError(err));
  }
}

/**
 * Warn, loudly, if a bootstrap account is being created with a password this
 * repository publishes. Returns whether it warned, so a test can assert the
 * warning rather than the predicate behind it.
 *
 * The placeholder set and signing-key constant live in `./shipped-placeholders`
 * so `auth.ts` can share them without an import cycle (that module imports this
 * one). This is the dev-facing half: outside production a placeholder is a loud
 * warning so a throwaway local stack still boots; production refuses instead
 * (see `validateConfig` and `auth.ts`).
 *
 * Exported for that test only; `validateConfig` below is the sole production
 * caller.
 */
export function warnOnPlaceholderBootstrapPassword(
  email: string | undefined,
  password: string | undefined,
): boolean {
  if (!password || !SHIPPED_PLACEHOLDER_PASSWORDS.has(password)) return false;

  console.warn(
    "==============================================================",
  );
  console.warn(
    `⚠️ INSECURE BOOTSTRAP PASSWORD: user ${email ?? "(no email)"} is configured ` +
      `with a placeholder password published in example.env.`,
  );
  console.warn(
    "     This is an ADMINISTRATOR account on this gateway and anyone who has " +
      "read the repository knows this password.",
  );
  console.warn(
    "     Set BOOTSTRAP_USER_PASSWORD to a real secret and restart.",
  );
  console.warn(
    "==============================================================",
  );
  return true;
}

/**
 * The signing-key twin of the check above, and the reason it is a SEPARATE
 * function rather than another entry in the set.
 *
 * `BETTER_AUTH_SECRET` is not a password: it signs session cookies and the
 * OAuth consent requests. Someone who knows it does not need to guess a
 * password at all, they can mint a valid session for any account, so the
 * remedy sentence and the severity are different from a bootstrap password's
 * and the message has to say so.
 *
 * A WARNING rather than a refusal, matching its sibling: `auth.ts` already
 * throws when the variable is absent, and the case being addressed here is an
 * operator who copied `example.env` and edited the lines they noticed. Refusing
 * to boot would brick a throwaway local stack over a value that is fine there.
 *
 * Returns whether it warned so a test can assert the warning rather than the
 * predicate behind it.
 */
export function warnOnPlaceholderAuthSecret(
  secret: string | undefined,
): boolean {
  if (secret !== SHIPPED_PLACEHOLDER_AUTH_SECRET) return false;

  console.warn(
    "==============================================================",
  );
  console.warn(
    "⚠️ INSECURE BETTER_AUTH_SECRET: the gateway is signing sessions with " +
      "the placeholder published in example.env.",
  );
  console.warn(
    "     Anyone who has read the repository can mint a session cookie for " +
      "ANY account on this gateway without a password.",
  );
  console.warn(
    "     Generate one with `openssl rand -hex 32`, set BETTER_AUTH_SECRET " +
      "and restart. Existing sessions are invalidated by the change.",
  );
  console.warn(
    "==============================================================",
  );
  return true;
}

function validateConfig(config: EnvConfig): void {
  // Before anything that can throw, so a refused password does not hide it.
  const unread = UNREAD_LISTS.filter(stillSet);
  if (unread.length > 0) {
    console.warn(
      `⚠️ Set but no longer read: ${unread.join(", ")}. Nothing is created or updated from these lists any more, and what they created earlier is kept. Remove them.`,
    );
    if (unread.includes("BOOTSTRAP_USERS")) {
      console.warn(
        "⚠️ While BOOTSTRAP_USERS is set, no account is created, changed or deleted at start." +
          (config.deleteOtherUsers
            ? " Set BOOTSTRAP_DELETE_OTHER_USERS=false BEFORE you remove it: otherwise the next start deletes every account except the first user, with its API keys, namespaces and endpoints."
            : ""),
      );
    }
  }

  const { user } = config;

  if (config.disableUiRegistration && config.disableSsoRegistration && !user) {
    console.warn(
      "⚠️ Both UI and SSO registration are disabled, but no users are configured. This may lock you out.",
    );
  }

  if (config.recreateDefaultUser && !user) {
    console.warn(
      "⚠️ BOOTSTRAP_RECREATE_USER=true but no users are configured; recreation cannot run.",
    );
  }

  if (user) {
    // Production hard guard: this account is created as an
    // administrator, so a placeholder or too-short password in production
    // would stand up an admin whose credential is published in the repository
    // or trivially guessable. Refuse it rather than warn. Outside production
    // the warn-only path below still runs, so a throwaway local stack boots.
    // A throw here aborts the bootstrap pass, so the insecure account is never
    // created; whether the process then exits is governed by BOOTSTRAP_FAIL_HARD
    // (see lib/startup). The signing-key twin of this guard is fatal
    // unconditionally at module load in auth.ts, because a placeholder there is
    // a running-gateway total-bypass rather than a bootstrap-config problem.
    if (
      shouldRefuseBootstrapPasswordInProduction(
        user.password,
        process.env.NODE_ENV,
      )
    ) {
      throw new Error(
        `Refusing to create bootstrap user ${user.email} in ` +
          `production: the password is a placeholder published in example.env ` +
          `or is fewer than ${MIN_BOOTSTRAP_PASSWORD_LENGTH} characters. Set a ` +
          `real BOOTSTRAP_USER_PASSWORD and restart.`,
      );
    }
    if (user.password.length < MIN_BOOTSTRAP_PASSWORD_LENGTH) {
      console.warn(
        `⚠️ Password for ${user.email} is less than ${MIN_BOOTSTRAP_PASSWORD_LENGTH} characters. Consider using a stronger password.`,
      );
    }
    warnOnPlaceholderBootstrapPassword(user.email, user.password);
  }

  // Read here rather than taken from `config`, because this is not bootstrap
  // configuration: it is the running gateway's signing key, and it matters
  // even on a deployment that configures no bootstrap users at all.
  warnOnPlaceholderAuthSecret(process.env.BETTER_AUTH_SECRET);

  // Read from the environment rather than `config`: the setting no longer
  // exists, and the only thing left to do with it is say so.
  if (process.env.BOOTSTRAP_PRESERVE_API_KEYS !== undefined) {
    console.warn(
      "⚠️ BOOTSTRAP_PRESERVE_API_KEYS is no longer used and is ignored: BOOTSTRAP_RECREATE_USER replaces the password in place and never deletes an account's API keys.",
    );
  }

  if (config.deleteOtherUsers && !user) {
    console.warn(
      "⚠️ BOOTSTRAP_DELETE_OTHER_USERS=true without any users configured",
    );
    console.warn("     This could lock you out of the system!");
  }
}

export async function initializeEnvironmentConfiguration(): Promise<void> {
  console.log("🚀 Initializing environment-based configuration...");
  const config = parseEnvConfig();

  // Log configuration summary for debugging
  if (process.env.BOOTSTRAP_DEBUG === "true") {
    console.log("📋 Bootstrap Configuration:");
    console.log(`   First User: ${config.user ? "configured" : "none"}`);
    console.log(`   Recreate User: ${config.recreateDefaultUser}`);
    console.log(`   First Run Only: ${config.bootstrapOnlyOnFirstRun}`);
    console.log(`   Delete Others: ${config.deleteOtherUsers}`);
  }

  // Registration controls come FIRST: before validation (which can stop this
  // pass), before the one-time guard, and before any account is touched. They
  // are "applied every run" controls, so a BOOTSTRAP_ONLY_FIRST_RUN deploy
  // asserts them too. A failed write throws here and the pass stops. See
  // applyRegistrationControls for why the bootstrap exemption below, not this
  // position, is what lets bootstrap create its own administrator.
  await applyRegistrationControls(config);

  validateConfig(config);

  // One-time bootstrap guard
  const skipBootstrap = await shouldSkipBootstrap(config);
  if (skipBootstrap) {
    console.log("✅ Environment-based configuration initialized (guarded)");
    return;
  }

  // The first user, with the signup gate held open for this pass ONLY.
  //
  // `ensureUser` onboards through Better Auth's `/api/auth/sign-up/email`, the
  // very route `DISABLE_SIGNUP` closes, and this fork stores that flag `true`
  // (and reads a missing row as closed), so the gate would refuse bootstrap
  // its own administrator. The exemption is what prevents that; the `finally`
  // is what keeps it from outliving this pass NO MATTER HOW THAT PASS ENDS.
  // `finally` rather than a clear after the block, which today would be
  // equivalent only because the catch below swallows: a failure inside the
  // error handling itself, or a future change that rethrows, would skip a
  // trailing clear and leave the gate open for the life of the process.
  // Nothing is listening yet (see `initializeOnStartup` / `app.listen`), so the
  // window is not reachable from outside the process. Full argument:
  // lib/bootstrap-signup-override.ts.
  let userId: string | undefined;
  if (config.user) {
    setBootstrapSignupAllowed(true);
    try {
      userId = await ensureUser(config.user, config);
    } catch (err) {
      console.warn(
        `⚠️ Failed to bootstrap user ${config.user.email}:`,
        describeDbError(err),
      );
    } finally {
      setBootstrapSignupAllowed(false);
    }
  } else {
    console.warn(
      "⚠️ No users configured for bootstrap (BOOTSTRAP_USER_EMAIL and BOOTSTRAP_USER_PASSWORD are not both set)",
    );
  }

  // Delete other users after bootstrapping the first one
  await maybeDeleteOtherUsers(config, userId);

  // Mark one-time bootstrap complete
  if (config.bootstrapOnlyOnFirstRun && userId) {
    await markBootstrapComplete();
  }

  console.log("✅ Environment-based configuration initialized successfully");
}
