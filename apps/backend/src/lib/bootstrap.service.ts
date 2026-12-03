import crypto from "node:crypto";

import { ConfigKeyEnum } from "@repo/zod-types";
import { and, eq, isNull, notInArray } from "drizzle-orm";

import { auth } from "../auth";
import { db } from "../db";
import {
  apiKeysTable,
  configTable,
  endpointsTable,
  namespacesTable,
  usersTable,
} from "../db/schema";
import { apiKeyLast4, hashApiKey } from "./api-key-hash";
import { emitAdminEvent } from "./audit/admin-event";
import { applyBootstrapEndpoint } from "./bootstrap-endpoint-gate";
import { setBootstrapSignupAllowed } from "./bootstrap-signup-override";
import { describeDbError } from "./db-error-summary";
import { ENDPOINT_GATE_REFUSALS } from "./endpoint-namespace-gate";
import {
  MIN_BOOTSTRAP_PASSWORD_LENGTH,
  SHIPPED_PLACEHOLDER_AUTH_SECRET,
  SHIPPED_PLACEHOLDER_PASSWORDS,
  shouldRefuseBootstrapPasswordInProduction,
} from "./shipped-placeholders";

/**
 * Environment-based bootstrap for MetaMCP.
 * Supports arrays of Users, API Keys, Namespaces, and Endpoints via JSON environment variables.
 */

type UserConfig = {
  email: string;
  password: string;
  name?: string;
};

type ApiKeyConfig = {
  name: string;
  is_public?: boolean;
  user_email?: string; // Email of user who owns this key (for private keys)
  owner?: string; // Alias for user_email
  /**
   * The key's VALUE, supplied by the operator. Required to create a key
   * (see `bootstrapApiKeys`): since migration 0034 only a hash is stored, so
   * a bootstrap-minted random value could never be read back by any surface
   * and there is no rotate endpoint to recover from that. The operator holds
   * this value already — it goes into whatever client config consumes the
   * gateway — so provisioning it here keeps the credential out of the boot
   * log entirely and makes repeated boots deterministic.
   */
  key?: string;
};

type NamespaceConfig = {
  name: string;
  description?: string;
  is_public?: boolean;
  user_email?: string; // Email of user who owns this namespace (for private namespaces)
  owner?: string; // Alias for user_email
  update?: boolean;
};

type EndpointConfig = {
  name: string;
  description?: string;
  enable_auth?: boolean;
  enable_auth_query?: boolean;
  enable_auth_oauth?: boolean;
  is_public?: boolean;
  user_email?: string; // Email of user who owns this endpoint (for private endpoints)
  owner?: string; // Alias for user_email
  namespace?: string; // Name of namespace where endpoint should be created (optional, defaults to first available)
  update?: boolean;
};

type EnvConfig = {
  // Single user (legacy support)
  defaultUserEmail?: string;
  defaultUserPassword?: string;
  defaultUserName: string;

  // Multiple users (new)
  users: UserConfig[];

  // User management
  deleteOtherUsers: boolean;

  // User lifecycle / safety
  recreateDefaultUser: boolean;
  warnOnPasswordChange: boolean;
  bootstrapOnlyOnFirstRun: boolean;

  // Registration controls
  disableUiRegistration: boolean;
  disableSsoRegistration: boolean;

  // Array configurations
  apiKeys: ApiKeyConfig[];
  namespaces: NamespaceConfig[];
  endpoints: EndpointConfig[];
};

const BOOTSTRAP_COMPLETE_KEY = "BOOTSTRAP_COMPLETE";
const BOOTSTRAP_USER_PASSWORD_FP_PREFIX =
  "BOOTSTRAP_USER_PASSWORD_FINGERPRINT_";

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

/**
 * Shortest operator-supplied `BOOTSTRAP_API_KEYS[].key` this will accept.
 *
 * The at-rest encoding is an UNSALTED sha256 (lib/api-key-hash.ts), which is
 * safe only because the input is a high-entropy token rather than a
 * human-chosen secret: with no salt, a short or guessable key is a rainbow
 * table lookup away from recovery by anyone who reads `api_keys.key_hash` —
 * the exact read access migration 0034 exists to render useless. 32
 * characters is well under what the repository mint emits (`sk_mt_` + 64 hex
 * = 70) and well over anything a person types by hand, so it rejects
 * passphrases without rejecting real tokens.
 */
const MIN_CONFIGURED_API_KEY_LENGTH = 32;

/**
 * Validate an operator-supplied key value from `BOOTSTRAP_API_KEYS`.
 *
 * Returns the value when usable, or a human-readable reason when not. Every
 * rejection is a SKIP rather than a fallback to a generated value: falling
 * back would create a row holding a credential the operator neither chose
 * nor can read, which is the failure this field exists to prevent.
 *
 * Surrounding whitespace is refused rather than trimmed. `hashApiKey` hashes
 * its input exactly as given and the API-key middleware passes the presented
 * header raw, so silently trimming here would store a digest for a value the
 * operator did not write, and their padded copy would 401 with nothing in
 * any log explaining why.
 */
function validateConfiguredApiKey(
  value: string,
): { ok: true; key: string } | { ok: false; reason: string } {
  if (value.trim() !== value) {
    return {
      ok: false,
      reason:
        'its "key" has leading or trailing whitespace (the value is hashed exactly as written, so the padding would have to be presented too)',
    };
  }
  if (!value) {
    return { ok: false, reason: 'its "key" is empty' };
  }
  if (value.length < MIN_CONFIGURED_API_KEY_LENGTH) {
    return {
      ok: false,
      reason: `its "key" is shorter than ${MIN_CONFIGURED_API_KEY_LENGTH} characters (the at-rest hash is unsalted, so a low-entropy key is recoverable from the database)`,
    };
  }
  return { ok: true, key: value };
}

function maskKey(key: string): string {
  if (!key) return "";
  if (key.length <= 14) return `${key.slice(0, 6)}…`;
  return `${key.slice(0, 10)}…${key.slice(-4)}`;
}

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

function parseJsonArray<T>(envName: string, defaultValue: T[]): T[] {
  const envVar = process.env[envName];
  if (!envVar) return defaultValue;

  try {
    const parsed = JSON.parse(envVar);
    if (!Array.isArray(parsed)) {
      console.warn(`⚠️ ${envName} must be a JSON array; using default`);
      return defaultValue;
    }
    return parsed as T[];
  } catch (err) {
    // V8 can quote the input, including a password or key, in a parse error.
    // Keep only the class and a numeric offset from its fixed suffix.
    const errorClass = err instanceof SyntaxError ? "SyntaxError" : "Error";
    const position =
      err instanceof SyntaxError
        ? Number(
            /\bat position (\d+)(?: \(line \d+ column \d+\))?$/.exec(
              err.message,
            )?.[1],
          )
        : NaN;
    const location = Number.isSafeInteger(position)
      ? ` at position ${position}`
      : "";
    console.warn(
      `⚠️ Failed to parse ${envName} as a JSON array (${errorClass}${location}); using default`,
    );
    return defaultValue;
  }
}

/**
 * Get owner email from config object. Supports both "user_email" and "owner" field names.
 * Returns user_email if present, otherwise returns owner, otherwise returns undefined.
 */
function getOwnerEmail(config: {
  user_email?: string;
  owner?: string;
}): string | undefined {
  return config.user_email ?? config.owner;
}

function parseEnvConfig(): EnvConfig {
  // Parse users array
  const usersArray = parseJsonArray<UserConfig>("BOOTSTRAP_USERS", []);

  // If single user config exists and users array is empty, add it to array
  const singleUserEmail = nonEmpty(process.env.BOOTSTRAP_USER_EMAIL);
  const singleUserPassword = nonEmpty(process.env.BOOTSTRAP_USER_PASSWORD);

  if (singleUserEmail && singleUserPassword && usersArray.length === 0) {
    usersArray.push({
      email: singleUserEmail,
      password: singleUserPassword,
      name: nonEmpty(process.env.BOOTSTRAP_USER_NAME) ?? "Administrator",
    });
  }

  return {
    // Single user (legacy - for backwards compatibility in some contexts)
    defaultUserEmail: singleUserEmail,
    defaultUserPassword: singleUserPassword,
    defaultUserName:
      nonEmpty(process.env.BOOTSTRAP_USER_NAME) ?? "Administrator",

    // Multiple users
    users: usersArray,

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
    // writes: `BOOTSTRAP_USERS` onboards the first administrator through the
    // signup route while the exemption is open, whatever the stored flag
    // says. See `applyRegistrationControls` for why the controls are written
    // before anything else. (`validateConfig`'s lockout warning does NOT cover
    // a disabled-WITH-users-configured deploy: it only fires when
    // `config.users.length === 0`.)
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

    // Array configurations
    apiKeys: parseJsonArray<ApiKeyConfig>("BOOTSTRAP_API_KEYS", []),
    namespaces: parseJsonArray<NamespaceConfig>("BOOTSTRAP_NAMESPACES", []),
    endpoints: parseJsonArray<EndpointConfig>("BOOTSTRAP_ENDPOINTS", []),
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
 * EXEMPTION, NOT THE ORDER. `ensureUser` creates its accounts by POSTing to
 * Better Auth's own `/api/auth/sign-up/email` through `auth.handler`, which
 * runs the `databaseHooks.user.create.before` hook in `auth.ts`, and that hook
 * THROWS while the stored `DISABLE_SIGNUP` is `true` (or absent: a missing row
 * now reads as closed). The flag is stored `true` at the top of every boot
 * after the first, so no ordering could keep bootstrap out of its own refusal.
 * The exemption in `lib/bootstrap-signup-override.ts` is what does: the
 * entrypoint opens it around the bootstrap user pass and closes it in a
 * `finally`, so bootstrap can create its administrators whatever the stored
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
 * Ensure a single user exists.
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
): Promise<{
  userId?: string;
  email: string;
}> {
  const email = userConfig.email;
  const normalizedEmail = email.toLowerCase();
  const password = userConfig.password;
  const name = userConfig.name ?? "User";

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
      return { email };
    }
  }

  const user =
    existing ??
    (await db.query.usersTable.findFirst({
      where: eq(usersTable.email, normalizedEmail),
    }));

  if (!user) {
    console.warn(`⚠️ User ${email} not found after signup; skipping.`);
    return { email };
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
  return { userId: user.id, email };
}

/**
 * Bootstrap all users from configuration.
 */
async function bootstrapUsers(config: EnvConfig): Promise<Map<string, string>> {
  const userMap = new Map<string, string>(); // email -> userId

  if (!config.users || config.users.length === 0) {
    console.warn(
      "⚠️ No users configured for bootstrap (BOOTSTRAP_USERS is empty and no single user config found)",
    );
    return userMap;
  }

  console.log(`👥 Bootstrapping ${config.users.length} user(s)...`);

  for (const userConfig of config.users) {
    try {
      if (!userConfig.email || !userConfig.password) {
        console.warn("⚠️ User config missing email or password; skipping");
        continue;
      }

      const result = await ensureUser(userConfig, config);
      if (result.userId) {
        userMap.set(result.email, result.userId);
      }
    } catch (err) {
      console.warn(
        `⚠️ Failed to bootstrap user ${userConfig.email}:`,
        describeDbError(err),
      );
    }
  }

  return userMap;
}

async function maybeDeleteOtherUsers(
  config: EnvConfig,
  bootstrappedUserIds: string[],
): Promise<void> {
  if (!config.deleteOtherUsers) return;
  if (bootstrappedUserIds.length === 0) {
    console.warn(
      "⚠️ BOOTSTRAP_DELETE_OTHER_USERS=true but no bootstrapped users found; skipping to avoid lockout.",
    );
    return;
  }

  console.warn(
    `⚠️ BOOTSTRAP_DELETE_OTHER_USERS=true — deleting all users except bootstrapped users`,
  );

  try {
    await db
      .delete(usersTable)
      .where(notInArray(usersTable.id, bootstrappedUserIds));
    console.log("✓ Deleted other users");
  } catch (err) {
    console.warn("⚠️ Failed to delete other users:", describeDbError(err));
  }
}

/**
 * Bootstrap API keys from configuration array.
 *
 * Each entry must carry its own `key` value. Migration 0034 stores only a
 * hash, so bootstrap can no longer invent a key: the value would be
 * unreadable from every surface the moment it was written. An entry without
 * one is SKIPPED with a warning naming the remedy — see the create branch
 * below for why refusing beats minting.
 */
async function bootstrapApiKeys(
  config: EnvConfig,
  userMap: Map<string, string>,
): Promise<void> {
  if (!config.apiKeys || config.apiKeys.length === 0) {
    console.log(
      "ℹ️ No API keys configured for bootstrap (BOOTSTRAP_API_KEYS is empty)",
    );
    return;
  }

  console.log(`🔑 Bootstrapping ${config.apiKeys.length} API key(s)...`);

  for (const apiKeyConfig of config.apiKeys) {
    try {
      const name = apiKeyConfig.name;
      const isPublic = apiKeyConfig.is_public ?? false;
      const ownerEmail = getOwnerEmail(apiKeyConfig);

      // Validated before any owner resolution or write: an unusable value
      // must stop this entry outright, never fall back to a generated one.
      let configuredKey: string | undefined;
      if (apiKeyConfig.key !== undefined) {
        const validated = validateConfiguredApiKey(apiKeyConfig.key);
        if (!validated.ok) {
          console.warn(
            `⚠️ Skipping API key "${name}" because ${validated.reason}`,
          );
          continue;
        }
        configuredKey = validated.key;
      }

      let userId: string | null = null;

      if (!isPublic) {
        // For private keys, determine the owner
        if (ownerEmail) {
          userId = userMap.get(ownerEmail) ?? null;
          if (!userId) {
            console.warn(
              `⚠️ Skipping API key "${name}" because user "${ownerEmail}" was not found`,
            );
            continue;
          }
        } else {
          // No user specified, use first user
          const firstUserId = Array.from(userMap.values())[0];
          if (!firstUserId) {
            console.warn(
              `⚠️ Skipping private API key "${name}" because no users are available`,
            );
            continue;
          }
          userId = firstUserId;
        }
      }

      // Check if key already exists
      const whereCondition = userId
        ? and(eq(apiKeysTable.user_id, userId), eq(apiKeysTable.name, name))
        : and(isNull(apiKeysTable.user_id), eq(apiKeysTable.name, name));

      const existing = await db.query.apiKeysTable.findFirst({
        where: whereCondition,
      });

      const ownerInfo = userId
        ? `for user ${ownerEmail ?? Array.from(userMap.keys())[0]}`
        : "(public)";

      if (!existing) {
        if (!configuredKey) {
          // Since migration 0034 only a hash is stored, and the product has
          // no rotate surface (`apiKeysImplementations` exposes
          // create/list/update/delete/validate, and update carries name and
          // is_active only). A value generated here would therefore land in
          // a row that NO surface can ever return — not the boot log, not
          // the API, not the UI — and bootstrap would print "✓ Created" over
          // a credential nobody can use and nobody can repair except by
          // deleting the row. Refuse loudly and name the remedy instead:
          // this is the one case where doing less is the honest outcome.
          console.warn(
            `⚠️ Skipping API key "${name}": BOOTSTRAP_API_KEYS entries must carry a "key" value. Only a hash of the key is stored, so a value generated here could never be shown to you and the key would be unusable. Add "key": "<a secret you generate, at least ${MIN_CONFIGURED_API_KEY_LENGTH} characters>" to this entry, or create the key in the UI, which displays it once.`,
          );
          continue;
        }

        await db.insert(apiKeysTable).values({
          name,
          // Hashed through the SAME shared helper the repository mint and the
          // authentication lookup use. This insert bypasses
          // ApiKeysRepository.create(), so a local hash here would be the
          // classic two-encodings bug: the key prints fine at boot and then
          // never authenticates.
          key_hash: hashApiKey(configuredKey),
          last4: apiKeyLast4(configuredKey),
          user_id: userId,
          is_active: true,
        });

        // Masked, never whole: the operator supplied this value and already
        // holds it, so printing it in full would put a live credential in
        // the boot log for no gain.
        console.log(
          `✓ Created ${isPublic ? "public" : "private"} API key "${name}" ${ownerInfo}: ${maskKey(configuredKey)}`,
        );
      } else if (
        configuredKey &&
        existing.key_hash !== hashApiKey(configuredKey)
      ) {
        // The configured value is authoritative, and re-asserting it is the
        // ONLY way back from an unreadable key: rows minted before this field
        // existed hold a value no surface can return and no endpoint can
        // rotate, so ignoring the config here would leave the operator with a
        // dead row and no repair short of deleting it. Re-declaring a key in
        // BOOTSTRAP_API_KEYS is therefore also how a key is rotated.
        await db
          .update(apiKeysTable)
          .set({
            key_hash: hashApiKey(configuredKey),
            last4: apiKeyLast4(configuredKey),
          })
          .where(eq(apiKeysTable.uuid, existing.uuid));
        console.log(
          `✓ ${isPublic ? "Public" : "Private"} API key "${name}" ${ownerInfo} updated to the value configured in BOOTSTRAP_API_KEYS: ${maskKey(configuredKey)}`,
        );
      } else {
        // The stored row holds no key to mask (migration 0034) — only the
        // display tail, rendered the same way the API's key_prefix is so the
        // boot log and the UI name the same key the same way.
        console.log(
          `✓ ${isPublic ? "Public" : "Private"} API key "${name}" ${ownerInfo} already exists: sk_mt_…${existing.last4}`,
        );
      }
    } catch (err) {
      console.warn(
        `⚠️ Failed to bootstrap API key "${apiKeyConfig.name}":`,
        describeDbError(err),
      );
    }
  }
}

/**
 * Bootstrap namespaces from configuration array.
 */
async function bootstrapNamespaces(
  config: EnvConfig,
  userMap: Map<string, string>,
): Promise<Map<string, string>> {
  const namespaceMap = new Map<string, string>(); // name -> uuid

  if (!config.namespaces || config.namespaces.length === 0) {
    console.log(
      "ℹ️ No namespaces configured for bootstrap (BOOTSTRAP_NAMESPACES is empty)",
    );
    return namespaceMap;
  }

  console.log(`🔧 Bootstrapping ${config.namespaces.length} namespace(s)...`);

  for (const nsConfig of config.namespaces) {
    try {
      const name = nsConfig.name;
      const description = nsConfig.description ?? null;
      const isPublic = nsConfig.is_public ?? false;
      const shouldUpdate = nsConfig.update ?? true;
      const ownerEmail = getOwnerEmail(nsConfig);

      let ownerUserId: string | null = null;

      if (!isPublic) {
        // For private namespaces, determine the owner
        if (ownerEmail) {
          ownerUserId = userMap.get(ownerEmail) ?? null;
          if (!ownerUserId) {
            console.warn(
              `⚠️ Skipping namespace "${name}" because user "${ownerEmail}" was not found`,
            );
            continue;
          }
        } else {
          // No user specified, use first user
          const firstUserId = Array.from(userMap.values())[0];
          if (!firstUserId) {
            console.warn(
              `⚠️ Skipping private namespace "${name}" because no users are available`,
            );
            continue;
          }
          ownerUserId = firstUserId;
        }
      }

      // Look for existing namespace
      const whereCondition = ownerUserId
        ? and(
            eq(namespacesTable.name, name),
            eq(namespacesTable.user_id, ownerUserId),
          )
        : and(eq(namespacesTable.name, name), isNull(namespacesTable.user_id));

      const existing = await db.query.namespacesTable.findFirst({
        where: whereCondition,
      });

      if (!existing) {
        const inserted = await db
          .insert(namespacesTable)
          .values({
            name,
            description,
            user_id: ownerUserId,
          })
          .returning({ uuid: namespacesTable.uuid });

        const uuid = inserted?.[0]?.uuid;
        if (uuid) {
          namespaceMap.set(name, uuid);
          const ownerInfo = ownerUserId
            ? `for user ${ownerEmail ?? Array.from(userMap.keys())[0]}`
            : "(public)";
          console.log(
            `✓ Created ${isPublic ? "public" : "private"} namespace "${name}" ${ownerInfo}`,
          );
        } else {
          console.warn(`⚠️ Namespace insert for "${name}" did not return uuid`);
        }
      } else {
        namespaceMap.set(name, existing.uuid);

        if (shouldUpdate) {
          await db
            .update(namespacesTable)
            .set({
              description: description ?? existing.description,
              updated_at: new Date(),
              user_id: ownerUserId,
            })
            .where(eq(namespacesTable.uuid, existing.uuid));

          console.log(`✓ Updated namespace "${name}"`);
        } else {
          console.log(`✓ Namespace "${name}" already exists (no update)`);
        }
      }
    } catch (err) {
      console.warn(
        `⚠️ Failed to bootstrap namespace "${nsConfig.name}":`,
        describeDbError(err),
      );
    }
  }

  return namespaceMap;
}

/**
 * Bootstrap endpoints from configuration array.
 */
async function bootstrapEndpoints(
  config: EnvConfig,
  namespaceMap: Map<string, string>,
  userMap: Map<string, string>,
): Promise<void> {
  if (!config.endpoints || config.endpoints.length === 0) {
    console.log(
      "ℹ️ No endpoints configured for bootstrap (BOOTSTRAP_ENDPOINTS is empty)",
    );
    return;
  }

  console.log(`🔧 Bootstrapping ${config.endpoints.length} endpoint(s)...`);

  for (const epConfig of config.endpoints) {
    try {
      const name = epConfig.name;
      const description = epConfig.description ?? null;
      const enableAuth = epConfig.enable_auth ?? true;
      const enableAuthQuery = epConfig.enable_auth_query ?? false;
      const enableAuthOauth = epConfig.enable_auth_oauth ?? false;
      const isPublic = epConfig.is_public ?? true;
      const shouldUpdate = epConfig.update ?? true;
      const ownerEmail = getOwnerEmail(epConfig);

      let ownerUserId: string | null = null;

      if (!isPublic) {
        // For private endpoints, determine the owner
        if (ownerEmail) {
          ownerUserId = userMap.get(ownerEmail) ?? null;
          if (!ownerUserId) {
            console.warn(
              `⚠️ Skipping endpoint "${name}" because user "${ownerEmail}" was not found`,
            );
            continue;
          }
        } else {
          // No user specified, use first user
          const firstUserId = Array.from(userMap.values())[0];
          if (!firstUserId) {
            console.warn(
              `⚠️ Skipping private endpoint "${name}" because no users are available`,
            );
            continue;
          }
          ownerUserId = firstUserId;
        }
      }

      // Find the namespace UUID
      let namespaceUuid: string | undefined;
      let namespaceName: string | undefined;

      if (epConfig.namespace) {
        // Specific namespace requested
        namespaceUuid = namespaceMap.get(epConfig.namespace);
        namespaceName = epConfig.namespace;

        if (!namespaceUuid) {
          console.warn(
            `⚠️ Skipping endpoint "${name}" because specified namespace "${epConfig.namespace}" was not found. Available namespaces: ${Array.from(namespaceMap.keys()).join(", ")}`,
          );
          continue;
        }
      } else {
        // No namespace specified, use first available
        if (namespaceMap.size > 0) {
          namespaceUuid = Array.from(namespaceMap.values())[0];
          namespaceName = Array.from(namespaceMap.keys())[0];
        }
      }

      if (!namespaceUuid) {
        console.warn(
          `⚠️ Skipping endpoint "${name}" because no namespace is available. Bootstrap at least one namespace first.`,
        );
        continue;
      }

      // Look for existing endpoint
      const existing = await db.query.endpointsTable.findFirst({
        where: eq(endpointsTable.name, name),
      });

      const values = {
        name,
        description,
        namespace_uuid: namespaceUuid,
        enable_api_key_auth: enableAuth,
        use_query_param_auth: enableAuthQuery,
        enable_oauth: enableAuthOauth,
        user_id: ownerUserId,
        updated_at: new Date(),
      };

      if (existing && !shouldUpdate) {
        console.log(`✓ Endpoint "${name}" already exists (no update)`);
        continue;
      }

      // Written under the endpoint namespace gate, in its own transaction and
      // locks (lib/bootstrap-endpoint-gate): a create or move that would open
      // a namespace a restricted endpoint guards is refused and reported, and
      // nothing of it is written.
      const outcome = await applyBootstrapEndpoint(
        values,
        existing ? existing.uuid : null,
      );
      if (outcome.status === "refused") {
        console.warn(
          `⚠️ Skipping endpoint "${name}": refused by the endpoint namespace gate (${outcome.rule}). ${ENDPOINT_GATE_REFUSALS[outcome.rule].message}`,
        );
        continue;
      }
      const namespaceInfo = namespaceName
        ? ` in namespace "${namespaceName}"`
        : "";
      if (outcome.status === "created") {
        const ownerInfo = ownerUserId
          ? `for user ${ownerEmail ?? Array.from(userMap.keys())[0]}`
          : "(public)";
        console.log(
          `✓ Created ${isPublic ? "public" : "private"} endpoint "${name}" ${ownerInfo}${namespaceInfo}`,
        );
      } else {
        console.log(`✓ Updated endpoint "${name}"${namespaceInfo}`);
      }
    } catch (err) {
      console.warn(
        `⚠️ Failed to bootstrap endpoint "${epConfig.name}":`,
        describeDbError(err),
      );
    }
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
 * caller and covers every configured user, so `BOOTSTRAP_USERS` entries are
 * checked on the same footing as the single-user `BOOTSTRAP_USER_PASSWORD`.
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
    "     Set BOOTSTRAP_USER_PASSWORD (or the password in BOOTSTRAP_USERS) to " +
      "a real secret and restart.",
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
  if (
    config.disableUiRegistration &&
    config.disableSsoRegistration &&
    config.users.length === 0
  ) {
    console.warn(
      "⚠️ Both UI and SSO registration are disabled, but no users are configured. This may lock you out.",
    );
  }

  if (config.recreateDefaultUser && config.users.length === 0) {
    console.warn(
      "⚠️ BOOTSTRAP_RECREATE_USER=true but no users are configured; recreation cannot run.",
    );
  }

  // Validate users
  for (const user of config.users) {
    // Production hard guard: this account is created as an
    // administrator, so a placeholder or sub-8-character password in production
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
        `Refusing to create bootstrap user ${user.email ?? "(no email)"} in ` +
          `production: the password is a placeholder published in example.env ` +
          `or is fewer than ${MIN_BOOTSTRAP_PASSWORD_LENGTH} characters. Set a ` +
          `real BOOTSTRAP_USER_PASSWORD (or the password in BOOTSTRAP_USERS) ` +
          `and restart.`,
      );
    }
    if (!user.email || user.email.trim() === "") {
      console.warn("⚠️ User configuration is missing 'email' field");
    }
    if (!user.password || user.password.trim() === "") {
      console.warn(`⚠️ User ${user.email} is missing 'password' field`);
    }
    if (user.password && user.password.length < MIN_BOOTSTRAP_PASSWORD_LENGTH) {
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

  if (config.deleteOtherUsers && config.users.length === 0) {
    console.warn(
      "⚠️ BOOTSTRAP_DELETE_OTHER_USERS=true without any users configured",
    );
    console.warn("     This could lock you out of the system!");
  }

  // Validate API keys configuration
  for (const apiKey of config.apiKeys) {
    if (!apiKey.name || apiKey.name.trim() === "") {
      console.warn("⚠️ API key configuration is missing 'name' field");
    }
    const ownerEmail = getOwnerEmail(apiKey);
    if (!apiKey.is_public && ownerEmail && config.users.length === 0) {
      console.warn(
        `⚠️ API key "${apiKey.name}" references user "${ownerEmail}" but no users are configured`,
      );
    }
  }

  // Validate namespaces configuration
  for (const ns of config.namespaces) {
    if (!ns.name || ns.name.trim() === "") {
      console.warn("⚠️ Namespace configuration is missing 'name' field");
    }
    const ownerEmail = getOwnerEmail(ns);
    if (!ns.is_public && ownerEmail && config.users.length === 0) {
      console.warn(
        `⚠️ Namespace "${ns.name}" references user "${ownerEmail}" but no users are configured`,
      );
    }
  }

  // Validate endpoints configuration
  for (const ep of config.endpoints) {
    if (!ep.name || ep.name.trim() === "") {
      console.warn("⚠️ Endpoint configuration is missing 'name' field");
    }
    const ownerEmail = getOwnerEmail(ep);
    if (!ep.is_public && ownerEmail && config.users.length === 0) {
      console.warn(
        `⚠️ Endpoint "${ep.name}" references user "${ownerEmail}" but no users are configured`,
      );
    }
  }

  if (config.endpoints.length > 0 && config.namespaces.length === 0) {
    console.warn("⚠️ Endpoints are configured but no namespaces are defined.");
    console.warn(
      "     Endpoints require at least one namespace to be created!",
    );
  }
}

export async function initializeEnvironmentConfiguration(): Promise<void> {
  console.log("🚀 Initializing environment-based configuration...");
  const config = parseEnvConfig();

  // Log configuration summary for debugging
  if (process.env.BOOTSTRAP_DEBUG === "true") {
    console.log("📋 Bootstrap Configuration:");
    console.log(`   Users: ${config.users.length} configured`);
    console.log(`   API Keys: ${config.apiKeys.length} configured`);
    console.log(`   Namespaces: ${config.namespaces.length} configured`);
    console.log(`   Endpoints: ${config.endpoints.length} configured`);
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

  // Bootstrap all users, with the signup gate held open for this pass ONLY.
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
  let userMap: Map<string, string>;
  setBootstrapSignupAllowed(true);
  try {
    userMap = await bootstrapUsers(config);
  } catch (err) {
    console.warn("⚠️ Users bootstrap failed:", describeDbError(err));
    userMap = new Map();
  } finally {
    setBootstrapSignupAllowed(false);
  }

  // Delete other users after bootstrapping configured users
  try {
    // The map is keyed by configured owner email, which can differ in
    // case from the address Better Auth stored.
    await maybeDeleteOtherUsers(config, Array.from(userMap.values()));
  } catch (err) {
    console.warn("⚠️ User cleanup step failed:", describeDbError(err));
  }

  // Bootstrap API keys
  try {
    await bootstrapApiKeys(config, userMap);
  } catch (err) {
    console.warn("⚠️ API keys bootstrap failed:", describeDbError(err));
  }

  // Bootstrap namespaces and collect UUID mappings
  let namespaceMap: Map<string, string>;
  try {
    namespaceMap = await bootstrapNamespaces(config, userMap);
  } catch (err) {
    console.warn("⚠️ Namespaces bootstrap failed:", describeDbError(err));
    namespaceMap = new Map();
  }

  // Bootstrap endpoints
  try {
    await bootstrapEndpoints(config, namespaceMap, userMap);
  } catch (err) {
    console.warn("⚠️ Endpoints bootstrap failed:", describeDbError(err));
  }

  // Mark one-time bootstrap complete
  if (config.bootstrapOnlyOnFirstRun) {
    if (userMap.size > 0 || namespaceMap.size > 0) {
      await markBootstrapComplete();
    }
  }

  console.log("✅ Environment-based configuration initialized successfully");
}
