import { isIP } from "node:net";

import { ApiKeyCreateInput, ApiKeyUpdateInput } from "@repo/zod-types";
import { and, desc, eq, isNull, ne, or } from "drizzle-orm";
import { alias } from "drizzle-orm/pg-core";
import { customAlphabet } from "nanoid";

import { apiKeyLast4, hashApiKey } from "@/lib/api-key-hash";
import {
  type ApiKeyIpCheck,
  applyApiKeyIpPolicy,
  type GlobalIpPolicy,
  type IpPolicyMode,
} from "@/lib/api-key-ip-policy";
import {
  ApiKeyLifecycleRefusal,
  assertLifecycleTarget,
  assertReactivationPolicy,
  assertRemovalConfirmed,
  assertRenameName,
  type LifecycleKeyRow,
  removalBlocker,
} from "@/lib/api-key-lifecycle-rules";
import {
  AdminPlaneOwnerIneligible,
  ApiKeyMintRefusal,
  assertEndpointEligible,
  assertGatewayWideOwnerAllowed,
  type ValidatedMintRequest,
} from "@/lib/api-key-mint-rules";
import { configService } from "@/lib/config.service";
import { describeDbError } from "@/lib/db-error-summary";
import logger from "@/utils/logger";

import { db } from "../index";
import { apiKeysTable, endpointsTable, usersTable } from "../schema";
import { accessGroupsRepository } from "./access-groups.repo";
import { lockApiKeyName } from "./admin-plane-locks";
import { shouldTouchLastUsed } from "./api-keys.last-used";
import type { DbExecutor, DbTransaction } from "./db-executor";

/**
 * The postgres error behind a failed statement. drizzle wraps the driver's
 * error (`DrizzleQueryError.cause`), so the code and constraint can be one
 * level down. Reads only those two fields: the error's message can carry the
 * statement and its parameters, and nothing here ever returns or logs it.
 */
function postgresFailure(error: unknown): {
  code?: string;
  constraint?: string;
} {
  const read = (value: unknown) => {
    const candidate = value as { code?: unknown; constraint?: unknown } | null;
    return {
      code: typeof candidate?.code === "string" ? candidate.code : undefined,
      constraint:
        typeof candidate?.constraint === "string"
          ? candidate.constraint
          : undefined,
    };
  };
  const direct = read(error);
  if (direct.code) return direct;
  return read((error as { cause?: unknown } | null)?.cause);
}

/** The unique constraint that makes a name unique per owner (schema.ts). */
const NAME_PER_USER_CONSTRAINT = "api_keys_name_per_user_idx";

/**
 * The columns the key lifecycle rules read and a removal records
 * (lib/api-key-lifecycle-rules `LifecycleKeyRow`). Never `key_hash`.
 */
const LIFECYCLE_COLUMNS = {
  uuid: apiKeysTable.uuid,
  name: apiKeysTable.name,
  last4: apiKeysTable.last4,
  is_active: apiKeysTable.is_active,
  admin_plane: apiKeysTable.admin_plane,
  user_id: apiKeysTable.user_id,
  endpoint_uuid: apiKeysTable.endpoint_uuid,
  acts_as_user_id: apiKeysTable.acts_as_user_id,
  allowed_cidrs: apiKeysTable.allowed_cidrs,
  ip_policy_mode: apiKeysTable.ip_policy_mode,
  created_at: apiKeysTable.created_at,
  last_used_at: apiKeysTable.last_used_at,
};

/**
 * The global IP policy, read live (one config query) only when a key with no
 * list of its own is validated under an explicit IP check. A function rather
 * than a direct call so the policy module stays free of database imports.
 */
const readGlobalIpPolicy = async (): Promise<GlobalIpPolicy> =>
  configService.getApiKeyIpPolicy();

/**
 * The address to record in api_keys.last_used_ip: only a value that parses as
 * an IP, so the admin view never shows a malformed header as if it were where
 * the key was used from. Undefined leaves the stored value as it is.
 */
function stampableIp(ipCheck: ApiKeyIpCheck | undefined): string | undefined {
  const ip = ipCheck?.clientIp;
  return ip !== undefined && isIP(ip) !== 0 ? ip : undefined;
}

const nanoid = customAlphabet(
  "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
  64,
);

export class ApiKeysRepository {
  /**
   * Generate a new API key with the specified format: sk_mt_{64-char-nanoid}
   */
  private generateApiKey(): string {
    const keyPart = nanoid();
    const key = `sk_mt_${keyPart}`;

    return key;
  }

  /**
   * Insert a key. `executor` is the pool by default; a caller that holds a
   * transaction passes it so the key commits or rolls back with the rest of
   * that transaction (the agent mint inserts the key and its audit row in one).
   *
   * The generated value is a local that never leaves this method except in the
   * returned object, and nothing here logs or throws with it.
   */
  async create(
    input: ApiKeyCreateInput,
    executor?: DbExecutor,
  ): Promise<{
    uuid: string;
    name: string;
    key: string;
    user_id: string | null;
    endpoint_uuid: string | null;
    acts_as_user_id: string | null;
    created_at: Date;
  }> {
    // An admin-plane key is inserted in one transaction with its owner's row
    // locked FOR SHARE and re-checked: the owner must still be an enabled
    // administrator. A concurrent disable of that owner takes the row FOR
    // UPDATE (the account rails, db/repositories/admin-plane-locks), so the
    // two are ordered and neither reads the other's half-done state: the key
    // is never created for an owner who was disabled before it, and a disable
    // that runs after sees the key when it asks what the owner holds.
    if (input.admin_plane === true) {
      return await (executor ?? db).transaction(async (tx) => {
        const owner =
          typeof input.user_id === "string"
            ? (
                await tx
                  .select({
                    role: usersTable.role,
                    disabled: usersTable.disabled,
                  })
                  .from(usersTable)
                  .where(eq(usersTable.id, input.user_id))
                  .for("share")
              )[0]
            : undefined;
        if (!owner || owner.role !== "admin" || owner.disabled !== false) {
          throw new AdminPlaneOwnerIneligible();
        }
        return this.insertKey(input, tx);
      });
    }
    return this.insertKey(input, executor);
  }

  /** The insert itself; see `create`. */
  private async insertKey(
    input: ApiKeyCreateInput,
    executor?: DbExecutor,
  ): Promise<{
    uuid: string;
    name: string;
    key: string;
    user_id: string | null;
    endpoint_uuid: string | null;
    acts_as_user_id: string | null;
    created_at: Date;
  }> {
    const key = this.generateApiKey();

    const [createdApiKey] = await (executor ?? db)
      .insert(apiKeysTable)
      .values({
        name: input.name,
        // Only the hash and the display tail are persisted (migration 0034);
        // the plaintext lives in this local variable and is handed back once,
        // below. There is no second chance to read it — if the caller loses
        // it, the key must be re-minted.
        key_hash: hashApiKey(key),
        last4: apiKeyLast4(key),
        user_id: input.user_id,
        // NULL = unscoped (legacy gateway-wide). The tRPC create path makes
        // NULL an explicit admin choice (all_endpoints: true) — see
        // api-keys.impl.ts; the repository just persists what it's given.
        endpoint_uuid: input.endpoint_uuid ?? null,
        // NULL = no acts-as identity (fail-closed m365 injection). The tRPC
        // create path enforces the admin-only + requires-endpoint-scope
        // policy; the repository just persists what it's given.
        acts_as_user_id: input.acts_as_user_id ?? null,
        // Plane flag (migration 0038). The tRPC create path enforces the
        // admin-only + owner-must-be-admin + plane-exclusivity policy; the
        // repository just persists what it is given (default false = data
        // plane). The CHECK constraints refuse a straddling row regardless.
        admin_plane: input.admin_plane ?? false,
        // Scope (migration 0043), kept only for an admin-plane key: a
        // data-plane key is always `sync` (the CHECK refuses anything else), so
        // a scope supplied alongside admin_plane false is dropped here rather
        // than trusted. Creation only; nothing updates it afterwards.
        admin_plane_scope:
          input.admin_plane === true
            ? input.admin_plane_scope === "operator"
              ? "operator"
              : "sync"
            : "sync",
        // IP policy (migration 0041), written with the row so a key that is
        // meant to be locked is never visible unlocked. Omitted leaves the
        // column defaults: no list of its own (follow the global policy) and
        // mode off.
        ...(input.allowed_cidrs !== undefined
          ? { allowed_cidrs: input.allowed_cidrs }
          : {}),
        ...(input.ip_policy_mode !== undefined
          ? { ip_policy_mode: input.ip_policy_mode }
          : {}),
        is_active: input.is_active ?? true,
      })
      .returning({
        uuid: apiKeysTable.uuid,
        name: apiKeysTable.name,
        user_id: apiKeysTable.user_id,
        endpoint_uuid: apiKeysTable.endpoint_uuid,
        acts_as_user_id: apiKeysTable.acts_as_user_id,
        created_at: apiKeysTable.created_at,
      });

    if (!createdApiKey) {
      throw new Error("Failed to create API key");
    }

    return {
      ...createdApiKey,
      key, // Return the actual key
    };
  }

  /**
   * Create a data-plane key on behalf of an admin-plane key, inside the
   * caller's transaction (rules in lib/api-key-mint-rules.ts). The caller has
   * already validated the request fields; this does what only the database can
   * answer, against rows it locks, and then inserts the key WITH its IP policy:
   *
   *  - the owner row is locked FOR SHARE and rechecked (it exists and is not
   *    disabled). A concurrent disable waits for this transaction to finish,
   *    and a disable that committed first is seen here, so a key is never
   *    created for an account that was disabled before the insert;
   *  - an endpoint-scoped key locks the endpoint row FOR SHARE and requires it
   *    to be public; a restricted one is allowed only when the owner is an
   *    explicit member of a group mapped to it, asked through this transaction
   *    (an administrator's role alone does not count, and the request cache is
   *    not consulted, so a membership removed a moment ago is not honoured from
   *    a stale answer). The request-time gate stays authoritative, which is why
   *    the mapping rows are not locked: a removal that commits after this
   *    check still takes effect on the key's next request;
   *  - a gateway-wide key is refused for an administrator-role owner, read from
   *    the locked owner row, so a concurrent role change waits for this
   *    transaction. For any other owner it is allowed whatever endpoints are
   *    restricted: reach is decided per request by the owner's membership;
   *  - the name must not be taken by any key of the same owner. A concurrent
   *    create of the same name is caught by the unique constraint and refused
   *    the same way.
   *
   * Throws ApiKeyMintRefusal for each; any other failure propagates as is.
   * Returns the created key, whose raw value the caller hands back once after
   * the transaction commits. Nothing is logged here.
   */
  async mintDataPlaneKey(
    tx: DbTransaction,
    request: ValidatedMintRequest,
  ): Promise<{
    uuid: string;
    name: string;
    key: string;
    user_id: string | null;
    endpoint_uuid: string | null;
    acts_as_user_id: string | null;
    created_at: Date;
  }> {
    const [owner] = await tx
      .select({
        id: usersTable.id,
        disabled: usersTable.disabled,
        role: usersTable.role,
      })
      .from(usersTable)
      .where(eq(usersTable.id, request.ownerUserId))
      .for("share");
    if (!owner || owner.disabled !== false) {
      throw new ApiKeyMintRefusal("owner_required");
    }

    if (request.endpointUuid !== null) {
      const [endpoint] = await tx
        .select({
          uuid: endpointsTable.uuid,
          user_id: endpointsTable.user_id,
          restricted: endpointsTable.restricted,
        })
        .from(endpointsTable)
        .where(eq(endpointsTable.uuid, request.endpointUuid))
        .for("share");
      if (!endpoint) throw new ApiKeyMintRefusal("endpoint_missing");
      // Asked only for a restricted public endpoint: an unrestricted one needs
      // no membership, and a private one is refused before membership matters.
      const ownerIsMappedMember =
        endpoint.user_id === null && endpoint.restricted
          ? await accessGroupsRepository.hasEndpointGrant(
              owner.id,
              endpoint.uuid,
              tx,
            )
          : false;
      assertEndpointEligible(endpoint, ownerIsMappedMember);
    } else {
      assertGatewayWideOwnerAllowed(owner);
    }

    const [sameName] = await tx
      .select({ uuid: apiKeysTable.uuid })
      .from(apiKeysTable)
      .where(
        and(
          eq(apiKeysTable.user_id, request.ownerUserId),
          eq(apiKeysTable.name, request.name),
        ),
      )
      .limit(1);
    if (sameName) throw new ApiKeyMintRefusal("name_taken");

    // The same protection as rename: another owner's data-plane key must
    // not look like the admin-plane credential a person is trying to contain.
    const [adminPlaneName] = await tx
      .select({ uuid: apiKeysTable.uuid })
      .from(apiKeysTable)
      .where(
        and(
          eq(apiKeysTable.admin_plane, true),
          eq(apiKeysTable.name, request.name),
        ),
      )
      .limit(1);
    if (adminPlaneName) throw new ApiKeyMintRefusal("name_admin_plane");

    try {
      return await this.create(
        {
          name: request.name,
          user_id: request.ownerUserId,
          endpoint_uuid: request.endpointUuid,
          acts_as_user_id: null,
          admin_plane: false,
          allowed_cidrs: request.allowedCidrs,
          ip_policy_mode: "enforce",
          is_active: true,
        },
        tx,
      );
    } catch (error) {
      const failure = postgresFailure(error);
      if (
        failure.code === "23505" &&
        failure.constraint === NAME_PER_USER_CONSTRAINT
      ) {
        throw new ApiKeyMintRefusal("name_taken");
      }
      // Anything else (a driver failure, the key hash constraint) propagates
      // without its message, which can carry statement parameters.
      throw new Error("The API key could not be written.");
    }
  }

  // Find all API keys (both public and user-owned). Admin-only surface. LEFT
  // JOIN users so the caller gets each key's owner email (NULL for a public /
  // 'everyone' key) without an N+1 lookup, plus last_used_at for the admin
  // view. `last4` is the display tail the serializer renders as key_prefix;
  // no column here can reconstruct a usable credential (migration 0034).
  async findAll() {
    // Second users join, aliased: acts_as_user_id → the acted-as user's
    // email, so the admin view can label an identity-bound key with WHO it
    // acts as (NULL when unbound or the user row is gone mid-cascade).
    const actsAsUsers = alias(usersTable, "acts_as_users");
    return await db
      .select({
        uuid: apiKeysTable.uuid,
        name: apiKeysTable.name,
        last4: apiKeysTable.last4,
        created_at: apiKeysTable.created_at,
        last_used_at: apiKeysTable.last_used_at,
        is_active: apiKeysTable.is_active,
        user_id: apiKeysTable.user_id,
        endpoint_uuid: apiKeysTable.endpoint_uuid,
        acts_as_user_id: apiKeysTable.acts_as_user_id,
        acts_as_email: actsAsUsers.email,
        owner_email: usersTable.email,
        // Plane flag (migration 0038): so the admin view can label a
        // control-plane key loudly, the way acts-as is labelled.
        admin_plane: apiKeysTable.admin_plane,
        // Scope (migration 0043): `sync` or `operator`, meaningful only for an
        // admin-plane key; a data-plane key reads `sync`.
        admin_plane_scope: apiKeysTable.admin_plane_scope,
        // IP allowlist (migration 0041): the key's own list (NULL = follows
        // the global policy), its mode, and the last address it was used
        // from. None of it is credential material.
        allowed_cidrs: apiKeysTable.allowed_cidrs,
        ip_policy_mode: apiKeysTable.ip_policy_mode,
        last_used_ip: apiKeysTable.last_used_ip,
      })
      .from(apiKeysTable)
      .leftJoin(usersTable, eq(apiKeysTable.user_id, usersTable.id))
      .leftJoin(actsAsUsers, eq(apiKeysTable.acts_as_user_id, actsAsUsers.id))
      .orderBy(desc(apiKeysTable.created_at));
  }

  // Find API keys accessible to a specific user (public + user's own keys)
  async findAccessibleToUser(userId: string) {
    return await db
      .select({
        uuid: apiKeysTable.uuid,
        name: apiKeysTable.name,
        last4: apiKeysTable.last4,
        created_at: apiKeysTable.created_at,
        is_active: apiKeysTable.is_active,
        user_id: apiKeysTable.user_id,
        endpoint_uuid: apiKeysTable.endpoint_uuid,
        acts_as_user_id: apiKeysTable.acts_as_user_id,
      })
      .from(apiKeysTable)
      .where(
        or(
          isNull(apiKeysTable.user_id), // Public API keys
          eq(apiKeysTable.user_id, userId), // User's own API keys
        ),
      )
      .orderBy(desc(apiKeysTable.created_at));
  }

  /**
   * Resolve a presented DATA-plane key.
   *
   * `ipCheck` is the EXPLICIT opt-in to the key's IP policy (migration 0041).
   * The authenticating call sites pass it (both API-key branches of
   * authenticateApiKey, and /oauth/introspect); the tRPC `apiKeys.validate`
   * oracle does not, because it authenticates nothing and has no caller
   * address to judge. Omitted means the policy is not evaluated at all, which
   * is why it is a separate argument rather than a default: a caller that
   * forgets it gets today's behaviour, never a silent refusal.
   */
  async validateApiKey(
    key: string,
    ipCheck?: ApiKeyIpCheck,
  ): Promise<{
    valid: boolean;
    user_id?: string | null;
    key_uuid?: string;
    endpoint_uuid?: string | null;
    acts_as_user_id?: string | null;
    // Set true ONLY on the wrong-plane rejection below, so the data-plane call
    // sites can name the refusal precisely. A valid data-plane key never
    // carries it.
    admin_plane?: boolean;
    // Set true ONLY when the key's IP policy refused the request (enforce
    // mode, address not allowed). The call sites answer it with a 403 BEFORE
    // their invalid-credential branch, so it is never counted by the
    // failed-credential limiter: the credential is real, the address is not
    // permitted. The policy module has already written the throttled audit
    // row, so the call sites emit nothing of their own for it.
    ip_denied?: boolean;
  }> {
    const [apiKey] = await db
      .select({
        uuid: apiKeysTable.uuid,
        user_id: apiKeysTable.user_id,
        endpoint_uuid: apiKeysTable.endpoint_uuid,
        acts_as_user_id: apiKeysTable.acts_as_user_id,
        is_active: apiKeysTable.is_active,
        // Plane flag (migration 0038). Read on the ONE hot data-plane auth
        // read so the refusal below costs no second query.
        admin_plane: apiKeysTable.admin_plane,
        last_used_at: apiKeysTable.last_used_at,
        // IP policy (migration 0041), read on the same row for the same
        // reason: a key with its own list costs no extra query at all.
        allowed_cidrs: apiKeysTable.allowed_cidrs,
        ip_policy_mode: apiKeysTable.ip_policy_mode,
      })
      .from(apiKeysTable)
      // Hash-for-hash comparison (migration 0034): the presented value is
      // hashed here and matched against the stored digest, because the key
      // itself is no longer in the table. The presented string is hashed
      // EXACTLY as it arrived — no trimming, no case folding — so the set of
      // credentials that authenticate is byte-for-byte the set the old
      // `WHERE key = $1` accepted. Callers differ on whitespace handling
      // (the middleware passes the header raw, the OAuth introspection route
      // trims it) and that asymmetry is theirs to own; normalising it here
      // would silently change which padded credentials are accepted.
      .where(eq(apiKeysTable.key_hash, hashApiKey(key)));

    if (!apiKey) {
      return { valid: false };
    }

    // Check if key is active
    if (!apiKey.is_active) {
      return { valid: false };
    }

    // IP POLICY (migration 0041), only under an explicit ipCheck. Placed
    // after existence and is_active (an unknown or revoked key is refused as
    // invalid exactly as before, and an unknown key never reaches the policy,
    // so the audit rows it writes are always about a real key) and BEFORE
    // everything the call sites decide afterwards: the plane refusal below,
    // the disabled-account check and the endpoint-scope check. A holder of a
    // valid key from a wrong address therefore learns nothing about the key's
    // plane, owner or scope; every such request gets the same generic 403.
    // Also before the last_used stamp: a refused request is not a use.
    if (ipCheck) {
      const { denied } = await applyApiKeyIpPolicy(
        {
          uuid: apiKey.uuid,
          allowed_cidrs: apiKey.allowed_cidrs,
          ip_policy_mode: apiKey.ip_policy_mode,
        },
        ipCheck,
        readGlobalIpPolicy,
      );
      if (denied) {
        return { valid: false, ip_denied: true, key_uuid: apiKey.uuid };
      }
    }

    // PLANE SEPARATION (migration 0038), enforced HERE so it holds for every
    // data-plane surface that resolves a key through this ONE validator,
    // present and future, rather than at each call site (the MCP bearer and
    // X-API-Key branches AND the /oauth/introspect credential gate all funnel
    // through validateApiKey; patching them one by one would miss the next one
    // added). A control-plane key is not a data-plane credential: reject it as
    // not-valid so every caller's existing `if (result.valid)` refuses it, and
    // return `admin_plane: true` + the key_uuid so the two MCP branches can
    // emit the distinct `admin_plane_key_on_data_plane` denial. Deliberately
    // BEFORE the last_used stamp: a rejected path must not touch last_used_at.
    if (apiKey.admin_plane) {
      return { valid: false, admin_plane: true, key_uuid: apiKey.uuid };
    }

    // Throttled, fire-and-forget last-used stamp. This is the hot auth path
    // for every public-endpoint request (n8n / Claude / other clients), so the
    // write is (a) throttled to the 15-min window in api-keys.last-used.ts and
    // (b) never awaited and never allowed to reject — a telemetry write must
    // not add latency to, or fail, request authentication.
    if (shouldTouchLastUsed(apiKey.last_used_at, Date.now())) {
      void this.touchLastUsedAt(apiKey.uuid, stampableIp(ipCheck));
    }

    return {
      valid: true,
      user_id: apiKey.user_id,
      key_uuid: apiKey.uuid,
      // Scope binding for checkApiKeyAccess: non-NULL = the ONE endpoint
      // this key may reach; NULL = legacy/unscoped (grandfathered).
      endpoint_uuid: apiKey.endpoint_uuid,
      // Acts-as identity for the streamable-http m365 context gate:
      // non-NULL = the admin-bound better-auth user this key's requests run
      // delegated m365 calls as; NULL = no identity (injection fail-closes).
      acts_as_user_id: apiKey.acts_as_user_id,
    };
  }

  // Fire-and-forget helper for validateApiKey. Self-contained try/catch so it
  // can never reject the caller: a failed last_used_at write is cosmetic (the
  // admin view shows a slightly stale timestamp) whereas propagating it would
  // fail request auth. The swallow is logged, not silent, so it stays
  // observable.
  //
  // last_used_ip (migration 0041) rides the SAME throttled write, so it costs
  // no extra update; between stamps it can be up to the throttle window stale,
  // which is fine for its purpose (showing an operator where a key is used
  // from while they build its allowlist). Absent ip = leave the column as it
  // is, so the validate oracle and a request with no CF-Connecting-IP never
  // blank it.
  private async touchLastUsedAt(uuid: string, ip?: string): Promise<void> {
    try {
      await db
        .update(apiKeysTable)
        .set(
          ip === undefined
            ? { last_used_at: new Date() }
            : { last_used_at: new Date(), last_used_ip: ip },
        )
        .where(eq(apiKeysTable.uuid, uuid));
    } catch (error) {
      logger.debug(
        "Failed to update api_keys.last_used_at (non-fatal):",
        describeDbError(error),
      );
    }
  }

  /**
   * Resolve a CONTROL-plane (admin-plane, migration 0038) key to its owning
   * user, for the tRPC bearer path (lib/admin-plane-auth.ts).
   *
   * Deliberately a SEPARATE resolver from validateApiKey rather than an
   * overload of it: the control plane needs the owner's fresh RBAC role and
   * disabled flag, which the data-plane hot path must never pay a users join
   * for. One atomic api_keys INNER JOIN users read gives a consistent snapshot
   * of is_active, admin_plane, role and disabled, so the plane check, the role
   * and the disabled gate cannot race each other.
   *
   * Returns valid ONLY when the key exists, is active, and is admin_plane; the
   * caller fails closed on `disabled` (the account lock, migration 0027). The
   * INNER JOIN also means a key whose owner row is gone resolves to nothing,
   * fail-closed by construction, and consistent with the requires-owner CHECK.
   * Hashes the presented key through hashApiKey exactly as validateApiKey does
   * (never a second encoding, per the api-key-hash.ts contract).
   */
  async validateAdminPlaneApiKey(
    key: string,
    ipCheck?: ApiKeyIpCheck,
  ): Promise<
    | {
        valid: true;
        key_uuid: string;
        // The key's scope (migration 0043), normalised here: anything but the
        // literal `operator` is `sync`.
        scope: "sync" | "operator";
        disabled: boolean;
        user: {
          id: string;
          email: string;
          name: string;
          emailVerified: boolean;
          image: string | null;
          role: string;
          createdAt: Date;
          updatedAt: Date;
        };
      }
    | { valid: false; reason: "unknown_key" | "inactive" | "not_admin_plane" }
    // The key's IP policy refused the request (migration 0041). Carries the
    // key uuid for the caller's log; the policy module already wrote the
    // throttled audit row.
    | { valid: false; reason: "ip_not_allowed"; key_uuid: string }
  > {
    const [row] = await db
      .select({
        key_uuid: apiKeysTable.uuid,
        is_active: apiKeysTable.is_active,
        admin_plane: apiKeysTable.admin_plane,
        admin_plane_scope: apiKeysTable.admin_plane_scope,
        last_used_at: apiKeysTable.last_used_at,
        allowed_cidrs: apiKeysTable.allowed_cidrs,
        ip_policy_mode: apiKeysTable.ip_policy_mode,
        user_id: usersTable.id,
        email: usersTable.email,
        name: usersTable.name,
        emailVerified: usersTable.emailVerified,
        image: usersTable.image,
        role: usersTable.role,
        disabled: usersTable.disabled,
        createdAt: usersTable.createdAt,
        updatedAt: usersTable.updatedAt,
      })
      .from(apiKeysTable)
      // INNER JOIN: a control-plane key with no owner cannot exist (the
      // requires-owner CHECK), and an owner row torn out mid-cascade must
      // resolve to nothing rather than a partial identity.
      .innerJoin(usersTable, eq(apiKeysTable.user_id, usersTable.id))
      .where(eq(apiKeysTable.key_hash, hashApiKey(key)));

    if (!row) return { valid: false, reason: "unknown_key" };
    if (!row.is_active) return { valid: false, reason: "inactive" };
    // A data-plane key presented on /trpc is not a usable control-plane
    // credential. Not-valid, so createContext leaves the request
    // unauthenticated and protectedProcedure returns its normal UNAUTHORIZED.
    if (!row.admin_plane) return { valid: false, reason: "not_admin_plane" };

    // IP POLICY (migration 0041), only under an explicit ipCheck, and AFTER
    // the plane check on purpose. A data-plane key on /trpc is already refused
    // with the same 401 an unknown key gets, so it reveals nothing, and
    // evaluating a data-plane key's policy on a surface it can never use would
    // write audit rows that misdescribe where the key is used. Before the
    // disabled-owner check and the last_used stamp, so a wrong-address
    // request learns nothing about the owner and is not recorded as a use.
    if (ipCheck) {
      const { denied } = await applyApiKeyIpPolicy(
        {
          uuid: row.key_uuid,
          allowed_cidrs: row.allowed_cidrs,
          ip_policy_mode: row.ip_policy_mode,
        },
        ipCheck,
        readGlobalIpPolicy,
      );
      if (denied) {
        return {
          valid: false,
          reason: "ip_not_allowed",
          key_uuid: row.key_uuid,
        };
      }
    }

    // Throttled fire-and-forget last-used stamp for an ACCEPTED admin-plane
    // request (owner not disabled), same discipline as validateApiKey. A
    // disabled owner's request is rejected downstream, so it does not stamp.
    if (!row.disabled && shouldTouchLastUsed(row.last_used_at, Date.now())) {
      void this.touchLastUsedAt(row.key_uuid, stampableIp(ipCheck));
    }

    return {
      valid: true,
      key_uuid: row.key_uuid,
      scope: row.admin_plane_scope === "operator" ? "operator" : "sync",
      disabled: row.disabled,
      user: {
        id: row.user_id,
        email: row.email,
        name: row.name,
        emailVerified: row.emailVerified,
        image: row.image,
        role: row.role,
        createdAt: row.createdAt,
        updatedAt: row.updatedAt,
      },
    };
  }

  // Member-scoped update: uuid AND owned-by-this-user ONLY. Deliberately does
  // NOT match public (user_id IS NULL) keys — a member who lists public keys
  // has their UUIDs, and an `or(eq(user_id, userId), isNull(user_id))` WHERE
  // here would let any member deactivate or rename a key every other
  // consumer depends on. Public keys can only be mutated through
  // updateAsAdmin. A member's attempt against a public (or another user's)
  // uuid matches zero rows and falls into the same not-found path as any
  // other uuid that doesn't belong to them.
  async update(uuid: string, userId: string, input: ApiKeyUpdateInput) {
    const [updatedApiKey] = await db
      .update(apiKeysTable)
      .set({
        ...(input.name && { name: input.name }),
        ...(input.is_active !== undefined && { is_active: input.is_active }),
      })
      .where(and(eq(apiKeysTable.uuid, uuid), eq(apiKeysTable.user_id, userId)))
      .returning({
        uuid: apiKeysTable.uuid,
        name: apiKeysTable.name,
        // Read back solely so ApiKeysSerializer.serializeApiKey can render the
        // key_prefix from it. Since migration 0034 this is the stored display
        // tail rather than a slice of the secret, so the readback carries no
        // credential material at all. Kept here rather than formatted in SQL
        // so the ONE display rule stays in the serializer, where the list
        // surfaces share it — a second copy in a `.returning()` is exactly the
        // drift that rule exists to prevent.
        last4: apiKeysTable.last4,
        created_at: apiKeysTable.created_at,
        is_active: apiKeysTable.is_active,
      });

    if (!updatedApiKey) {
      throw new Error("Failed to update API key or API key not found");
    }

    return updatedApiKey;
  }

  // Member-scoped delete: uuid AND owned-by-this-user ONLY. Same reasoning as
  // update() above — a public key is not deletable through this path, only
  // through deleteAsAdmin. Without this, any member could DELETE a key every
  // other consumer (n8n/Claude/other clients) authenticates with, using a uuid they
  // can read off their own `list` query.
  async delete(uuid: string, userId: string) {
    const [deletedApiKey] = await db
      .delete(apiKeysTable)
      .where(and(eq(apiKeysTable.uuid, uuid), eq(apiKeysTable.user_id, userId)))
      .returning({
        uuid: apiKeysTable.uuid,
        name: apiKeysTable.name,
      });

    if (!deletedApiKey) {
      throw new Error("Failed to delete API key or API key not found");
    }

    return deletedApiKey;
  }

  // Admin bypass of the ownership WHERE: an admin may rename / activate /
  // deactivate ANY key by uuid, including public keys and other users'
  // private keys. Members go through update(), which is scoped to their OWN
  // keys only — a public key can be mutated exclusively through this method.
  async updateAsAdmin(uuid: string, input: ApiKeyUpdateInput) {
    const [updatedApiKey] = await db
      .update(apiKeysTable)
      .set({
        ...(input.name && { name: input.name }),
        ...(input.is_active !== undefined && { is_active: input.is_active }),
      })
      .where(eq(apiKeysTable.uuid, uuid))
      .returning({
        uuid: apiKeysTable.uuid,
        name: apiKeysTable.name,
        // Display tail only, same reasoning as update() above — consumed by
        // the serializer and never a credential in the first place.
        last4: apiKeysTable.last4,
        created_at: apiKeysTable.created_at,
        is_active: apiKeysTable.is_active,
      });

    if (!updatedApiKey) {
      throw new Error("Failed to update API key or API key not found");
    }

    return updatedApiKey;
  }

  // Admin bypass of the ownership WHERE: an admin may delete / revoke ANY key
  // by uuid, including public keys. Members go through delete(), which is
  // scoped to their OWN keys only — a public key can be deleted exclusively
  // through this method.
  async deleteAsAdmin(uuid: string) {
    const [deletedApiKey] = await db
      .delete(apiKeysTable)
      .where(eq(apiKeysTable.uuid, uuid))
      .returning({
        uuid: apiKeysTable.uuid,
        name: apiKeysTable.name,
      });

    if (!deletedApiKey) {
      throw new Error("Failed to delete API key or API key not found");
    }

    return deletedApiKey;
  }

  /**
   * Admin write of one key's IP policy (migration 0041). The caller
   * (apiKeys.setIpPolicy) has validated and canonicalised the list and the
   * mode; this persists them and returns the row as it was BEFORE and AFTER,
   * read and written in one transaction under a row lock, so the audit row's
   * old value is the value this write actually replaced, not one a concurrent
   * write had already changed. Returns null when no key has that uuid.
   */
  async setIpPolicy(
    uuid: string,
    policy: { allowed_cidrs: string[] | null; ip_policy_mode: IpPolicyMode },
    executor?: DbExecutor,
  ): Promise<{
    before: { allowed_cidrs: string[] | null; ip_policy_mode: string };
    after: {
      uuid: string;
      name: string;
      last4: string;
      is_active: boolean;
      allowed_cidrs: string[] | null;
      ip_policy_mode: string;
      last_used_ip: string | null;
    };
  } | null> {
    // `executor` is the caller's transaction when it holds one (an admin-plane
    // write records its audit row in the same transaction); the inner
    // transaction is then a savepoint of it.
    return await (executor ?? db).transaction(async (tx) => {
      const [before] = await tx
        .select({
          allowed_cidrs: apiKeysTable.allowed_cidrs,
          ip_policy_mode: apiKeysTable.ip_policy_mode,
        })
        .from(apiKeysTable)
        .where(eq(apiKeysTable.uuid, uuid))
        .for("update");
      if (!before) return null;
      const [after] = await tx
        .update(apiKeysTable)
        .set({
          allowed_cidrs: policy.allowed_cidrs,
          ip_policy_mode: policy.ip_policy_mode,
        })
        .where(eq(apiKeysTable.uuid, uuid))
        .returning({
          uuid: apiKeysTable.uuid,
          name: apiKeysTable.name,
          last4: apiKeysTable.last4,
          is_active: apiKeysTable.is_active,
          allowed_cidrs: apiKeysTable.allowed_cidrs,
          ip_policy_mode: apiKeysTable.ip_policy_mode,
          last_used_ip: apiKeysTable.last_used_ip,
        });
      if (!after) return null;
      return { before, after };
    });
  }

  /**
   * Lock one key's row and report which plane it is on and the policy it
   * holds now, inside the caller's transaction, for a policy change that is
   * judged by the target's kind (an admin-plane key may only leave a
   * DATA-plane key a narrow enforce policy, and may only narrow an admin-plane
   * key's policy, judged against the policy read here under the row lock).
   * Returns null when no key has that uuid. The plane is fixed at creation and
   * has no setter; the policy is what the lock protects until the write that
   * follows in the same transaction.
   */
  async lockPolicyTarget(
    tx: DbTransaction,
    uuid: string,
  ): Promise<{
    admin_plane: boolean;
    allowed_cidrs: string[] | null;
    ip_policy_mode: string;
    /** The key's owner; null for a public key. */
    user_id: string | null;
    /** The identity an acts-as key exercises; null for any other key. */
    acts_as_user_id: string | null;
    /** The owner is an administrator (read, unlocked, after the key lock). */
    owner_is_admin: boolean;
  } | null> {
    const [target] = await tx
      .select({
        admin_plane: apiKeysTable.admin_plane,
        allowed_cidrs: apiKeysTable.allowed_cidrs,
        ip_policy_mode: apiKeysTable.ip_policy_mode,
        user_id: apiKeysTable.user_id,
        acts_as_user_id: apiKeysTable.acts_as_user_id,
      })
      .from(apiKeysTable)
      .where(eq(apiKeysTable.uuid, uuid))
      .for("update");
    if (!target) return null;
    let ownerIsAdmin = false;
    if (target.user_id !== null) {
      const [owner] = await tx
        .select({ role: usersTable.role })
        .from(usersTable)
        .where(eq(usersTable.id, target.user_id));
      ownerIsAdmin = owner?.role === "admin";
    }
    return { ...target, owner_is_admin: ownerIsAdmin };
  }

  /**
   * One key as the lifecycle rules read it (lib/api-key-lifecycle-rules),
   * without a lock: for the removal impact read, and for the first read of a
   * re-activation, which learns which owner and endpoint rows to lock before
   * it locks the key (the lock order in ./admin-plane-locks puts user and
   * endpoint rows before key rows). Never the key's hash. Null when no key
   * has that uuid.
   */
  async readLifecycleTarget(
    uuid: string,
    executor?: DbExecutor,
  ): Promise<LifecycleKeyRow | null> {
    const [row] = await (executor ?? db)
      .select(LIFECYCLE_COLUMNS)
      .from(apiKeysTable)
      .where(eq(apiKeysTable.uuid, uuid));
    return row ?? null;
  }

  /** The same row, locked FOR UPDATE in the caller's transaction. */
  async lockLifecycleTarget(
    tx: DbTransaction,
    uuid: string,
  ): Promise<LifecycleKeyRow | null> {
    const [row] = await tx
      .select(LIFECYCLE_COLUMNS)
      .from(apiKeysTable)
      .where(eq(apiKeysTable.uuid, uuid))
      .for("update");
    return row ?? null;
  }

  /**
   * Re-activate one DATA-plane key (`apiKeys.reactivate`), inside the caller's
   * transaction, judged by lib/api-key-lifecycle-rules against rows locked
   * here in the documented order: the owner's user row FOR SHARE and the
   * endpoint row FOR SHARE (as the agent mint takes them, so a concurrent
   * disable of the owner or change of the endpoint's restriction is ordered
   * against this write), then the key row FOR UPDATE. The owner and endpoint
   * of a key have no setter, so the first, unlocked read names the right rows;
   * a locked row that names others is refused as a retryable conflict.
   *
   * Throws ApiKeyLifecycleRefusal for each rule. `unchanged` (the key is
   * already active) writes nothing, so the caller records no event for it.
   */
  async reactivateDataPlaneKey(
    tx: DbTransaction,
    uuid: string,
  ): Promise<
    | { status: "not_found" }
    | { status: "unchanged" | "reactivated"; key: LifecycleKeyRow }
  > {
    const first = await this.readLifecycleTarget(uuid, tx);
    if (!first) return { status: "not_found" };
    // Judged before any lock is taken, so an admin-plane target never holds
    // its owner's row; judged again on the locked row below.
    assertLifecycleTarget(first, "reactivate");

    const owner = first.user_id
      ? ((
          await tx
            .select({
              id: usersTable.id,
              role: usersTable.role,
              disabled: usersTable.disabled,
            })
            .from(usersTable)
            .where(eq(usersTable.id, first.user_id))
            .for("share")
        )[0] ?? null)
      : null;
    const endpoint = first.endpoint_uuid
      ? ((
          await tx
            .select({
              uuid: endpointsTable.uuid,
              user_id: endpointsTable.user_id,
              restricted: endpointsTable.restricted,
            })
            .from(endpointsTable)
            .where(eq(endpointsTable.uuid, first.endpoint_uuid))
            .for("share")
        )[0] ?? null)
      : null;

    const key = await this.lockLifecycleTarget(tx, uuid);
    if (!key) return { status: "not_found" };
    if (
      key.user_id !== first.user_id ||
      key.endpoint_uuid !== first.endpoint_uuid
    ) {
      throw new ApiKeyLifecycleRefusal("key_changed");
    }
    assertLifecycleTarget(key, "reactivate");
    if (key.is_active) return { status: "unchanged", key };

    // The agent mint's rules 3 and 4 (lib/api-key-mint-rules), re-run on the
    // locked rows with the mint's own predicates.
    if (!owner || owner.disabled !== false) {
      throw new ApiKeyLifecycleRefusal("owner_ineligible");
    }
    try {
      if (key.endpoint_uuid !== null) {
        if (!endpoint)
          throw new ApiKeyLifecycleRefusal("endpoint_not_eligible");
        const ownerIsMappedMember =
          endpoint.user_id === null && endpoint.restricted
            ? await accessGroupsRepository.hasEndpointGrant(
                owner.id,
                endpoint.uuid,
                tx,
              )
            : false;
        assertEndpointEligible(endpoint, ownerIsMappedMember);
      } else {
        assertGatewayWideOwnerAllowed(owner);
      }
    } catch (error) {
      if (error instanceof ApiKeyMintRefusal) {
        throw new ApiKeyLifecycleRefusal(
          error.rule === "gateway_wide_admin_owner"
            ? "gateway_wide_admin_owner"
            : "endpoint_not_eligible",
        );
      }
      throw error;
    }
    // Rule 5: the key's own policy is already narrow, and the kill switch is
    // off. Re-activation never changes the policy.
    assertReactivationPolicy(key);

    const [updated] = await tx
      .update(apiKeysTable)
      .set({ is_active: true })
      .where(eq(apiKeysTable.uuid, uuid))
      .returning(LIFECYCLE_COLUMNS);
    if (!updated) return { status: "not_found" };
    return { status: "reactivated", key: updated };
  }

  /**
   * Rename one DATA-plane key (`apiKeys.rename`), inside the caller's
   * transaction, with the key row locked FOR UPDATE. The name must be of the
   * mint's shape and unused by any other key of the same owner, inactive keys
   * included; for a public key (no owner) it is judged against the other
   * public keys. The per-owner unique constraint backs the check against a
   * concurrent rename to the same name; it does not cover public keys (a NULL
   * owner is distinct to it), so for those this check is the only one.
   * `unchanged` writes nothing.
   */
  async renameDataPlaneKey(
    tx: DbTransaction,
    uuid: string,
    name: string,
  ): Promise<
    | { status: "not_found" }
    | {
        status: "unchanged" | "renamed";
        before: LifecycleKeyRow;
        after: LifecycleKeyRow;
      }
  > {
    // Read once without a lock to learn the owner whose name lock to take (a
    // key's owner has no setter), refusing an admin-plane target or a bad name
    // before any lock is held; judged again on the locked row below.
    const first = await this.readLifecycleTarget(uuid, tx);
    if (!first) return { status: "not_found" };
    assertLifecycleTarget(first, "rename");
    assertRenameName(name);
    await lockApiKeyName(tx, first.user_id, name);
    const before = await this.lockLifecycleTarget(tx, uuid);
    if (!before) return { status: "not_found" };
    if (before.user_id !== first.user_id) {
      throw new ApiKeyLifecycleRefusal("key_changed");
    }
    assertLifecycleTarget(before, "rename");
    if (name === before.name) {
      return { status: "unchanged", before, after: before };
    }
    const [sameName] = await tx
      .select({ uuid: apiKeysTable.uuid })
      .from(apiKeysTable)
      .where(
        and(
          before.user_id === null
            ? isNull(apiKeysTable.user_id)
            : eq(apiKeysTable.user_id, before.user_id),
          eq(apiKeysTable.name, name),
          ne(apiKeysTable.uuid, before.uuid),
        ),
      )
      .limit(1);
    if (sameName) throw new ApiKeyLifecycleRefusal("name_taken");
    // No data-plane key may take an admin-plane key's name, whoever owns
    // either: a person containing the operator or CI key looks for it by name.
    const [adminPlaneName] = await tx
      .select({ uuid: apiKeysTable.uuid })
      .from(apiKeysTable)
      .where(
        and(eq(apiKeysTable.admin_plane, true), eq(apiKeysTable.name, name)),
      )
      .limit(1);
    if (adminPlaneName) throw new ApiKeyLifecycleRefusal("name_admin_plane");
    let after: LifecycleKeyRow | undefined;
    try {
      [after] = await tx
        .update(apiKeysTable)
        .set({ name })
        .where(eq(apiKeysTable.uuid, uuid))
        .returning(LIFECYCLE_COLUMNS);
    } catch (error) {
      const failure = postgresFailure(error);
      if (
        failure.code === "23505" &&
        failure.constraint === NAME_PER_USER_CONSTRAINT
      ) {
        throw new ApiKeyLifecycleRefusal("name_taken");
      }
      throw error;
    }
    if (!after) return { status: "not_found" };
    return { status: "renamed", before, after };
  }

  /**
   * Remove one key (`apiKeys.remove`), leaf-only, inside the caller's
   * transaction: the key row locked FOR UPDATE, then refused unless it is an
   * inactive DATA-plane key whose current name and state fingerprint the
   * caller confirmed (lib/api-key-lifecycle-rules). No table references a key
   * row, so the delete cascades to nothing. Returns the row as it was.
   */
  async removeDataPlaneKey(
    tx: DbTransaction,
    uuid: string,
    confirmName: string,
    fingerprint: string,
  ): Promise<
    { status: "not_found" } | { status: "removed"; key: LifecycleKeyRow }
  > {
    const key = await this.lockLifecycleTarget(tx, uuid);
    if (!key) return { status: "not_found" };
    const blocker = removalBlocker(key);
    if (blocker) throw new ApiKeyLifecycleRefusal(blocker);
    assertRemovalConfirmed(key, confirmName, fingerprint);
    const [deleted] = await tx
      .delete(apiKeysTable)
      .where(eq(apiKeysTable.uuid, uuid))
      .returning({ uuid: apiKeysTable.uuid });
    if (!deleted) return { status: "not_found" };
    return { status: "removed", key };
  }

  /**
   * Deactivate one key (the containment write), inside the caller's
   * transaction. Reads the row FOR UPDATE and only then writes, so two
   * concurrent deactivations make one transition and the second sees the key
   * already inactive. Writes `is_active` and nothing else: no rename, no
   * re-activation, no delete, and the scope and policy columns are untouched.
   *
   * `unchanged` carries no write, so the caller records no event for it.
   */
  async deactivate(
    tx: DbTransaction,
    uuid: string,
  ): Promise<
    | { status: "not_found" }
    | {
        status: "unchanged" | "deactivated";
        key: { uuid: string; name: string; last4: string; is_active: boolean };
      }
  > {
    const [current] = await tx
      .select({
        uuid: apiKeysTable.uuid,
        name: apiKeysTable.name,
        last4: apiKeysTable.last4,
        is_active: apiKeysTable.is_active,
      })
      .from(apiKeysTable)
      .where(eq(apiKeysTable.uuid, uuid))
      .for("update");
    if (!current) return { status: "not_found" };
    if (!current.is_active) return { status: "unchanged", key: current };
    const [updated] = await tx
      .update(apiKeysTable)
      .set({ is_active: false })
      .where(eq(apiKeysTable.uuid, uuid))
      .returning({
        uuid: apiKeysTable.uuid,
        name: apiKeysTable.name,
        last4: apiKeysTable.last4,
        is_active: apiKeysTable.is_active,
      });
    if (!updated) return { status: "not_found" };
    return { status: "deactivated", key: updated };
  }
}
