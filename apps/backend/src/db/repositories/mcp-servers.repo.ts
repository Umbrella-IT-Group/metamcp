import {
  DatabaseMcpServer,
  McpServerCreateInput,
  McpServerUpdateInput,
} from "@repo/zod-types";
import {
  and,
  desc,
  eq,
  isNotNull,
  isNull,
  like,
  not,
  or,
  sql,
} from "drizzle-orm";
import { DatabaseError } from "pg";

import { ClientSafeError } from "@/lib/client-safe-error";
import { describeDbError } from "@/lib/db-error-summary";
import {
  BEARER_ENVELOPE_PREFIX,
  BearerTokenKekMissingError,
  encryptServerBearerToken,
} from "@/lib/metamcp/server-bearer-crypto";
import logger from "@/utils/logger";

import { db } from "../index";
import { mcpServersTable } from "../schema";
import { lockMcpServerName } from "./admin-plane-locks";
import type { DbExecutor, DbTransaction } from "./db-executor";
import { ServerNameTakenError } from "./mcp-server-name-rule";
import {
  planServerUpdate,
  ServerCredentialRetentionError,
} from "./mcp-server-update-plan";
import { oauthSessionsRepository } from "./oauth-sessions.repo";
import {
  OwnershipRefusal,
  refuseServerPrivateInPublicNamespace,
  ServerNotOwnedError,
} from "./ownership-invariant";

// What a server row is read as: every column but the ones schema.ts marks as no
// longer read.
const serverColumns = () => ({
  uuid: mcpServersTable.uuid,
  name: mcpServersTable.name,
  description: mcpServersTable.description,
  type: mcpServersTable.type,
  url: mcpServersTable.url,
  created_at: mcpServersTable.created_at,
  bearerToken: mcpServersTable.bearerToken,
  headers: mcpServersTable.headers,
  user_id: mcpServersTable.user_id,
});

// Encrypt a bearer token at the CREATE boundary. A
// non-empty value is stored as an `enc:v1:` envelope; empty/undefined is left
// as-is (a credential-less server carries no bearer). This
// is the single write choke for both the endpoint auto-mint and the admin
// create paths, so neither caller changes. Throws (fail-closed) when no KEK is
// configured, see encryptServerBearerToken.
function withEncryptedBearerToken<T extends { bearerToken?: string | null }>(
  input: T,
): T {
  if (input.bearerToken) {
    return {
      ...input,
      bearerToken: encryptServerBearerToken(input.bearerToken),
    };
  }
  return input;
}

// A missing token KEK is an operator configuration error, not bad input and
// not a database failure, so it passes through to the caller with its own fixed
// message (naming the variable and how to make a key) instead of becoming
// "Please check your input and try again" (issue #288). Logged here, once, with
// that fixed message, because describeDbError reduces any non-database error to
// its class name. The message carries no token and no key. Fail-closed is
// unchanged: nothing was written when this is thrown.
function rethrowKekMissing(error: unknown, operation: string): void {
  if (error instanceof BearerTokenKekMissingError) {
    logger.error(`Refused to ${operation} an MCP server: ${error.message}`);
    throw error;
  }
}

// Helper function to handle PostgreSQL errors
function handleDatabaseError(
  error: unknown,
  operation: string,
  serverName?: string,
): never {
  logger.error(`Database error in ${operation}:`, describeDbError(error));

  // Extract the actual PostgreSQL error from Drizzle's error structure
  let pgError: DatabaseError | undefined;

  if (
    error instanceof Error &&
    "cause" in error &&
    error.cause instanceof DatabaseError
  ) {
    // Drizzle wraps the PostgreSQL error in the cause property
    pgError = error.cause;
  } else if (error instanceof DatabaseError) {
    // Direct PostgreSQL error
    pgError = error;
  }

  if (pgError) {
    // Handle unique constraint violation for server name
    if (
      pgError.code === "23505" &&
      pgError.constraint === "mcp_servers_name_user_unique_idx"
    ) {
      // An owner-scoped bulk import can commit after the advisory-locked
      // preflight saw no holder. The unique index is the final authority in
      // that race, and must produce the same coded refusal and denied audit
      // row as the preflight, without naming a server or owner.
      throw new ServerNameTakenError();
    }

    // Handle regex constraint violation for server name
    if (
      pgError.code === "23514" &&
      pgError.constraint === "mcp_servers_name_regex_check"
    ) {
      throw new ClientSafeError(
        `Server name "${serverName}" is invalid. Server names must only contain letters, numbers, underscores, and hyphens.`,
      );
    }
  }

  // For any other database errors, throw a generic user-friendly message
  throw new ClientSafeError(
    `Failed to ${operation} MCP server. Please check your input and try again.`,
  );
}

/**
 * Refuse a name that another server already holds in the owner scope the write
 * leaves. A NULL owner is one scope (IS NOT DISTINCT FROM), which the
 * database's unique rule on (name, owner) does not enforce. Called under the
 * name's lock (`lockMcpServerName`), so a writer queued behind another of the
 * same name judges the rows the first committed. Only a write that puts a
 * server under a name or owner scope it was not under is judged, so the server
 * being written never collides with itself.
 */
async function refuseTakenName(
  tx: DbTransaction,
  next: { name: string; owner: string | null },
): Promise<void> {
  const [holder] = await tx
    .select({ uuid: mcpServersTable.uuid })
    .from(mcpServersTable)
    .where(
      and(
        eq(mcpServersTable.name, next.name),
        sql`${mcpServersTable.user_id} IS NOT DISTINCT FROM ${next.owner}::text`,
      ),
    )
    .limit(1);
  if (holder) throw new ServerNameTakenError();
}

/** A server's name as stored right now, read without a lock. */
async function serverNameOf(
  tx: DbTransaction,
  uuid: string,
): Promise<string | undefined> {
  const [row] = await tx
    .select({ name: mcpServersTable.name })
    .from(mcpServersTable)
    .where(eq(mcpServersTable.uuid, uuid));
  return row?.name;
}

export class McpServersRepository {
  /**
   * Create a server. The name is judged under its lock against every server in
   * the owner scope (NULL is one scope) before the insert, and a name another
   * server holds there throws ServerNameTakenError and writes nothing.
   */
  async create(
    input: McpServerCreateInput,
    // The caller's transaction when it holds one (an admin-plane write records
    // its audit row in the same transaction). Omitted, the pool is used.
    executor?: DbExecutor,
  ): Promise<DatabaseMcpServer> {
    try {
      return await (executor ?? db).transaction(async (tx) => {
        await lockMcpServerName(tx, input.name);
        await refuseTakenName(tx, {
          name: input.name,
          owner: input.user_id ?? null,
        });
        const [createdServer] = await tx
          .insert(mcpServersTable)
          .values(withEncryptedBearerToken(input))
          .returning(serverColumns());

        return createdServer;
      });
    } catch (error: unknown) {
      if (error instanceof ServerNameTakenError) throw error;
      rethrowKekMissing(error, "create");
      handleDatabaseError(error, "create", input.name);
    }
  }

  async findAll(): Promise<DatabaseMcpServer[]> {
    return await db
      .select(serverColumns())
      .from(mcpServersTable)
      .orderBy(desc(mcpServersTable.created_at));
  }

  // Find servers accessible to a specific user (public + user's own servers)
  async findAllAccessibleToUser(userId: string): Promise<DatabaseMcpServer[]> {
    return await db
      .select(serverColumns())
      .from(mcpServersTable)
      .where(
        or(
          isNull(mcpServersTable.user_id), // Public servers
          eq(mcpServersTable.user_id, userId), // User's own servers
        ),
      )
      .orderBy(desc(mcpServersTable.created_at));
  }

  // Find only public servers (no user ownership)
  async findPublicServers(): Promise<DatabaseMcpServer[]> {
    return await db
      .select(serverColumns())
      .from(mcpServersTable)
      .where(isNull(mcpServersTable.user_id))
      .orderBy(desc(mcpServersTable.created_at));
  }

  // Find servers owned by a specific user
  async findByUserId(userId: string): Promise<DatabaseMcpServer[]> {
    return await db
      .select(serverColumns())
      .from(mcpServersTable)
      .where(eq(mcpServersTable.user_id, userId))
      .orderBy(desc(mcpServersTable.created_at));
  }

  async findByUuid(uuid: string): Promise<DatabaseMcpServer | undefined> {
    const [server] = await db
      .select(serverColumns())
      .from(mcpServersTable)
      .where(eq(mcpServersTable.uuid, uuid))
      .limit(1);

    return server;
  }

  async findByName(name: string): Promise<DatabaseMcpServer | undefined> {
    const [server] = await db
      .select(serverColumns())
      .from(mcpServersTable)
      .where(eq(mcpServersTable.name, name))
      .limit(1);

    return server;
  }

  // Find server by name within user scope (for uniqueness checks)
  async findByNameAndUserId(
    name: string,
    userId: string | null,
  ): Promise<DatabaseMcpServer | undefined> {
    const [server] = await db
      .select(serverColumns())
      .from(mcpServersTable)
      .where(
        and(
          eq(mcpServersTable.name, name),
          userId
            ? eq(mcpServersTable.user_id, userId)
            : isNull(mcpServersTable.user_id),
        ),
      )
      .limit(1);

    return server;
  }

  async deleteByUuid(uuid: string): Promise<DatabaseMcpServer | undefined> {
    const [deletedServer] = await db
      .delete(mcpServersTable)
      .where(eq(mcpServersTable.uuid, uuid))
      .returning(serverColumns());

    return deletedServer;
  }

  /**
   * Delete a server the caller owns, judged on the row this write locks.
   *
   * The row is locked FOR UPDATE and the owner rule is applied to it as it is
   * now, in the same transaction as the delete: a server that another writer
   * moved to a different owner since the caller's own read is refused
   * (ServerNotOwnedError), not deleted on the strength of the earlier read. A
   * public server (no owner) is the caller's to delete, as the tRPC layer has
   * always held it (the procedure is administrator-only). Returns the deleted
   * row, or undefined when there is none.
   */
  async deleteOwnedByUuid(
    uuid: string,
    callerUserId: string,
  ): Promise<DatabaseMcpServer | undefined> {
    return await db.transaction(async (tx) => {
      const [current] = await tx
        .select(serverColumns())
        .from(mcpServersTable)
        .where(eq(mcpServersTable.uuid, uuid))
        .for("update");
      if (!current) return undefined;
      if (current.user_id && current.user_id !== callerUserId) {
        throw new ServerNotOwnedError("delete");
      }
      const [deleted] = await tx
        .delete(mcpServersTable)
        .where(eq(mcpServersTable.uuid, uuid))
        .returning(serverColumns());
      return deleted;
    });
  }

  /**
   * Update a server, judged against the row as it is when the write happens.
   *
   * The current row is read under `FOR UPDATE` in the same transaction as the
   * write, so the URL comparison in planServerUpdate cannot be overtaken by a
   * concurrent update: a second editor whose form still shows the old URL is
   * judged against the URL the first one committed. A refusal throws
   * ServerCredentialRetentionError before anything is written, so the whole
   * row is unchanged; every other database error keeps its generic message.
   */
  async update(
    input: McpServerUpdateInput & { callerUserId?: string },
    executor?: DbExecutor,
  ): Promise<DatabaseMcpServer | undefined> {
    return (await this.updateReportingChange(input, executor))?.server;
  }

  /**
   * `update`, also reporting whether the write changed where the gateway
   * connects or what it presents there: the type, the URL, the stored bearer
   * (any replacement or clear) or the stored headers. Compared inside the
   * same transaction, against the locked row, so a concurrent update cannot
   * make the answer stale. The caller uses it to retire pooled connections
   * still built from the old values.
   *
   * `ownershipChanged` is reported the same way: the owner (`user_id`) the
   * locked row had immediately before this write, against the one written.
   * An owner read before the lock can be overtaken by an update queued ahead
   * of this one, so comparing with that read could miss a change. The caller
   * closes the row's Inspector sessions on it, since the owner decides who
   * may see the row.
   *
   * THE NAME RULE. The write takes the lock of the name it can put the row
   * under before the row's own lock, and when it would put the row under a
   * name or an owner scope it was not under, refuses (ServerNameTakenError,
   * nothing written) if another server holds that name in that scope. A write
   * that leaves both as they are (the sync's routine re-save) is never judged,
   * so a duplicate that already exists is not repaired and does not block the
   * re-save of either row. A write that names no new name but moves the row to
   * another owner is judged under the row's own name, read before the lock is
   * taken and checked again once the row is locked.
   *
   * THE OWNER RULES. `callerUserId`, when given, is judged against the owner
   * of the locked row (ServerNotOwnedError), so a row another writer handed to
   * someone else since the caller read it is refused. An owner the request
   * does not carry is left out of the SET, so it stays what the locked row
   * says. A write that gives the server an owner is refused (OwnershipRefusal)
   * while a public namespace mounts it (ownership-invariant).
   *
   * THE OAUTH SESSION. A type or URL change deletes the server's stored
   * upstream OAuth session in the same transaction: the tokens were granted
   * for the old destination and are not carried to a new one.
   */
  async updateReportingChange(
    input: McpServerUpdateInput & { callerUserId?: string },
    // The caller's transaction when it holds one; the inner transaction is then
    // a savepoint of it, and the row lock below is held until the outer
    // transaction ends.
    executor?: DbExecutor,
  ): Promise<
    | {
        server: DatabaseMcpServer;
        /**
         * The row as locked, before the write. Credentials included: it is for
         * the before-state of the audit row (lib/audit/before-state), which
         * records a credential field's change and never its value.
         */
        previous: DatabaseMcpServer;
        destinationOrCredentialChanged: boolean;
        ownershipChanged: boolean;
      }
    | undefined
  > {
    // `callerUserId` is who the write is made for, never a column: it is
    // taken out here so it cannot reach the SET.
    const { uuid, callerUserId, ...updateData } = input;

    try {
      return await (executor ?? db).transaction(async (tx) => {
        // The name this write can put the row under: the one it sets, or, for
        // a write that only moves the row to another owner, the one the row
        // has (read here to take its lock first, and checked once locked).
        const lockedName =
          input.name ??
          (input.user_id !== undefined
            ? await serverNameOf(tx, uuid)
            : undefined);
        if (lockedName !== undefined) await lockMcpServerName(tx, lockedName);
        const [current] = await tx
          .select(serverColumns())
          .from(mcpServersTable)
          .where(eq(mcpServersTable.uuid, uuid))
          .for("update");
        if (!current) return undefined;
        // The owner rule, on the row as locked: an owner another writer set
        // since the caller read the row is the owner judged here.
        if (
          callerUserId !== undefined &&
          current.user_id &&
          current.user_id !== callerUserId
        ) {
          throw new ServerNotOwnedError("update");
        }
        if (
          input.name === undefined &&
          lockedName !== undefined &&
          lockedName !== current.name
        ) {
          throw new ClientSafeError(
            "The server was renamed while this write waited",
          );
        }

        const planned = planServerUpdate(current, updateData);
        const nextName = input.name ?? current.name;
        // An owner the request does not carry stays the locked row's own: the
        // SET leaves the column out, so a read taken before the lock can never
        // write a stale owner back.
        const nextOwner =
          planned.user_id !== undefined ? planned.user_id : current.user_id;
        const ownerChanges = (nextOwner ?? null) !== (current.user_id ?? null);
        if (nextName !== current.name || ownerChanges) {
          await refuseTakenName(tx, {
            name: nextName,
            owner: nextOwner ?? null,
          });
        }
        // A server that a public namespace mounts stays public. The server
        // row is locked, so no mount of it can commit between this read and
        // the write below (see ownership-invariant).
        if (ownerChanges && nextOwner !== null) {
          await refuseServerPrivateInPublicNamespace(tx, uuid);
        }

        const [updatedServer] = await tx
          .update(mcpServersTable)
          .set(planned)
          .where(eq(mcpServersTable.uuid, uuid))
          .returning(serverColumns());
        if (!updatedServer) return undefined;

        // Stored upstream OAuth tokens belong to the destination they were
        // granted for. A new URL or type is a new destination, so the row goes
        // in this transaction, under the server row's lock: a rollback keeps
        // both, and no reader sees the new address with the old tokens.
        if (
          current.type !== updatedServer.type ||
          (current.url ?? null) !== (updatedServer.url ?? null)
        ) {
          await oauthSessionsRepository.deleteByMcpServerUuid(uuid, tx);
        }

        return {
          server: updatedServer,
          previous: current,
          destinationOrCredentialChanged:
            current.type !== updatedServer.type ||
            (current.url ?? null) !== (updatedServer.url ?? null) ||
            (current.bearerToken ?? null) !==
              (updatedServer.bearerToken ?? null) ||
            JSON.stringify(current.headers ?? {}) !==
              JSON.stringify(updatedServer.headers ?? {}),
          ownershipChanged:
            (current.user_id ?? null) !== (updatedServer.user_id ?? null),
        };
      });
    } catch (error: unknown) {
      if (
        error instanceof ServerCredentialRetentionError ||
        error instanceof ServerNameTakenError ||
        error instanceof ServerNotOwnedError ||
        error instanceof OwnershipRefusal
      ) {
        throw error;
      }
      rethrowKekMissing(error, "update");
      handleDatabaseError(error, "update", input.name);
    }
  }

  /**
   * Rename a server and/or change its description, and nothing else: the
   * write behind the metadata-only variant of `mcpServers.update`. The SET
   * holds only the fields given, so no connection field (type, URL, bearer
   * token, headers, owner) can change here and none is read from the request.
   *
   * The row is locked (FOR UPDATE) first and the owner rule is judged on the
   * locked row, in the same transaction as the write (a savepoint of the
   * caller's when it holds one): a server owned by someone else is refused,
   * judged against the owner as it is now, not as an earlier read saw it. The
   * previous row is returned (credentials included, for the audit row's
   * before-state, which records a credential field's change and never its
   * value); nothing in it reaches a reply.
   *
   * A rename takes the new name's lock before the row's and refuses
   * (ServerNameTakenError, nothing written) when another server holds that
   * name in the row's owner scope, as locked (a NULL owner is one scope). A
   * description-only write, or a rename to the name the row already has, is
   * never judged.
   */
  async updateMetadataReportingChange(
    input: { uuid: string; name?: string; description?: string },
    callerUserId: string,
    executor?: DbExecutor,
  ): Promise<
    | { kind: "not_found" }
    | { kind: "not_owner" }
    | {
        kind: "updated";
        server: DatabaseMcpServer;
        previous: DatabaseMcpServer;
      }
  > {
    try {
      return await (executor ?? db).transaction(async (tx) => {
        if (input.name !== undefined) await lockMcpServerName(tx, input.name);
        const [current] = await tx
          .select(serverColumns())
          .from(mcpServersTable)
          .where(eq(mcpServersTable.uuid, input.uuid))
          .for("update");
        if (!current) return { kind: "not_found" as const };
        if (current.user_id && current.user_id !== callerUserId) {
          return { kind: "not_owner" as const };
        }
        if (input.name !== undefined && input.name !== current.name) {
          await refuseTakenName(tx, {
            name: input.name,
            owner: current.user_id,
          });
        }

        const [server] = await tx
          .update(mcpServersTable)
          .set({
            ...(input.name !== undefined ? { name: input.name } : {}),
            ...(input.description !== undefined
              ? { description: input.description }
              : {}),
          })
          .where(eq(mcpServersTable.uuid, input.uuid))
          .returning(serverColumns());
        if (!server) return { kind: "not_found" as const };
        return { kind: "updated" as const, server, previous: current };
      });
    } catch (error: unknown) {
      if (error instanceof ServerNameTakenError) throw error;
      handleDatabaseError(error, "update", input.name);
    }
  }

  async bulkCreate(
    servers: McpServerCreateInput[],
  ): Promise<DatabaseMcpServer[]> {
    try {
      return await db
        .insert(mcpServersTable)
        .values(servers.map(withEncryptedBearerToken))
        .returning(serverColumns());
    } catch (error: unknown) {
      rethrowKekMissing(error, "bulk create");
      // For bulk operations, we don't have a specific server name to report
      // Extract the actual PostgreSQL error from Drizzle's error structure
      let pgError: DatabaseError | undefined;

      if (
        error instanceof Error &&
        "cause" in error &&
        error.cause instanceof DatabaseError
      ) {
        pgError = error.cause;
      } else if (error instanceof DatabaseError) {
        pgError = error;
      }

      if (pgError) {
        // Handle unique constraint violation for server name
        if (
          pgError.code === "23505" &&
          pgError.constraint === "mcp_servers_name_user_unique_idx"
        ) {
          throw new ClientSafeError(
            "One or more server names already exist. Server names must be unique within your scope.",
          );
        }

        // Handle regex constraint violation for server name
        if (
          pgError.code === "23514" &&
          pgError.constraint === "mcp_servers_name_regex_check"
        ) {
          throw new ClientSafeError(
            "One or more server names are invalid. Server names must only contain letters, numbers, underscores, and hyphens.",
          );
        }
      }

      logger.error("Database error in bulk create:", describeDbError(error));
      throw new ClientSafeError(
        "Failed to bulk create MCP servers. Please check your input and try again.",
      );
    }
  }

  // ===== Bearer-token converge =====

  // Rows whose bearer_token is present but NOT yet an `enc:v1:` envelope, i.e.
  // legacy plaintext the boot converge must encrypt once. Selects only the uuid
  // and the value, and only the rows that need work, so a converged database
  // (the normal steady state) reads nothing.
  async findServersWithPlaintextBearerToken(): Promise<
    { uuid: string; bearerToken: string }[]
  > {
    const rows = await db
      .select({
        uuid: mcpServersTable.uuid,
        bearerToken: mcpServersTable.bearerToken,
      })
      .from(mcpServersTable)
      .where(
        and(
          isNotNull(mcpServersTable.bearerToken),
          not(like(mcpServersTable.bearerToken, `${BEARER_ENVELOPE_PREFIX}%`)),
        ),
      );
    // bearerToken is non-null by the filter; narrow the type for the caller.
    return rows.filter(
      (r): r is { uuid: string; bearerToken: string } => r.bearerToken !== null,
    );
  }

  // Write an already-computed ciphertext for one row. Distinct from update():
  // update() ENCRYPTS its input, so it cannot be used to store a value that is
  // already an envelope without double-wrapping it. The converge computes the
  // envelope and persists it verbatim here.
  async writeBearerTokenCiphertext(
    uuid: string,
    ciphertext: string,
  ): Promise<void> {
    await db
      .update(mcpServersTable)
      .set({ bearerToken: ciphertext })
      .where(eq(mcpServersTable.uuid, uuid));
  }
}

export const mcpServersRepository = new McpServersRepository();
