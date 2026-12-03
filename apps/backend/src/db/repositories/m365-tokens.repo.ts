/**
 * Persistence layer for the M365 delegated-token broker
 * (`m365_user_tokens`). One row per enrolled gateway user; the
 * refresh token is stored as an AES-256-GCM envelope produced by
 * `lib/m365/crypto.ts` — this repository never sees plaintext tokens.
 *
 * The mint service's rotate-and-persist path calls `rotateRefreshToken`
 * immediately after a successful refresh grant to preserve the newest issued
 * token. Entra does not revoke the old token merely because it was redeemed
 * (see the protocol note in `lib/m365/mint-service.ts`). Callers serialize
 * per-user via the mint service's
 * single-flight lock, which is in-process only: the deployment runs exactly
 * one gateway process per database (see the single-flight note in
 * `lib/m365/mint-service.ts`; more than one replica reopens a documented
 * advisory-lock follow-up). Within that process every write that follows a
 * read is a compare-and-swap on the ciphertext that was read, so an
 * enrollment, a disconnect, a revoke or a boot rewrap that lands while a mint
 * is in flight wins instead of being overwritten.
 */
import { and, eq } from "drizzle-orm";

import { db } from "../index";
import { m365UserTokensTable, usersTable } from "../schema";
import type { DbExecutor } from "./db-executor";
import { lockOAuthUser } from "./oauth-user-lock";
import { usersRepository } from "./users.repo";

export interface M365UserTokenRow {
  uuid: string;
  user_id: string;
  entra_oid: string;
  tenant_id: string;
  entra_upn: string | null;
  rt_ciphertext: string;
  kek_id: string;
  scopes_granted: string;
  status: string;
  created_at: Date;
  rotated_at: Date | null;
  last_used_at: Date | null;
}

export interface UpsertM365EnrollmentInput {
  user_id: string;
  entra_oid: string;
  tenant_id: string;
  entra_upn?: string;
  rt_ciphertext: string;
  kek_id: string;
  scopes_granted: string;
}

/**
 * What `enrollUnderLocks` found when it read the stored grant: the row (or
 * `undefined` for a user who never enrolled), or the failure of the read. A
 * failed read is not an absent row, and the caller decides what a failure
 * means for it.
 */
export type StoredGrantRead =
  | { failed: false; row: M365UserTokenRow | undefined }
  | { failed: true; error: unknown };

/**
 * The outcome of an enrollment write. `refused`: the session that began the
 * enrollment no longer exists, or the account is disabled or deleted, as
 * judged under the locks. `stopped`: the caller's `build` declined to write.
 */
export type EnrollmentOutcome =
  | { status: "enrolled"; row: M365UserTokenRow }
  | { status: "refused" }
  | { status: "stopped" };

export class M365TokensRepository {
  async findByUserId(
    userId: string,
    executor: DbExecutor = db,
  ): Promise<M365UserTokenRow | undefined> {
    const [row] = await executor
      .select()
      .from(m365UserTokensTable)
      .where(eq(m365UserTokensTable.user_id, userId))
      .limit(1);
    return row as M365UserTokenRow | undefined;
  }

  /**
   * Enrollment (and re-enrollment) both land here: a fresh interactive
   * auth-code exchange replaces whatever grant state existed before and
   * resets `status` to active.
   */
  async upsertEnrollment(
    input: UpsertM365EnrollmentInput,
    executor: DbExecutor = db,
  ): Promise<M365UserTokenRow> {
    const [row] = await executor
      .insert(m365UserTokensTable)
      .values({
        user_id: input.user_id,
        entra_oid: input.entra_oid,
        tenant_id: input.tenant_id,
        entra_upn: input.entra_upn ?? null,
        rt_ciphertext: input.rt_ciphertext,
        kek_id: input.kek_id,
        scopes_granted: input.scopes_granted,
        status: "active",
        rotated_at: new Date(),
      })
      .onConflictDoUpdate({
        target: m365UserTokensTable.user_id,
        set: {
          entra_oid: input.entra_oid,
          tenant_id: input.tenant_id,
          entra_upn: input.entra_upn ?? null,
          rt_ciphertext: input.rt_ciphertext,
          kek_id: input.kek_id,
          scopes_granted: input.scopes_granted,
          status: "active",
          rotated_at: new Date(),
        },
      })
      .returning();
    return row as M365UserTokenRow;
  }

  /**
   * Write an enrollment only while the enrolling session is still live and the
   * account is still enabled, judged under the locks a revoke, a disable and a
   * delete take, in the order those take them.
   *
   * One transaction, in the established lock order
   * (db/repositories/admin-plane-locks): the user's OAuth credential lock
   * (position 4a, the one `users.revokeAccess` takes before it touches any
   * row), then the account row FOR SHARE (4b), then this table's row through
   * the read and the write. FOR SHARE is enough: the enrollment only needs the
   * row not to change or vanish under it, and a disable or delete (which lock
   * the row FOR UPDATE) waits for this transaction, or has already committed
   * and is seen here. A revoke waits on the credential lock instead, so it
   * lands before this transaction (and the session check below finds no
   * session) or after it (and resets the grant this wrote).
   *
   * WHY THE SESSION IS CHECKED HERE. The callback resolves the session before
   * the code exchange, which is a network round trip of unbounded length. A
   * revoke that commits during it deletes the session rows, and a fresh sign-in
   * afterwards makes a NEW session, so the check is of the exact session id the
   * enrollment began under, not of "some live session for the user".
   *
   * The remote exchange is NOT inside this transaction: the caller finishes it
   * first and only then calls this, so no lock is held across the network.
   *
   * `build` receives the stored grant as read inside the transaction, through a
   * savepoint (a failed read must not abort the transaction the write needs),
   * and returns what to write, or `null` to write nothing.
   */
  async enrollUnderLocks(
    userId: string,
    sessionId: string,
    build: (stored: StoredGrantRead) => UpsertM365EnrollmentInput | null,
  ): Promise<EnrollmentOutcome> {
    return await db.transaction(async (tx) => {
      await lockOAuthUser(tx, userId);

      const [account] = await tx
        .select({ disabled: usersTable.disabled })
        .from(usersTable)
        .where(eq(usersTable.id, userId))
        .for("share");
      // A missing row is refused too (a deleted account), as `isDisabled` does.
      if (!account || account.disabled) return { status: "refused" };
      if (!(await usersRepository.hasLiveSession(sessionId, userId, tx))) {
        return { status: "refused" };
      }

      let stored: StoredGrantRead;
      try {
        stored = {
          failed: false,
          row: await tx.transaction((savepoint) =>
            this.findByUserId(userId, savepoint),
          ),
        };
      } catch (error) {
        stored = { failed: true, error };
      }

      const input = build(stored);
      if (!input) return { status: "stopped" };
      return {
        status: "enrolled",
        row: await this.upsertEnrollment(input, tx),
      };
    });
  }

  /**
   * Compare-and-swap rotate-and-persist after a successful refresh grant.
   *
   * The write applies only while the row still holds the ciphertext the mint
   * READ (`expectedCiphertext`) and is still `active`, in ONE statement. The
   * ciphertext is both the generation of the grant and the version of its
   * rotation: a re-enrollment, a disconnect-and-reconnect, another writer's
   * rotation or a rewrap all change it, so a mint that was in flight across any
   * of them can no longer overwrite the newer state. Postgres re-evaluates the
   * WHERE clause against the committed row when a concurrent update commits
   * (Read Committed), so two rotations built from one read cannot both apply.
   *
   * `status` is deliberately NOT in the SET. A rotation used to write
   * `status = 'active'`, which silently reactivated a row an operator, or
   * `usersRepository.revokeAccess`, had set to `reauth_required` while the mint
   * was in flight. The `status = 'active'` predicate makes that revoke win
   * instead, and only `upsertEnrollment` (an interactive sign-in) reactivates.
   *
   * Returns false when nothing matched. That is a DEFINITE answer, not an
   * error: the caller reconciles against a fresh read rather than retrying.
   */
  async rotateRefreshToken(
    userId: string,
    rtCiphertext: string,
    kekId: string,
    expectedCiphertext: string,
  ): Promise<boolean> {
    const rows = await db
      .update(m365UserTokensTable)
      .set({
        rt_ciphertext: rtCiphertext,
        kek_id: kekId,
        rotated_at: new Date(),
        last_used_at: new Date(),
      })
      .where(
        and(
          eq(m365UserTokensTable.user_id, userId),
          eq(m365UserTokensTable.rt_ciphertext, expectedCiphertext),
          eq(m365UserTokensTable.status, "active"),
        ),
      )
      .returning({ uuid: m365UserTokensTable.uuid });
    return rows.length > 0;
  }

  /**
   * Mark a grant as needing interactive re-auth (refresh rejected), but only
   * while the row still holds the ciphertext whose redemption was rejected. A
   * rejection that arrives after a re-enrollment concerns the OLD grant and
   * must not mark the fresh one.
   */
  async markReauthRequired(
    userId: string,
    expectedCiphertext: string,
  ): Promise<void> {
    await db
      .update(m365UserTokensTable)
      .set({ status: "reauth_required" })
      .where(
        and(
          eq(m365UserTokensTable.user_id, userId),
          eq(m365UserTokensTable.rt_ciphertext, expectedCiphertext),
        ),
      );
  }

  /**
   * Every row's owner and envelope, in any status, for the boot converge. Two
   * columns only: nothing else about a row is needed to rewrap it.
   */
  async listEnvelopes(): Promise<{ user_id: string; rt_ciphertext: string }[]> {
    return await db
      .select({
        user_id: m365UserTokensTable.user_id,
        rt_ciphertext: m365UserTokensTable.rt_ciphertext,
      })
      .from(m365UserTokensTable);
  }

  /**
   * Replace a row's envelope with a re-sealed copy of the SAME refresh token,
   * only while it still holds `expectedCiphertext`. Touches neither `status`,
   * `rotated_at` nor `last_used_at`: a rewrap is not a rotation, and the row's
   * lifecycle (including a `reauth_required` mark) is not this method's to
   * change. False means the row moved on; the converge counts it and leaves it.
   */
  async replaceCiphertextIfUnchanged(
    userId: string,
    expectedCiphertext: string,
    nextCiphertext: string,
    kekId: string,
  ): Promise<boolean> {
    const rows = await db
      .update(m365UserTokensTable)
      .set({ rt_ciphertext: nextCiphertext, kek_id: kekId })
      .where(
        and(
          eq(m365UserTokensTable.user_id, userId),
          eq(m365UserTokensTable.rt_ciphertext, expectedCiphertext),
        ),
      )
      .returning({ uuid: m365UserTokensTable.uuid });
    return rows.length > 0;
  }

  async touchLastUsed(userId: string): Promise<void> {
    await db
      .update(m365UserTokensTable)
      .set({ last_used_at: new Date() })
      .where(eq(m365UserTokensTable.user_id, userId));
  }

  /** `/m365/disconnect` — the user-side revocation surface. */
  async deleteByUserId(userId: string): Promise<boolean> {
    const rows = await db
      .delete(m365UserTokensTable)
      .where(eq(m365UserTokensTable.user_id, userId))
      .returning({ uuid: m365UserTokensTable.uuid });
    return rows.length > 0;
  }
}

export const m365TokensRepository = new M365TokensRepository();
