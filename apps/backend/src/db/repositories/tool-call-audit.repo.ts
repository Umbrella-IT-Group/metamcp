import { lt } from "drizzle-orm";

import type { ArgsShape } from "../../lib/metamcp/metamcp-middleware/audit-args-shape";
import { retentionWithinDbWindow } from "../history-window";
import { db } from "../index";
import { toolCallAuditTable } from "../schema";

export interface ToolCallAuditEntry {
  client_name?: string | null;
  namespace_uuid?: string | null;
  session_id?: string | null;
  server_name: string;
  tool_name: string;
  params_hash?: string | null;
  success: boolean;
  error_code?: string | null;
  latency_ms?: number | null;
  // Caller binding (migration 0030): the credential, account, address and
  // request behind the call, as opposed to `client_name`'s display label.
  // Every one is nullable — a path that resolved no identity must still be
  // able to write its row. See lib/metamcp/caller-context for the sources.
  api_key_uuid?: string | null;
  auth_method?: string | null;
  user_id?: string | null;
  acts_as_user_id?: string | null;
  caller_ip?: string | null;
  request_id?: string | null;
  // Migration 0039. NULL = not recorded. `args_shape` is key names plus
  // allowlisted selector values, never argument values; `error_detail` is the
  // tool's own failure code token. See audit-args-shape and audit-classify.
  args_shape?: ArgsShape | null;
  error_detail?: string | null;
  // Omitted, the column default (insert time) applies. Set only by a row the
  // auditing middleware wrote after waiting for a schema listing, to the time
  // the call settled (auditing.functional.ts, DEFERRED SHAPE).
  called_at?: Date;
}

/**
 * Persistence for the tool-call audit log. Writes come fire-and-forget from
 * the auditing middleware (which imports this module LAZILY to keep its own
 * module graph DB-free for unit tests — same doctrine as
 * `consumer-identity-resolver.ts`). Retention is enforced by `pruneOlderThan`,
 * called from the oauth cleanup interval.
 */
export class ToolCallAuditRepository {
  async record(entry: ToolCallAuditEntry): Promise<void> {
    await db.insert(toolCallAuditTable).values(entry);
  }

  /** Delete rows older than `days`. Returns nothing — best-effort pruning. */
  async pruneOlderThan(days: number): Promise<void> {
    const cutoff = new Date(Date.now() - days * 24 * 60 * 60 * 1000);
    await db
      .delete(toolCallAuditTable)
      .where(lt(toolCallAuditTable.called_at, cutoff));
  }

  /**
   * The pruner's entry point: `pruneOlderThan`, with `days` first raised to the
   * window the database enforces (see `retentionWithinDbWindow`).
   */
  async pruneRetention(days: number): Promise<void> {
    await this.pruneOlderThan(
      await retentionWithinDbWindow("tool_call_audit", days),
    );
  }
}

export const toolCallAuditRepository = new ToolCallAuditRepository();
