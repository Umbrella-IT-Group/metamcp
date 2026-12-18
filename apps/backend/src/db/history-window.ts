import { sql } from "drizzle-orm";

import { clampRetentionToDbWindow } from "../lib/history-immutability";
import { db } from "./index";

/**
 * `requestedDays`, raised to the immutability window the database enforces.
 * See `clampRetentionToDbWindow` for why the sweepers must not trust the env
 * alone. Throws if the window cannot be read (migration 0049 not applied): a
 * sweep that cannot tell what the database will refuse should not guess.
 */
export async function retentionWithinDbWindow(
  label: string,
  requestedDays: number,
): Promise<number> {
  const { rows } = await db.execute<{ days: number }>(
    sql`SELECT history_immutability_days() AS days`,
  );
  return clampRetentionToDbWindow(label, requestedDays, Number(rows[0].days));
}
