import logger from "@/utils/logger";

/**
 * The immutability window shared by `gateway_events` (migration 0031) and
 * `tool_call_audit` (migration 0032), and the floor both retention knobs clamp
 * to.
 *
 * ONE VALUE FOR BOTH TABLES, deliberately. Both tables carry the same
 * requirement ("history that cannot be rewritten or quietly trimmed for N days")
 * and the same trigger shape, so a per-table knob would only add a way for the
 * two to disagree.
 *
 * The DB is the enforcer, not this module. Migration 0049 moved the window out
 * of the trigger bodies into the single-row `history_immutability` table, which
 * `scripts/ensure-history-window.sh` converges from this same env var at every
 * container start, as the OWNER connection. The runtime role is granted SELECT
 * only, so the process that prunes cannot move the window it prunes against.
 * This module only parses the value the app should assume; a mismatch with the
 * database (script never ran) fails loudly as a refused DELETE, never as a
 * silent loss of rows.
 *
 * Absent or invalid => 30, the value the triggers had before 0049, so a
 * deployment that sets nothing behaves exactly as it always did.
 */

export const HISTORY_IMMUTABILITY_DEFAULT_DAYS = 30;

/** ~100 years. Keeps the value inside an int and out of typo territory. */
export const HISTORY_IMMUTABILITY_MAX_DAYS = 36500;

/**
 * Pure and exported for the same reason the retention resolvers are. The shape
 * check runs BEFORE parsing because `Number.parseInt` reads a leading integer
 * and discards the rest ("7abc" -> 7). `scripts/ensure-history-window.sh`
 * applies the identical rule; the two must agree or the app and the database
 * would hold different windows.
 */
export function resolveHistoryImmutabilityDays(
  raw: string | undefined,
): number {
  if (raw === undefined || raw.trim() === "") {
    return HISTORY_IMMUTABILITY_DEFAULT_DAYS;
  }

  const parsed = /^\d+$/.test(raw.trim())
    ? Number.parseInt(raw.trim(), 10)
    : Number.NaN;
  if (
    !Number.isFinite(parsed) ||
    parsed < 1 ||
    parsed > HISTORY_IMMUTABILITY_MAX_DAYS
  ) {
    logger.warn(
      `[history] HISTORY_IMMUTABILITY_DAYS="${raw}" is not an integer from 1 to ${HISTORY_IMMUTABILITY_MAX_DAYS}; using the ${HISTORY_IMMUTABILITY_DEFAULT_DAYS}-day default`,
    );
    return HISTORY_IMMUTABILITY_DEFAULT_DAYS;
  }

  return parsed;
}

/** Parsed once at module load so the WARN fires at boot, not on every sweep. */
export const HISTORY_IMMUTABILITY_DAYS = resolveHistoryImmutabilityDays(
  process.env.HISTORY_IMMUTABILITY_DAYS,
);

const warnedMismatches = new Set<string>();

/**
 * The retention a sweeper may ask the database for, given the window the
 * database ACTUALLY enforces (`history_immutability_days()`).
 *
 * The TS floor above comes from the env; the trigger's window comes from the
 * table the entrypoint writes at boot. They disagree when that write was
 * skipped or failed, or the env changed without a container recreate. A prune
 * newer than the enforced window spans the trigger boundary, raises, and rolls
 * the WHOLE statement back, so nothing is pruned, behind an error every five
 * minutes. Clamping up to the enforced window turns that into "keeps more than
 * asked, plus one WARN", the safe direction. Warns once per (label, window).
 */
export function clampRetentionToDbWindow(
  label: string,
  requestedDays: number,
  dbWindowDays: number,
): number {
  if (requestedDays >= dbWindowDays) return requestedDays;

  const key = `${label}:${dbWindowDays}`;
  if (!warnedMismatches.has(key)) {
    warnedMismatches.add(key);
    logger.warn(
      `[history] ${label} retention is ${requestedDays} days but the database enforces a ${dbWindowDays}-day immutability window (history_immutability); pruning at ${dbWindowDays} days instead. The container entrypoint writes HISTORY_IMMUTABILITY_DAYS (currently ${HISTORY_IMMUTABILITY_DAYS}) into the database at start; recreate the container, or check scripts/ensure-history-window.sh ran.`,
    );
  }
  return dbWindowDays;
}
