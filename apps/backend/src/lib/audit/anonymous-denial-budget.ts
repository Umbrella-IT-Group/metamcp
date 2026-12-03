import {
  ORIGIN_KEY_SEPARATOR,
  type OriginReportDecision,
  VolumeLimiter,
} from "../origin-policy";

/**
 * A budget for the audit rows written about callers the gateway could not
 * identify.
 *
 * `audit_log` refuses UPDATE and DELETE and has no prune path, so every row is
 * permanent. A refusal of a caller with no resolved actor (no credential, a
 * credential that matched nothing, the 429 written for those, an anonymous
 * registration refusal, an authorize attempt for a client that is not yet
 * approved) is written for every request, so the number of rows follows
 * request volume. This module puts a fixed bound on it.
 *
 * WHAT IS BOUNDED. Only rows whose actor is anonymous. A refusal tied to a
 * resolved API key or user is written every time, as before: that actor is the
 * thing an investigation follows, and each of those rows names a credential.
 * The HTTP answer is never affected, only whether a row is written.
 *
 * HOW. Two limits, both from origin-policy's limiter (`VolumeLimiter`) but
 * with state of their own, so a flood of anonymous refusals cannot spend the
 * origin guard's budget and the reverse:
 *   1. Per-key collapse: one row per (surface, client address, target, reason)
 *      per minute. The target is the endpoint uuid or a fixed route and the
 *      reason is a fixed string, so a caller rotating the credential it
 *      presents (or the path, query or body it sends) still lands on one key.
 *   2. An hourly ceiling per surface, so many distinct keys (many addresses)
 *      are bounded too. Surfaces are separate buckets so a flood against the
 *      MCP route cannot silence the registration or authorize rows.
 * The next row written for a key carries `suppressed_since_last`, and the next
 * row written for a surface carries `dropped_by_ceiling`, so the aggregate
 * stays complete even though each refusal is not written. The first drop in an
 * hour also writes one WARN line to stdout.
 *
 * SIZING. The ceiling is generous for real traffic and small for a flood. A
 * well-behaved MCP client produces one no-credential 401 per endpoint it
 * connects to (that 401 is the OAuth discovery handshake), and the collapse
 * already merges its retries within a minute. A deployment of this size
 * writes a few dozen such rows a day. 500 an hour on the MCP surface covers a
 * Monday-morning burst of, say, 80 clients opening six endpoints each, while
 * capping a flood at 12,000 rows a day on that surface. The other two
 * surfaces see a few rows a day at most and get 60 an hour each.
 *
 * Per-process and in memory, like the origin guard's limiter: it resets on
 * restart, and a flood of distinct keys clears the key map at 1,000 entries
 * (the hourly ceiling still holds). A deliberate bounded-memory trade.
 */
export type AnonymousDenialSurface =
  | "mcp_auth"
  | "oauth_register"
  | "oauth_authorize";

export const ANONYMOUS_DENIAL_CEILING_PER_WINDOW: Readonly<
  Record<AnonymousDenialSurface, number>
> = Object.freeze({
  mcp_auth: 500,
  oauth_register: 60,
  oauth_authorize: 60,
});

const limiters: Record<AnonymousDenialSurface, VolumeLimiter> = {
  mcp_auth: new VolumeLimiter(
    ANONYMOUS_DENIAL_CEILING_PER_WINDOW.mcp_auth,
    "anonymous MCP denial rows",
    "audit-budget",
  ),
  oauth_register: new VolumeLimiter(
    ANONYMOUS_DENIAL_CEILING_PER_WINDOW.oauth_register,
    "anonymous registration denial rows",
    "audit-budget",
  ),
  oauth_authorize: new VolumeLimiter(
    ANONYMOUS_DENIAL_CEILING_PER_WINDOW.oauth_authorize,
    "anonymous authorize denial rows",
    "audit-budget",
  ),
};

export interface AnonymousDenialKeyParts {
  surface: AnonymousDenialSurface;
  /** The resolved client address (CF-Connecting-IP), null when unknown. */
  clientAddress: string | null | undefined;
  /** The endpoint uuid, or a fixed route string. Never caller-controlled text. */
  target: string | null | undefined;
  /** A fixed reason string. */
  reason: string;
}

/**
 * Should this anonymous refusal be written to `audit_log`, and with what
 * counts? A decision that says `report: false` has already counted the
 * refusal; the caller just skips its emit.
 */
export function decideAnonymousDenialRow(
  parts: AnonymousDenialKeyParts,
  now: number = Date.now(),
): OriginReportDecision {
  const key = [
    parts.surface,
    parts.clientAddress ?? "(unknown)",
    parts.target ?? "(none)",
    parts.reason,
  ].join(ORIGIN_KEY_SEPARATOR);
  return limiters[parts.surface].decide(key, parts.surface, now);
}

/** Test seam: forget every key and every hourly count. */
export function __resetAnonymousDenialBudgetForTesting(): void {
  for (const limiter of Object.values(limiters)) limiter.reset();
}
