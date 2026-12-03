/**
 * Once-per-credential gate for the "expired access token presented" audit rows
 * written by GET /oauth/userinfo and POST /oauth/introspect.
 *
 * WHY IT EXISTS. Those two branches used to delete the token row they had just
 * read, which is what bounded their audit rows: a replay of the same string
 * found nothing and wrote nothing. They no longer delete (the refresh token in
 * the same row must keep working, and `cleanupExpired` does the reaping), so a
 * client that keeps presenting one aged-out access token would write one
 * permanent `audit_log` row per request (the table has no prune path). This
 * gate restores the old bound: the first sighting of a credential writes its
 * row, later sightings in the same process write none.
 *
 * The disabled-account refusal on POST /oauth/introspect destroys nothing either
 * and uses the same gate under its own action key.
 *
 * Per process and in memory on purpose: a restart lets a still-presented token
 * write one more row, which is cheap and keeps this free of a new table. The
 * set is cleared when it fills, the same bounded-memory trade the sibling
 * throttles in `lib/origin-policy` make, so a stream of distinct real expired
 * tokens cannot grow it without bound.
 */

const MAX_KEYS = 10_000;

const seen = new Set<string>();

/**
 * True the first time `(action, tokenSha256)` is seen by this process.
 * A missing fingerprint (unhashable input) always passes: losing the event
 * would be worse than writing one extra row.
 */
export function firstExpiredTokenSighting(
  action: string,
  tokenSha256: string | null,
): boolean {
  if (!tokenSha256) return true;
  const key = `${action}:${tokenSha256}`;
  if (seen.has(key)) return false;
  if (seen.size >= MAX_KEYS) seen.clear();
  seen.add(key);
  return true;
}

/** Test-only: forget every sighting. */
export function resetExpiredTokenGateForTesting(): void {
  seen.clear();
}
