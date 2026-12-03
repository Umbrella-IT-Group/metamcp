-- Consumed consent requests: remember which signed consent request has already
-- minted an authorization code, so one request mints at most one code.
--
-- WHAT THIS ADDS. The consent screen's Approve button posts the signed
-- authorization request ("areq", routers/oauth/consent-token.ts) to
-- POST /oauth/authorize/decision, which inserts one authorization code under
-- the owner's credential lock. The request is valid for its whole lifetime, so
-- a record that it has been used is what makes one request produce one code,
-- whether it is submitted twice at once or again after the first code was
-- redeemed.
--
-- WHAT IS STORED. One row per approved request, written in the SAME
-- transaction as the code it produced, under the same user lock, so the two
-- exist together or not at all (a failed code insert rolls the marker back and
-- the request stays usable):
--
--   request_id   the `cid` inside the signed request, a random per-request id
--                the server generated. Primary key: the single-use gate is an
--                INSERT ... ON CONFLICT DO NOTHING on this key.
--   user_id      the signed-in user the request belongs to (also the lock key).
--   expires_at   the signed request's own expiry plus a short margin for clock
--                difference between the application and the database. The
--                marker is kept for the FULL signed-request lifetime, whether
--                or not the code was redeemed in the meantime: deleting it on
--                redemption would reopen the request. After that the signature
--                check refuses the request anyway and cleanupExpired reaps the
--                row.
--
-- WHY A SIDE TABLE rather than a column on oauth_authorization_codes. Redeeming
-- a code deletes its row (migration 0036's single-use gate), which would take
-- the marker with it. Same reasoning as 0037's rotated-token table and 0045's
-- spent-code table.
--
-- RETENTION. A row lives for about eleven minutes (request lifetime plus the
-- margin), so the table holds a handful of rows. The user foreign key
-- cascades, so deleting a user leaves no orphan. No user_id index: at this
-- size a cascade scan is cheap.
--
-- ADDITIVE. Nothing existing is altered. An image that predates this migration
-- ignores the table and does not reap it (a few rows accumulate, one per
-- approval, until `DELETE FROM oauth_consumed_consent_requests WHERE
-- expires_at < now()`), so rolling the application back needs no schema change.
--
-- No GRANT: new tables inherit the runtime role's default privileges, as
-- 0037's and 0045's did.
--
-- Idempotent (IF NOT EXISTS on every CREATE) per fork convention. Journal
-- "when" (1788566400000) exceeds 0047's (1788480000000): drizzle only applies
-- entries whose "when" is above the max already applied, so an entry with a
-- stale "when" is SILENTLY skipped (see UMBRELLA_FORK.md's migration-ordering
-- note). apps/backend/src/db/migrations-journal.test.ts guards the journal.
CREATE TABLE IF NOT EXISTS "oauth_consumed_consent_requests" (
  "request_id" text PRIMARY KEY NOT NULL,
  "user_id" text NOT NULL REFERENCES "users" ("id") ON DELETE CASCADE,
  "expires_at" timestamp with time zone NOT NULL,
  "created_at" timestamp with time zone NOT NULL DEFAULT now()
);
--> statement-breakpoint
-- The reaper sweeps on expiry.
CREATE INDEX IF NOT EXISTS "oauth_consumed_consent_requests_expires_at_idx"
  ON "oauth_consumed_consent_requests" ("expires_at");
