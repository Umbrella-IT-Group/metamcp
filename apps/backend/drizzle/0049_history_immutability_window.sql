-- Make the 30-day immutability window of `gateway_events` (0031) and
-- `tool_call_audit` (0032) configurable, WITHOUT letting the process that
-- prunes move the window it prunes against.
--
-- Until now the window was the literal `interval '30 days'` inside both DELETE
-- trigger functions, so an operator who wanted a shorter history (the tables are
-- high-volume) had no setting that could work: the TS retention knobs clamp to
-- the window and the trigger refuses anything inside it.
--
-- WHERE THE VALUE LIVES. A single-row table, `history_immutability`, owned by
-- the migration owner. It is deliberately not a GUC (`SET`/`ALTER DATABASE`
-- settings are writable by whoever holds the role) and not an env var read by
-- the application (the app is the party being constrained). Both triggers read
-- it through `history_immutability_days()`.
--
-- WHO WRITES IT. `scripts/ensure-history-window.sh`, run by the container
-- entrypoint after migrations as the OWNER connection (DATABASE_URL), from
-- HISTORY_IMMUTABILITY_DAYS. `scripts/ensure-runtime-role.sh` then revokes
-- INSERT/UPDATE/DELETE/TRUNCATE on this table from the NOSUPERUSER runtime
-- role, so with the role split on the gateway can neither lower the window nor
-- delete the row. The runtime role cannot replace the functions or triggers
-- either: it owns neither. With a SINGLE role (the stock compose stack, where
-- the app is the bootstrap superuser) the window is only as strong as that
-- role, exactly like the triggers themselves; see README.
--
-- ABSENT ROW => 30. This migration inserts nothing, so a deployment that never
-- sets HISTORY_IMMUTABILITY_DAYS behaves exactly as before, including one that
-- runs migrations without the entrypoint script.
--
-- The error text keeps the "immutable for N days" shape, with N the effective
-- window. Idempotent per fork convention. Journal "when" exceeds every earlier
-- entry (see UMBRELLA_FORK.md's migration-ordering note).
CREATE TABLE IF NOT EXISTS "history_immutability" (
	"singleton" boolean PRIMARY KEY DEFAULT true NOT NULL CHECK ("singleton"),
	"days" integer NOT NULL CHECK ("days" >= 1),
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE OR REPLACE FUNCTION history_immutability_days() RETURNS integer AS $$
  SELECT COALESCE((SELECT days FROM public.history_immutability WHERE singleton), 30);
$$ LANGUAGE sql STABLE;
--> statement-breakpoint
CREATE OR REPLACE FUNCTION gateway_events_block_recent_delete() RETURNS trigger AS $$
DECLARE
  v_days integer := history_immutability_days();
BEGIN
  IF OLD.occurred_at >= now() - make_interval(days => v_days) THEN
    RAISE EXCEPTION 'gateway_events rows are immutable for % days; this row is not yet prunable', v_days;
  END IF;
  RETURN OLD;
END; $$ LANGUAGE plpgsql;
--> statement-breakpoint
CREATE OR REPLACE FUNCTION tool_call_audit_block_recent_delete() RETURNS trigger AS $$
DECLARE
  v_days integer := history_immutability_days();
BEGIN
  IF OLD.called_at >= now() - make_interval(days => v_days) THEN
    RAISE EXCEPTION 'tool_call_audit rows are immutable for % days; this row is not yet prunable', v_days;
  END IF;
  RETURN OLD;
END; $$ LANGUAGE plpgsql;
