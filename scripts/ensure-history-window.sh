#!/bin/sh
#
# Converge the history immutability window (migration 0049) from
# HISTORY_IMMUTABILITY_DAYS.
#
# Runs as the OWNER connection (DATABASE_URL, same one drizzle-kit migrate
# uses), after migrations and BEFORE ensure-runtime-role.sh, on EVERY container
# start. Always writes, including the default: unsetting the variable returns
# the window to 30 instead of leaving the last value behind. The NOSUPERUSER
# runtime role is granted SELECT only on the table, so the gateway cannot move
# the window itself.
#
# Parsing mirrors `lib/history-immutability.ts`: an integer from 1 to 36500,
# anything else warns and means 30. A psql failure is fatal (non-zero exit) so a
# container never boots believing in a window the database does not hold.

set -eu

DEFAULT_DAYS=30
MAX_DAYS=36500

if [ -z "${DATABASE_URL:-}" ]; then
    echo "ensure-history-window: DATABASE_URL is not set" >&2
    exit 1
fi

raw=$(printf '%s' "${HISTORY_IMMUTABILITY_DAYS:-}" | tr -d '[:space:]')
days=$DEFAULT_DAYS
if [ -n "$raw" ]; then
    case "$raw" in
        *[!0-9]*) ok=0 ;;
        *) ok=1 ;;
    esac
    # ${#raw} <= 5 keeps the arithmetic comparison inside shell integers.
    if [ "$ok" = 1 ] && [ "${#raw}" -le 5 ] && [ "$raw" -ge 1 ] && [ "$raw" -le "$MAX_DAYS" ]; then
        days=$((raw + 0))
    else
        echo "ensure-history-window: HISTORY_IMMUTABILITY_DAYS=\"${HISTORY_IMMUTABILITY_DAYS}\" is not an integer from 1 to ${MAX_DAYS}; using ${DEFAULT_DAYS}" >&2
    fi
fi

psql "$DATABASE_URL" --no-psqlrc --quiet -v ON_ERROR_STOP=1 -v days="$days" <<'SQL'
INSERT INTO history_immutability (singleton, days) VALUES (true, :days)
ON CONFLICT (singleton) DO UPDATE SET days = EXCLUDED.days, updated_at = now();
SQL

echo "ensure-history-window: immutability window is ${days} days."
