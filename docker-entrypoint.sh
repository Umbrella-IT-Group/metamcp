#!/bin/sh

set -e

echo "Starting MetaMCP services..."

# Install the trap before waiting for Postgres. Docker sends TERM to this
# shell until the gateway takes its place, and a shell that is process 1 ignores
# it without one.
trap 'exit 0' TERM INT

# Function to wait for postgres
wait_for_postgres() {
    echo "Waiting for PostgreSQL to be ready..."
    until pg_isready -h "$POSTGRES_HOST" -p "$POSTGRES_PORT" -U "$POSTGRES_USER"; do
        echo "PostgreSQL is not ready - sleeping 2 seconds"
        sleep 2 &
        wait $!
    done
    echo "PostgreSQL is ready!"
}

# Function to run migrations
run_migrations() {
    echo "Running database migrations..."
    cd /app/apps/backend
    
    # Check if migrations need to be run
    if [ -d "drizzle" ] && [ "$(ls -A drizzle/*.sql 2>/dev/null)" ]; then
        echo "Found migration files, running migrations..."
        # Reads DATABASE_URL and prints why when it fails (src/db/migrate.ts).
        if node dist/migrate.js; then
            echo "Migrations completed successfully!"
        else
            echo "❌ Migration failed! Exiting..."
            exit 1
        fi
    else
        echo "No migrations found or directory empty"
    fi
    
    cd /app
}

# Umbrella fork: converge the optional NOSUPERUSER runtime role.
#
# Runs AFTER migrations and BEFORE the gateway starts, and that order
# is the whole design. Migrations are DDL and need the owner/superuser
# credential in DATABASE_URL; the running gateway does not, and holding it is
# what lets a compromised gateway rewrite its own audit trail (superusers
# bypass GRANTs and can disable or drop a trigger). Granting after the
# migration also means a table a migration created seconds ago is already in
# `ALL TABLES IN SCHEMA public` when the grants run.
#
# Unset METAMCP_RUNTIME_DB_PASSWORD = the split is off and this is a no-op, so
# an existing deployment behaves exactly as before on upgrade. A FAILURE here
# is fatal on purpose: the alternative is booting with the superuser credential
# while the operator believes the split is on.
ensure_runtime_role() {
    # Blank means UNSET, the same rule `db/runtime-connection.ts` applies. A
    # whitespace-only value has to skip the step rather than enter it: the app
    # will treat it as unset and keep DATABASE_URL, so converging a role here
    # would grant privileges nothing uses, and letting the script refuse it
    # would kill the container over a value the app is perfectly happy to
    # ignore. Both sides agree that blank is off.
    case "${METAMCP_RUNTIME_DB_PASSWORD:-}" in
        *[![:space:]]*) ;;
        *) return 0 ;;
    esac

    if [ ! -x /app/scripts/ensure-runtime-role.sh ]; then
        echo "❌ METAMCP_RUNTIME_DB_PASSWORD is set but /app/scripts/ensure-runtime-role.sh is missing! Exiting..."
        exit 1
    fi

    if /app/scripts/ensure-runtime-role.sh; then
        echo "✅ Runtime database role ready"
    else
        echo "❌ Failed to converge the runtime database role! Exiting..."
        exit 1
    fi
}

# Umbrella fork: white-label branding aliases.
#
# The web app reads branding from the NEXT_PUBLIC_-prefixed names, kept from
# the framework that used to serve it so that no install has to change a
# setting. Operators should not have to care, so accept the short BRANDING_*
# names too and promote them here. Doing it in the entrypoint (rather than in
# docker-compose.yml) means it works for `docker run -e`, Kubernetes, and
# compose alike. Any NON-EMPTY NEXT_PUBLIC_ value wins; an explicitly-empty one
# is treated as unset and the alias still promotes, matching resolveBrandText's
# empty-means-unset rule. Unset aliases are a no-op.
for _brand_key in PRODUCT_NAME ORG_NAME LOGO_PATH DESCRIPTION; do
    _public_var="NEXT_PUBLIC_BRANDING_${_brand_key}"
    _alias_var="BRANDING_${_brand_key}"
    _public_val=$(eval "printf '%s' \"\${${_public_var}:-}\"")
    _alias_val=$(eval "printf '%s' \"\${${_alias_var}:-}\"")
    if [ -z "$_public_val" ] && [ -n "$_alias_val" ]; then
        export "$_public_var=$_alias_val"
        echo "Branding: promoted ${_alias_var} -> ${_public_var}"
    fi
done
unset _brand_key _public_var _alias_var _public_val _alias_val

# Set default values for postgres connection if not provided
POSTGRES_HOST=${POSTGRES_HOST:-postgres}
POSTGRES_PORT=${POSTGRES_PORT:-5432}
POSTGRES_USER=${POSTGRES_USER:-postgres}

# Wait for PostgreSQL
wait_for_postgres

# Run migrations
run_migrations

# Converge the runtime role (no-op unless the split is configured)
ensure_runtime_role

# The gateway takes this shell's place, so it receives the stop signal itself
# and its exit is the container's. The preloaded script covers a stop sent
# before the gateway has its own handler.
echo "Starting the gateway on port 12008..."
cd /app/apps/backend
exec node --import /app/scripts/stop-during-start.mjs dist/index.js
