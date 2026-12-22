#!/bin/sh

set -e

echo "Starting MetaMCP services..."

# Install the trap before waiting for Postgres. Docker sends TERM to this
# shell even when neither server has started and there are no PIDs to clean up.
BACKEND_PID=
FRONTEND_PID=
cleanup() {
    echo "Shutting down services..."
    # One at a time, the backend first: the web server passes clients through
    # to it, so it keeps answering until the backend has gone.
    for pid in "$BACKEND_PID" "$FRONTEND_PID"; do
        [ -n "$pid" ] || continue
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    echo "Services stopped"
}
trap 'cleanup; exit 0' TERM INT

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
        # The config is drizzle.config.ts, compiled when the image was built
        # (the Dockerfile says why). It reads DATABASE_URL from the environment.
        if node_modules/.bin/drizzle-kit migrate --config=dist/drizzle.config.cjs; then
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
# Runs AFTER migrations and BEFORE either server process starts, and that order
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
# The frontend reads branding through next-runtime-env, which only republishes
# NEXT_PUBLIC_-prefixed vars to the browser — and the sidebar brand is a client
# component, so the canonical names must carry that prefix. Operators should
# not have to care, so accept the short BRANDING_* names too and promote them
# here. Doing it in the entrypoint (rather than in docker-compose.yml) means it
# works for `docker run -e`, Kubernetes, and compose alike, and it happens
# before either server process starts — so the server render and the client
# hydration can never resolve different brands. Any NON-EMPTY NEXT_PUBLIC_
# value wins; an explicitly-empty one is treated as unset and the alias still
# promotes, matching resolveBrandText's empty-means-unset rule. Unset aliases
# are a no-op.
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

# Start backend in the background
echo "Starting backend server..."
cd /app/apps/backend
PORT=12009 node dist/index.js &
BACKEND_PID=$!

# Wait a moment for backend to start
sleep 3 &
wait $!

# Check if backend is still running
if ! kill -0 $BACKEND_PID 2>/dev/null; then
    echo "❌ Backend server died! Exiting..."
    exit 1
fi
echo "✅ Backend server started successfully (PID: $BACKEND_PID)"

# Start frontend
echo "Starting frontend server..."
cd /app/apps/frontend
# server.js is Next's standalone server: the built pages plus only the packages
# they load, with the settings of next.config.js compiled in.
#
# HOSTNAME is the address it listens on. Docker sets that variable to the
# container's id, which would leave 127.0.0.1, and with it the health check,
# without an answer.
#
# NEXT_MANUAL_SIG_HANDLE lets the stop signal end the web server at once.
# Next's own handler first waits for every open request, and a client's stream
# passed through to the backend stays open after the backend has exited, so
# the stop would run until Docker killed the container.
#
# KEEP_ALIVE_TIMEOUT keeps idle connections longer than a proxy in front reuses
# them (see apps/backend/src/lib/idle-connections.ts).
export KEEP_ALIVE_TIMEOUT=120000
PORT=12008 HOSTNAME=0.0.0.0 NEXT_MANUAL_SIG_HANDLE=true node server.js &
FRONTEND_PID=$!

# Wait a moment for frontend to start
sleep 3 &
wait $!

# Check if frontend is still running
if ! kill -0 $FRONTEND_PID 2>/dev/null; then
    echo "❌ Frontend server died! Exiting..."
    cleanup
    exit 1
fi
echo "✅ Frontend server started successfully (PID: $FRONTEND_PID)"

echo "Services started successfully!"
echo "Backend running on port 12009"
echo "Frontend running on port 12008"

# Supervise both processes and leave as soon as either one is gone.
#
# This replaces a pair of `wait`s, backend first, which only ever noticed the
# backend: a frontend that died first left the container "running" on a live
# backend for as long as nothing else looked, and the reverse order hid the
# other process's exit entirely. Either process ending outside a shutdown is a
# failed container, so the other one is stopped and the script exits non-zero,
# which is what lets the restart policy and the operator's alerting see it. A
# backend that hits a fatal startup error exits non-zero (apps/backend/src/
# index.ts) and lands here.
#
# `sleep & wait $!` rather than a bare `sleep 1`: a trapped TERM/INT is only
# run once the foreground command finishes, so a bare sleep would delay the
# graceful shutdown by up to a second, while `wait` is interrupted at once.
# `kill -0` is reliable here because dash reaps its finished children, so a
# dead process reads as gone rather than as a zombie.
while :; do
    if ! kill -0 $BACKEND_PID 2>/dev/null; then
        echo "❌ Backend server exited! Stopping the container..."
        cleanup
        exit 1
    fi
    if ! kill -0 $FRONTEND_PID 2>/dev/null; then
        echo "❌ Frontend server exited! Stopping the container..."
        cleanup
        exit 1
    fi
    sleep 1 &
    wait $! || true
done
