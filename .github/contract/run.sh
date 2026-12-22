#!/usr/bin/env bash
# Start an image on a throwaway database and run the contract test against it
# (apps/backend/src/contract/front-door.contract.test.ts).
#
#   bash .github/contract/run.sh <image>
#
# Needs docker, curl, openssl and `pnpm install`. It starts two containers,
# ${CONTRACT_NAME:-contract}-pg and -gw, and removes both when it ends.
# CONTRACT_SCOPES picks the passes to run (default "full:12008 api:12009").
set -euo pipefail

IMAGE="${1:?usage: run.sh <image>}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
NAME="${CONTRACT_NAME:-contract}"
PG="$NAME-pg"
GW="$NAME-gw"
# The first pass is the public port. The second is the backend's own port, which
# is what a caller reaches once nothing sits in front of it.
read -r -a SCOPES <<<"${CONTRACT_SCOPES:-full:12008 api:12009}"

WORK="$(mktemp -d)"
STARTED=()
cleanup() {
  [ "${#STARTED[@]}" -eq 0 ] || docker rm -f -v "${STARTED[@]}" >/dev/null 2>&1 || true
  rm -rf "${WORK:?}"
}
trap cleanup EXIT

database_password="$(openssl rand -hex 16)"
email=contract-admin@example.test
password="$(openssl rand -hex 20)"
origin=https://gateway.example.test

umask 077
cat >"$WORK/pg.env" <<EOF
POSTGRES_USER=contract
POSTGRES_PASSWORD=$database_password
POSTGRES_DB=contract
EOF
cat >"$WORK/gw.env" <<EOF
POSTGRES_HOST=127.0.0.1
POSTGRES_PORT=5432
POSTGRES_USER=contract
DATABASE_URL=postgresql://contract:$database_password@127.0.0.1:5432/contract
APP_URL=$origin
NEXT_PUBLIC_APP_URL=$origin
BETTER_AUTH_SECRET=$(openssl rand -hex 32)
ALLOW_UNAUTHENTICATED_ENDPOINTS=true
BOOTSTRAP_ENABLE=true
BOOTSTRAP_USER_EMAIL=$email
BOOTSTRAP_USER_PASSWORD=$password
METAMCP_ADMIN_EMAIL=$email
BOOTSTRAP_NAMESPACES=[{"name":"contract","is_public":true}]
BOOTSTRAP_ENDPOINTS=[{"name":"open","namespace":"contract","enable_auth":false,"enable_auth_oauth":false,"is_public":true},{"name":"keyed","namespace":"contract","enable_auth":true,"enable_auth_oauth":true,"is_public":true}]
EOF

# The gateway shares the database's network, so no Docker network is created and
# both ports are published through the first container.
docker run -d --name "$PG" --env-file "$WORK/pg.env" \
  -p 127.0.0.1::12008 -p 127.0.0.1::12009 postgres:16-alpine >/dev/null
STARTED+=("$PG")
docker run -d --name "$GW" --network "container:$PG" --env-file "$WORK/gw.env" \
  "$IMAGE" >/dev/null
STARTED+=("$GW")

url_of() {
  local mapped
  mapped="$(docker port "$PG" "$1/tcp" | head -n 1)"
  echo "http://127.0.0.1:${mapped##*:}"
}

ready=0
health="$(url_of 12008)/health"
for _ in $(seq 1 120); do
  if curl -fsS --max-time 2 -o /dev/null "$health" 2>/dev/null; then
    ready=1
    break
  fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  echo "The gateway did not answer /health within 120 s." >&2
  docker logs --tail 100 "$GW" >&2
  exit 1
fi

status=0
for pass in "${SCOPES[@]}"; do
  scope="${pass%%:*}"
  port="${pass##*:}"
  echo "== contract: scope $scope on port $port"
  CONTRACT_BASE_URL="$(url_of "$port")" \
    CONTRACT_SCOPE="$scope" \
    CONTRACT_APP_ORIGIN="$origin" \
    CONTRACT_EMAIL="$email" \
    CONTRACT_PASSWORD="$password" \
    CONTRACT_OPEN_ENDPOINT=open \
    CONTRACT_KEYED_ENDPOINT=keyed \
    CONTRACT_REQUIRE_ALL=1 \
    pnpm -C "$ROOT/apps/backend" exec vitest run src/contract || status=1
done
[ "$status" -eq 0 ] || docker logs --tail 200 "$GW" >&2
exit "$status"
