#!/usr/bin/env bash
# Start an image on a throwaway database and drive its pages in headless Chrome
# (pages.mjs).
#
#   bash .github/browser/run.sh <image>
#
# Needs docker, curl, openssl, Node 24 and Chrome (CHROME_BIN, default
# google-chrome). It starts two containers, ${BROWSER_NAME:-browser}-pg and -gw,
# and removes both when it ends.
set -euo pipefail

IMAGE="${1:?usage: run.sh <image>}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
NAME="${BROWSER_NAME:-browser}"
PG="$NAME-pg"
GW="$NAME-gw"

WORK="$(mktemp -d)"
STARTED=()
cleanup() {
  [ "${#STARTED[@]}" -eq 0 ] || docker rm -f -v "${STARTED[@]}" >/dev/null 2>&1 || true
  rm -rf "${WORK:?}"
}
trap cleanup EXIT

database_password="$(openssl rand -hex 16)"
email=browser-admin@example.test
password="$(openssl rand -hex 20)"

umask 077
cat >"$WORK/pg.env" <<ENV
POSTGRES_USER=contract
POSTGRES_PASSWORD=$database_password
POSTGRES_DB=contract
ENV

# The gateway shares the database's network, so no Docker network is created.
# Its port is published first: APP_URL has to name it.
docker run -d --name "$PG" --env-file "$WORK/pg.env" \
  -p 127.0.0.1::12008 postgres:16-alpine >/dev/null
STARTED+=("$PG")
mapped="$(docker port "$PG" 12008/tcp | head -n 1)"
url="http://localhost:${mapped##*:}"

cat >"$WORK/gw.env" <<ENV
POSTGRES_HOST=127.0.0.1
POSTGRES_PORT=5432
POSTGRES_USER=contract
DATABASE_URL=postgresql://contract:$database_password@127.0.0.1:5432/contract
APP_URL=$url
NEXT_PUBLIC_APP_URL=$url
BETTER_AUTH_SECRET=$(openssl rand -hex 32)
BOOTSTRAP_ENABLE=true
BOOTSTRAP_USER_EMAIL=$email
BOOTSTRAP_USER_PASSWORD=$password
METAMCP_ADMIN_EMAIL=$email
ALLOW_UNAUTHENTICATED_ENDPOINTS=true
MCP_PROXY_URL_ALLOWED_HOSTS=localhost
BOOTSTRAP_NAMESPACES=[{"name":"contract","is_public":true}]
BOOTSTRAP_ENDPOINTS=[{"name":"open","namespace":"contract","enable_auth":false,"enable_auth_oauth":false,"is_public":true},{"name":"keyed","namespace":"contract","enable_auth":true,"enable_auth_oauth":true,"is_public":true}]
ENV
docker run -d --name "$GW" --network "container:$PG" --env-file "$WORK/gw.env" \
  "$IMAGE" >/dev/null
STARTED+=("$GW")

ready=0
for _ in $(seq 1 120); do
  if curl -fsS --max-time 2 -o /dev/null "$url/health" 2>/dev/null; then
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
APP_URL="$url" EMAIL="$email" PASSWORD="$password" PG="$PG" \
  node "$HERE/pages.mjs" || status=1
[ "$status" -eq 0 ] || docker logs --tail 100 "$GW" >&2
exit "$status"
