# Build recipe for Anthropic's OSS Scanner (https://github.com/anthropics/oss-scanner).
#
# The scanner builds this file with the repository root as the build context,
# then runs its audit with NO network, so everything a test or an auditing
# agent could need is fetched here: the pinned Node and pnpm, every workspace
# dependency including dev dependencies, the built output, and a local
# PostgreSQL with the schema already migrated.
#
# This is not the production image (see ../Dockerfile for that). It keeps the
# whole source tree, dev dependencies, tests and tooling, because the point is
# to study and exercise the code, not to run it.
#
# A different file from ../Dockerfile on purpose, and with its own
# Dockerfile.dockerignore beside it: the repository's root .dockerignore drops
# *.md, docs, *.test.ts and the root Dockerfile, which would leave the test
# suites with nothing to run and several tests with nothing to read.

# Node is pinned to the exact image the production Dockerfile uses (same tag
# and digest), so a finding reproduces on the runtime the gateway ships on.
# supply-chain-pinning.test.ts keeps the production pin and CI in step but does
# not compare this line, and Dependabot only watches the root Dockerfile, so
# when the production pin moves, move this line to the same value by hand.
FROM node:24.22.3-trixie-slim@sha256:4d00acb4bcc42c454c4eb801526f7ad7f772ea3bd4fd168c5cc2e384abcbb9d4

ENV DEBIAN_FRONTEND=noninteractive \
    CI=1 \
    NEXT_TELEMETRY_DISABLED=1 \
    TURBO_TELEMETRY_DISABLED=1

# postgresql is the server the integration suites and a running gateway need.
# python3 is needed by a frontend unit test that checks generated TOML with
# Python's tomllib. git, curl and openssl are for the auditing agent (the
# scanner adds its own analysis tools on top of this image).
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git openssl python3 postgresql postgresql-client \
    && rm -rf /var/lib/apt/lists/*

# Exactly the root package.json `packageManager` version. A different pnpm
# would try to download that version at every invocation, which fails without
# a network.
RUN npm install -g pnpm@9.0.0

# A throwaway local database, reachable only on loopback, with trust
# authentication and no password, the same shape CI uses for its Postgres
# service. It holds no data and no secret. It is left stopped; the auditing
# agent starts it with `pg_ctlcluster "$(ls /usr/lib/postgresql)" main start`.
# The migrations and integration suites below run against it, then it is reset
# to an empty, migrated database.
RUN set -eu; \
    ver="$(ls /usr/lib/postgresql)"; \
    printf '%s\n' \
      'local all all trust' \
      'host all all 127.0.0.1/32 trust' \
      'host all all ::1/128 trust' \
      > "/etc/postgresql/$ver/main/pg_hba.conf"; \
    pg_ctlcluster "$ver" main start; \
    pg_isready -h 127.0.0.1; \
    psql -h 127.0.0.1 -U postgres -c 'CREATE ROLE itest LOGIN SUPERUSER'; \
    createdb -h 127.0.0.1 -U postgres -O itest metamcp_test; \
    pg_ctlcluster "$ver" main stop

# scanner contract: the checkout lives inside the image, at /src
COPY . /src
WORKDIR /src

RUN pnpm install --frozen-lockfile

# The repo's own build: turbo builds @repo/zod-types and @repo/trpc, then the
# backend (tsup, ESM, unminified, with source maps) and the frontend (Next.js).
# The workspace packages must be built before the tests: the apps import them
# through their gitignored dist/.
RUN pnpm build

# The unit suites, as CI runs them: no database, so the Postgres-backed cases
# skip themselves. A failing test must not fail the build, so each run is
# followed by a warning instead.
RUN (pnpm -C apps/backend test || echo "WARNING: backend unit tests reported failures"); \
    (pnpm -C apps/frontend test || echo "WARNING: frontend unit tests reported failures")

# Migrate the local database with the real migrator, then run the
# Postgres-backed integration suites CI runs in its `postgres-integration`
# job. Migrating must succeed (an image without a usable schema is no use to
# an auditor); the integration run may fail without failing the build. Last,
# the database is dropped and migrated again so the image ships a clean schema
# with none of the suites' rows in it.
RUN set -eu; \
    ver="$(ls /usr/lib/postgresql)"; \
    url="postgresql://itest@127.0.0.1:5432/metamcp_test"; \
    pg_ctlcluster "$ver" main start; \
    pg_isready -h 127.0.0.1; \
    export DATABASE_URL="$url" TEST_DATABASE_URL="$url"; \
    pnpm -C apps/backend exec tsx src/db/migrate.ts; \
    (pnpm -C apps/backend test:integration || echo "WARNING: backend integration tests reported failures"); \
    dropdb -h 127.0.0.1 -U postgres metamcp_test; \
    createdb -h 127.0.0.1 -U postgres -O itest metamcp_test; \
    pnpm -C apps/backend exec tsx src/db/migrate.ts; \
    pg_ctlcluster "$ver" main stop

# Map stack traces in the unminified backend bundle back to the TypeScript source.
ENV NODE_OPTIONS=--enable-source-maps
