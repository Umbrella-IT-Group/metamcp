# Build image: the official node image, digest-pinned so the build is
# reproducible and the base layer cannot shift under us between builds. The tag
# is kept for human context; the @sha256 index digest is what Docker resolves.
# Dependabot's docker ecosystem (see .github/dependabot.yml) bumps the tag and
# digest together as a reviewable PR. Do not install Node by piping a setup
# script into a shell instead: that runs whatever its URL serves that day.
#
# Only the `node` binary of this image reaches the published one (see the
# runner stage): npm, npx, corepack, yarn and pnpm stay in the build stages.
#
# Node 24, not 20: Node 20 reached end of life on 2026-04-30 and its last
# build (20.20.2) carries CVE-2026-111497 in the bundled Brotli decoder with
# no 20.x fix (#284). 24.22.3 is the newest 24.x security release; the fix
# landed in 24.22.1. When you change this pin, change every `node-version:`
# in .github/workflows to the same exact version and keep the base image in
# Dockerfile.dev and .devcontainer/Dockerfile on the same image reference, and
# apps/backend's @types/node on the same major:
# apps/backend/src/supply-chain-pinning.test.ts fails on any drift, and on a
# pin below the fixed build.
FROM node:24.22.3-trixie-slim@sha256:4d00acb4bcc42c454c4eb801526f7ad7f772ea3bd4fd168c5cc2e384abcbb9d4 AS base

# pnpm is pinned to exactly the root package.json `packageManager` version
# (supply-chain-pinning.test.ts keeps the two equal). A newer pnpm than that
# field makes pnpm fetch the version the field names on its own, on every
# build step, so the version actually used would depend on the network and not
# on this file. 9.0.0 predates that self-switch entirely. The same release runs
# the frozen lockfile in CI.
RUN npm install -g pnpm@9.0.0

# Install dependencies only when needed
FROM base AS deps
WORKDIR /app

ENV NEXT_TELEMETRY_DISABLED 1

# Copy root package files
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY turbo.json ./

# Copy package.json files from all workspaces
COPY apps/frontend/package.json ./apps/frontend/
COPY apps/backend/package.json ./apps/backend/
COPY packages/eslint-config/package.json ./packages/eslint-config/
COPY packages/trpc/package.json ./packages/trpc/
COPY packages/typescript-config/package.json ./packages/typescript-config/
COPY packages/zod-types/package.json ./packages/zod-types/

# Install dependencies
RUN pnpm install --frozen-lockfile

# Builder stage
FROM base AS builder
WORKDIR /app

# Copy node_modules from deps stage
COPY --from=deps /app/node_modules ./node_modules
COPY --from=deps /app/apps/frontend/node_modules ./apps/frontend/node_modules
COPY --from=deps /app/apps/backend/node_modules ./apps/backend/node_modules
COPY --from=deps /app/packages ./packages

# Copy source code
COPY . .

# Build all packages and apps
RUN pnpm build

# drizzle-kit applies the migrations at container start. Given a TypeScript
# config it needs esbuild's native binary, which the runner does not have, so
# it gets the same config as plain JavaScript.
RUN pnpm -C apps/backend exec tsup drizzle.config.ts --no-config --format cjs --out-dir dist

# The backend's production packages, installed from the lockfile into an empty
# tree: nothing from the builder's node_modules, which hold every build and
# test tool. apps/frontend is left out on purpose. The web server brings its
# own packages (Next's standalone output), and with that manifest here pnpm
# would install the whole frontend as well.
FROM base AS prod-deps
WORKDIR /app

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY apps/backend/package.json ./apps/backend/
COPY packages/trpc/package.json ./packages/trpc/
COPY packages/zod-types/package.json ./packages/zod-types/

# --no-optional: better-auth lists vitest, next and react as optional peers,
# and pnpm fills them in, with everything they need, because the workspace has
# them. They serve better-auth entry points the backend does not import. The
# other optional packages this skips are esbuild's native binaries (see above),
# pg-cloudflare (Cloudflare Workers only) and type declarations. typescript
# goes with them: package.json marks it optional for @trpc/server, which uses
# it for types alone.
#
# --ignore-scripts: without its native package, esbuild's install script
# downloads the binary itself, outside the lockfile. No package installed here
# needs an install script.
RUN pnpm install --prod --frozen-lockfile --no-optional --ignore-scripts

# Production runner stage: plain Debian, not the node image, because removing
# npm, corepack and yarn in a later layer would still ship them in an earlier
# one. Same Debian release as the node image above, which the copied binary is
# built for.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS runner
WORKDIR /app

# OCI image labels
LABEL org.opencontainers.image.source="https://github.com/metatool-ai/metamcp"
LABEL org.opencontainers.image.description="MetaMCP - aggregates MCP servers into a unified MetaMCP"
LABEL org.opencontainers.image.licenses="MIT"
LABEL org.opencontainers.image.title="MetaMCP"
LABEL org.opencontainers.image.vendor="metatool-ai"

# curl for the health check, postgresql-client for pg_isready and psql (both
# called at start), and the CA store curl and psql verify against.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl postgresql-client \
    && rm -rf /var/lib/apt/lists/*

COPY --from=base /usr/local/bin/node /usr/local/bin/node

# Create non-root user with proper home directory. The primary group is
# nogroup, as it has always been in this image, so files on an existing volume
# keep matching.
RUN groupadd --system --gid 1001 nodejs \
    && useradd --system --uid 1001 --gid nogroup --no-create-home \
        --home-dir /home/nextjs --shell /usr/sbin/nologin nextjs \
    && install -d -o nextjs -g nodejs /home/nextjs

# The backend: its production packages, then our own built code.
COPY --from=prod-deps --chown=nextjs:nodejs /app/node_modules ./node_modules
COPY --from=prod-deps --chown=nextjs:nodejs /app/apps/backend ./apps/backend
COPY --from=prod-deps --chown=nextjs:nodejs /app/packages ./packages
COPY --from=builder --chown=nextjs:nodejs /app/packages/trpc/dist ./packages/trpc/dist
COPY --from=builder --chown=nextjs:nodejs /app/packages/zod-types/dist ./packages/zod-types/dist
COPY --from=builder --chown=nextjs:nodejs /app/apps/backend/dist ./apps/backend/dist
COPY --from=builder --chown=nextjs:nodejs /app/apps/backend/drizzle ./apps/backend/drizzle

# The web server: Next's standalone output holds the server and the few
# packages it loads, laid out from the repository root. Next leaves the static
# files and public/ out of it.
COPY --from=builder --chown=nextjs:nodejs /app/apps/frontend/.next/standalone ./
COPY --from=builder --chown=nextjs:nodejs /app/apps/frontend/.next/static ./apps/frontend/.next/static
COPY --from=builder --chown=nextjs:nodejs /app/apps/frontend/public ./apps/frontend/public

# Fail the build if a build tool or package manager got in. The install flags
# and the trace exclusions in next.config.js report nothing when they stop
# matching, so look at the files. Extend the list, do not shorten it.
RUN set -eu; \
    for name in npm corepack pnpm yarn turbo tsup typescript eslint prettier \
        vite vitest rollup sharp '@img/*' '@esbuild/*' '@next/swc-*'; do \
        found=$(find / -xdev -path "*/node_modules/$name" -prune -print); \
        if [ -n "$found" ]; then echo "ERROR: $name is in the image: $found" >&2; exit 1; fi; \
    done; \
    for tool in npm npx corepack pnpm yarn; do \
        if command -v "$tool"; then echo "ERROR: $tool is in the image" >&2; exit 1; fi; \
    done

# Production by default. Several code paths choose their stricter behavior on
# NODE_ENV (error detail in responses, cookie flags, the shipped-placeholder
# checks), so an operator who runs the image without setting it, or with a
# compose file that drops it, would otherwise get development behavior on a
# production image. The deploy compose already sets this, so it changes nothing
# there; a variable set at run time still overrides it. Only the runner stage:
# the builder needs the development dependency set, and the production install
# has its own explicit --prod, so the command line alone decides what it picks.
ENV NODE_ENV=production

# Copy startup script
COPY --chown=nextjs:nodejs docker-entrypoint.sh ./
RUN chmod +x docker-entrypoint.sh

# Helper scripts the entrypoint shells out to. Separate files rather than more
# functions inside docker-entrypoint.sh so the same artifact the image runs is
# the one the test suite executes against a real Postgres.
COPY --chown=nextjs:nodejs scripts ./scripts
RUN chmod +x scripts/*.sh

USER nextjs

# Expose frontend port (Next.js)
EXPOSE 12008

# Health check
HEALTHCHECK --interval=30s --timeout=30s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:12008/health || exit 1

# Start both backend and frontend
CMD ["./docker-entrypoint.sh"] 