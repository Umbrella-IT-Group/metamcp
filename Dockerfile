# Node.js comes from the official node image, digest-pinned like the base
# image below, and only its runtime is copied in below. It used to arrive by
# piping the NodeSource setup script into a root shell at build time, which
# runs whatever that URL serves that day. A digest names one image whose
# contents cannot change, and the Dependabot docker ecosystem bumps the tag and
# digest together as a reviewable PR. The trixie-slim variant matches the
# trixie userland of the base image, so the binary links against the same
# glibc it was built for.
#
# Node 24, not 20: Node 20 reached end of life on 2026-04-30 and its last
# build (20.20.2) carries CVE-2026-111497 in the bundled Brotli decoder with
# no 20.x fix (#284). 24.22.3 is the newest 24.x security release; the fix
# landed in 24.22.1. When you change this pin, change every `node-version:`
# in .github/workflows to the same exact version and keep the node stage in
# Dockerfile.dev and .devcontainer/Dockerfile on the same image reference, and
# apps/backend's @types/node on the same major:
# apps/backend/src/supply-chain-pinning.test.ts fails on any drift, and on a
# pin below the fixed build.
FROM node:24.22.3-trixie-slim@sha256:4d00acb4bcc42c454c4eb801526f7ad7f772ea3bd4fd168c5cc2e384abcbb9d4 AS node-runtime

# Base image: the official uv image, digest-pinned so the build is
# reproducible and the base layer cannot shift under us between builds. The
# :debian tag is kept for human context; the @sha256 index digest is what
# Docker resolves. Bumped by Dependabot's docker ecosystem (see
# .github/dependabot.yml), which opens a reviewable PR when the tag moves.
FROM ghcr.io/astral-sh/uv:debian@sha256:b2b767dc8bbe5b9f813ca4958a43cc8421ca8eab6c954c74e5b1e641fea7a6ad AS base

# The Node runtime, laid out the way the official image lays it out: the
# binary, the bundled npm and corepack, and the three launcher symlinks.
COPY --from=node-runtime /usr/local/bin/node /usr/local/bin/node
COPY --from=node-runtime /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && ln -s ../lib/node_modules/corepack/dist/corepack.js /usr/local/bin/corepack

# pnpm is pinned to exactly the root package.json `packageManager` version
# (supply-chain-pinning.test.ts keeps the two equal). A newer pnpm than that
# field makes pnpm fetch the version the field names on its own, into the home
# directory, on every build step and on every container start (the entrypoint
# runs `pnpm exec` and `pnpm start`), so the version actually used would
# depend on the network at start time and the image would not be what was
# built. Matching them means the install here is the only pnpm download there
# is. 9.0.0 predates that self-switch entirely. The same release runs the
# frozen lockfile in CI.
RUN apt-get update && apt-get install -y \
    curl \
    && npm install -g pnpm@9.0.0 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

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

# Raise Next's proxy-request timeout 30s -> 600s (long-running MCP tool
# calls stream through the frontend's rewrite proxy). The pnpm store path
# encodes next's exact version + peer suffix, so it MUST be globbed — the
# hardcoded 15.5.12 path silently outlived a next bump and broke three
# consecutive image builds (2026-07-11). Fails the build loudly if the
# expected pair of files stops matching.
RUN set -e; \
    files=$(find node_modules/.pnpm -name proxy-request.js -path '*/next/dist/*' | sort); \
    count=$(printf '%s\n' "$files" | grep -c . || true); \
    if [ "$count" -lt 2 ]; then echo "ERROR: expected >=2 next proxy-request.js files (dist + dist/esm), found $count" >&2; exit 1; fi; \
    printf '%s\n' "$files" | while read -r f; do sed -i -e "s/30000/600000/" "$f"; done

# Production runner stage
FROM base AS runner
WORKDIR /app

# OCI image labels
LABEL org.opencontainers.image.source="https://github.com/metatool-ai/metamcp"
LABEL org.opencontainers.image.description="MetaMCP - aggregates MCP servers into a unified MetaMCP"
LABEL org.opencontainers.image.licenses="MIT"
LABEL org.opencontainers.image.title="MetaMCP"
LABEL org.opencontainers.image.vendor="metatool-ai"

# Install curl for health checks
RUN apt-get update && apt-get install -y curl postgresql-client && apt-get clean && rm -rf /var/lib/apt/lists/*

# Create non-root user with proper home directory
RUN addgroup --system --gid 1001 nodejs
RUN adduser --system --uid 1001 --home /home/nextjs nextjs && \
    mkdir -p /home/nextjs/.cache/node/corepack /home/nextjs/.cache/uv && \
    chown -R nextjs:nodejs /home/nextjs

# Copy built applications
COPY --from=builder --chown=nextjs:nodejs /app/apps/frontend/.next ./apps/frontend/.next
# Umbrella fork: Next.js standalone mode does NOT auto-copy public/ into
# the runtime layer, so static assets in apps/frontend/public/ (including
# Umbrella branding PNGs) 404 unless we copy them here. Upstream gets
# away with this because they don't put anything in public/ that the
# runtime serves — favicon.ico lives in app/ as a Next 15 special file.
COPY --from=builder --chown=nextjs:nodejs /app/apps/frontend/public ./apps/frontend/public
COPY --from=builder --chown=nextjs:nodejs /app/apps/frontend/package.json ./apps/frontend/
COPY --from=builder --chown=nextjs:nodejs /app/apps/backend/dist ./apps/backend/dist
COPY --from=builder --chown=nextjs:nodejs /app/apps/backend/package.json ./apps/backend/
COPY --from=builder --chown=nextjs:nodejs /app/apps/backend/drizzle ./apps/backend/drizzle
COPY --from=builder --chown=nextjs:nodejs /app/apps/backend/drizzle.config.ts ./apps/backend/

# Copy built packages
COPY --from=builder --chown=nextjs:nodejs /app/packages ./packages
COPY --from=builder --chown=nextjs:nodejs /app/node_modules ./node_modules
COPY --from=builder --chown=nextjs:nodejs /app/package.json ./
COPY --from=builder --chown=nextjs:nodejs /app/pnpm-workspace.yaml ./
# Lockfile is required here so the prod install below can run --frozen-lockfile:
# pin prod deps to the already-resolved graph instead of re-resolving
# package.json ranges (which can silently drift from the committed lockfile).
COPY --from=builder --chown=nextjs:nodejs /app/pnpm-lock.yaml ./

# Install production dependencies only. drizzle-kit is a prod dependency of
# apps/backend (the entrypoint runs `drizzle-kit migrate` at start), so the
# frozen install provides it from the lockfile-resolved graph. It used to be
# fetched here with an ad-hoc `pnpm add` outside the lockfile, which pulled an
# unpinned, ungoverned dependency tree into the production image on every build.
#
# CI=1 so pnpm runs non-interactively: the copied node_modules was built with
# dev dependencies, so switching to --prod makes pnpm purge and reinstall the
# modules tree, and without CI that confirmation prompt stalls in the non-TTY
# build and leaves the per-workspace node_modules (and drizzle-kit's bin)
# unlinked. The old ad-hoc `pnpm add` masked this by triggering its own full
# reconcile; with that gone, the prod install has to complete on its own.
RUN CI=1 pnpm install --prod --frozen-lockfile

# Production by default. Several code paths choose their stricter behavior on
# NODE_ENV (error detail in responses, cookie flags, the shipped-placeholder
# checks), so an operator who runs the image without setting it, or with a
# compose file that drops it, would otherwise get development behavior on a
# production image. The deploy compose already sets this, so it changes nothing
# there; a variable set at run time still overrides it. Only the runner stage:
# the builder needs the development dependency set. It sits after the production
# install on purpose: the install above is explicit about --prod, and setting
# the variable first would make pnpm's behavior depend on it, so the set of
# installed packages is decided by the command line alone.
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