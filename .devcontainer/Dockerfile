# DevContainer Dockerfile optimized for VS Code development
FROM node:24.22.3-trixie-slim@sha256:4d00acb4bcc42c454c4eb801526f7ad7f772ea3bd4fd168c5cc2e384abcbb9d4 AS node-runtime

FROM ghcr.io/astral-sh/uv:debian AS base

# Node comes from the same digest-pinned official image the production
# Dockerfile uses (keep the two references identical; the pinning test checks),
# not from a NodeSource setup script piped into a shell.
COPY --from=node-runtime /usr/local/bin/node /usr/local/bin/node
COPY --from=node-runtime /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && ln -s ../lib/node_modules/corepack/dist/corepack.js /usr/local/bin/corepack

# Install pnpm (exactly the root package.json `packageManager` version, so pnpm
# never fetches a second copy of itself at start) and common development tools
RUN apt-get update && apt-get install -y \
    curl \
    gnupg \
    git \
    vim \
    nano \
    postgresql-client \
    ca-certificates \
    && npm install -g pnpm@9.0.0 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Install Docker CLI for container management (useful for devcontainer)
RUN apt-get update && apt-get install -y \
    docker.io \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Install Tini for proper signal handling and zombie process cleanup
RUN apt-get update && apt-get install -y tini \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Development stage
FROM base AS dev
WORKDIR /workspaces/metamcp

# Set development environment variables
ENV NEXT_TELEMETRY_DISABLED=1
ENV NODE_ENV=development
ENV WATCHPACK_POLLING=true
ENV CHOKIDAR_USEPOLLING=true
ENV DEBIAN_FRONTEND=noninteractive

# Copy package files for dependency installation
# Note: Source code will be mounted as a volume, so we only need package files here
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY turbo.json ./

# Copy package.json files from all workspaces (needed for dependency installation)
COPY apps/frontend/package.json ./apps/frontend/
COPY apps/backend/package.json ./apps/backend/
COPY packages/eslint-config/package.json ./packages/eslint-config/
COPY packages/trpc/package.json ./packages/trpc/
COPY packages/typescript-config/package.json ./packages/typescript-config/
COPY packages/zod-types/package.json ./packages/zod-types/

# Install all dependencies (including dev dependencies)
# This will be cached and reused when the volume is mounted
RUN pnpm install

# Expose ports for frontend and backend
EXPOSE 12008 12009

# Health check for development
HEALTHCHECK --interval=30s --timeout=30s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:12008/health || exit 1

# Copy entrypoint script for manual use or docker-compose override
COPY docker-entrypoint-dev.sh ./
RUN chmod +x docker-entrypoint-dev.sh

# Use Tini as the init process to handle signals and zombie processes properly
ENTRYPOINT ["/usr/bin/tini", "--"]

# Default command for devcontainer - keeps container running for VS Code to connect
# Can be overridden by devcontainer.json (overrideCommand: true) or docker-compose
# To start services manually, run: ./docker-entrypoint-dev.sh
CMD ["sleep", "infinity"] 