# workers/collector/Dockerfile
FROM node:20-alpine AS base

WORKDIR /app
RUN corepack enable

# Copy monorepo configuration and canonical src/
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml* turbo.json tsconfig.base.json ./
COPY src/ src/
COPY packages/ packages/
COPY workers/collector/ workers/collector/

# Install workspace dependencies and build collector dependencies
RUN pnpm install --no-frozen-lockfile
RUN pnpm --filter @aosint/core build
RUN pnpm --filter @aosint/adapters build
RUN pnpm --filter @aosint/collector-worker build

CMD ["pnpm", "--filter", "@aosint/collector-worker", "start"]
