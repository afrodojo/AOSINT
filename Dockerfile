FROM node:20-alpine AS base

WORKDIR /app
RUN corepack enable

# Copy root monorepo configuration and canonical src/
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml* turbo.json tsconfig.base.json ./
COPY src/ src/
COPY packages/ packages/
COPY apps/api/ apps/api/

# Install workspace dependencies and build packages
RUN pnpm install --no-frozen-lockfile
RUN pnpm --filter @aosint/core build
RUN pnpm --filter @aosint/adapters build
RUN pnpm --filter @aosint/api build

EXPOSE 3000

CMD ["pnpm", "--filter", "@aosint/api", "start"]
