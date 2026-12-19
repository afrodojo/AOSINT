FROM node:22-bookworm-slim AS builder
WORKDIR /app
RUN corepack enable

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml turbo.json ./
COPY packages ./packages
COPY apps ./apps
COPY workers ./workers

RUN pnpm install --frozen-lockfile
RUN pnpm run build

FROM node:22-bookworm-slim AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=8787
ENV AIRGAP_MODE=true
ENV AOSINT_DATA_DIR=/var/lib/aosint
ENV AOSINT_WEB_DIST=/app/apps/web/dist

COPY --from=builder /app/package.json /app/pnpm-workspace.yaml ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/packages ./packages
COPY --from=builder /app/apps/api ./apps/api
COPY --from=builder /app/apps/web/dist ./apps/web/dist

RUN mkdir -p /var/lib/aosint
VOLUME ["/var/lib/aosint"]
EXPOSE 8787

CMD ["./apps/api/node_modules/.bin/tsx", "apps/api/src/server.node.ts"]

