# apps/api

Edge-native Hono API Gateway & Cloudflare Workers Cron Ingestion runtime backed by Supabase Postgres.

## Responsibilities
- Tenant-scoped `X-API-Key` authentication & scope enforcement
- Versioned `/api/v1/*` REST API (observables, ingest, webhooks, JSON/STIX 2.1 exports, threat briefs, API keys)
- 6-hour scheduled feed ingestion (`scheduled(controller, env, ctx)`)
- Static Assets SPA passthrough (`env.ASSETS`)

## Development

```bash
pnpm dev:worker
```
