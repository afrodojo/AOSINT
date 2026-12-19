# apps/web

Vite + React + Tailwind CSS Analyst Suite for AOSINT, deployed via Cloudflare Workers Static Assets (`apps/web/dist`).

Consumes the versioned `/api/v1/*` Hono edge API exclusively using `X-API-Key` authentication.

## Development

```bash
pnpm --filter @aosint/web dev
pnpm --filter @aosint/web build
```
