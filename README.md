# AOSINT

Monorepo for the AOSINT platform (ASOSINT — Asaad & Shauntze's OSINT).

## Structure

```
AOSINT/
├── apps/
│   ├── web/               # Vite/React + Tailwind Analyst Suite (Workers Static Assets)
│   └── api/               # Hono Edge API & Cron Ingestion Worker (Cloudflare Workers)
├── supabase/
│   └── migrations/        # Postgres schema, indexes, and tenant-scoped RLS policies
├── packages/
│   ├── core/              # Shared TypeScript types, schemas, and utils
│   ├── osint-adapters/    # Standardized collection interface adapters
│   └── ui/                # Shared UI component library (Tailwind + Shadcn)
└── workers/
    └── collector/        # Python/Node.js worker scripts for heavy gathering
```

## Getting Started

Each package/app has its own README with setup instructions.

## License

Proprietary — All rights reserved.
