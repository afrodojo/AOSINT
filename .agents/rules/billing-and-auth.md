---
trigger: glob
globs: "**/billing*, **/apiKeyAuth*, **/app.ts, **/PublicPortal.tsx, **/InvestigationSuite.tsx"
description: "Protect authentication, tier entitlements, and webhook signature verification."
---
# Billing, Auth & Tier Gating Rules

1. Preserve `starter` < `pro` < `enterprise` enforcement in both frontend navigation and `/api/v1/*` middleware (`403 PLAN_UPGRADE_REQUIRED`).
2. Verify Stripe webhooks against the raw request body using constant-time HMAC comparison and enforce idempotency on `event.id`.
3. Keep Emerging Defense Solutions ownership/operation attribution intact across public portal, legal, and billing views.
