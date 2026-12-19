---
trigger: glob
globs: "**/authProvision*, **/apiKeyAuth*, **/SupabaseAuthModal*, **/investigations*, **/dfir*"
description: "Enforce tenant isolation, tier entitlements, and safe provisioning across auth and DFIR modules."
---
# Auth, Tenant Provisioning & DFIR Rules

1. Never return or log service role keys, Supabase JWTs, or Stripe webhook secrets from Worker endpoints or frontend components.
2. Always associate newly provisioned tenants with a valid `id`, `auth_user_id`, `plan` (`starter` by default), and `api_key`, and pass `tenantReferenceId` to Stripe payment links so `client_reference_id` correlates checkouts to tenants.
3. Enforce `requireMinimumPlan('pro')` and `requireMinimumPlan('enterprise')` consistently on protected `/api/v1/investigations/*` mutations and deployments.
