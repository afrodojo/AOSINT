# AOSINT — Emerging Defense Solutions Agent Instructions

This repository implements the AOSINT Threat Intelligence & DFIR Platform, owned and operated by **Emerging Defense Solutions**.

## Mandatory Security & Quality Rules
1. **No Leaked Credentials:** Never hardcode API keys, Stripe secrets, webhook signing secrets, or tokens in code, tests, or docs. Verify no secret files (`.env`, `.env.local`, `.env.production`, `.dev.vars`) are tracked in git.
2. **OPSEC & Data Hygiene:** Always defang indicators (`[.]`, `hxxp`) where appropriate for safe handling and strip or redact sensitive credential/secret values from breach metadata before persistence or external delivery.
3. **Tier Entitlements:** Preserve `starter` < `pro` < `enterprise` access controls in both the Web UI and `/api/v1/*` routes (`403 PLAN_UPGRADE_REQUIRED`).
4. **Verification Gate:** Before finishing code changes, run `.\scripts\security-audit.ps1` (or `pnpm test` and `pnpm run build` plus available scanners) and report any findings or skipped tools explicitly.
