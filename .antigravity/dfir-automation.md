# Antigravity Automation Runbook — AOSINT (Emerging Defense Solutions)

## Ownership & Scope
- Platform: AOSINT Threat Intelligence & DFIR Operations Platform
- Owner & Operator: Emerging Defense Solutions

## Guardrails for Antigravity
1. Preserve OPSEC rules: defang indicators and strip/redact sensitive credential values in breach metadata.
2. Preserve tier entitlements (`starter` < `pro` < `enterprise`) on both UI and `/api/v1/*` routes (`403 PLAN_UPGRADE_REQUIRED`).
3. Never commit secrets, API keys, `.env*`, `.dev.vars`, or webhook tokens into source files.
4. Always run `pnpm test` and `pnpm run build` before `pnpm dlx wrangler deploy`.

## Standard Execution Commands
- Security, Secret & Build Audit: `.\scripts\antigravity-task.ps1 -Task SecurityAudit`
- Test & Build: `.\scripts\antigravity-task.ps1 -Task TestAndBuild`
- Deploy Worker + Web Assets: `.\scripts\antigravity-task.ps1 -Task Deploy`
- Evidence SHA-256 Chain of Custody: `.\scripts\antigravity-task.ps1 -Task EvidenceHash -ArtifactPath <path> -IncidentId <INC-ID>`
- TAXII Correlation & Evidence Ingestion: `.\scripts\antigravity-task.ps1 -Task CorrelateTaxii -ApiKey <key> -TaxiiBundlePath .\scripts\taxii-hunt-bundle.json`
