---
trigger: model_decision
description: "Apply when reviewing code, adding feed connectors or webhooks, handling auth/billing, or preparing deployments."
---
# Code Review, Vulnerability & Feed Ingestion Checklist

- **Input & URL Validation:** Validate external feed URLs and webhook targets; reject malformed URLs or unsafe schemes where required.
- **Auth & Webhook Integrity:** Verify webhook signatures on raw request bodies with constant-time comparison and enforce idempotency on event IDs.
- **Open & Closed Feed Provenance:** Tag ingested items with source tier (`open-source` vs. `closed-source`), confidence score, timestamps, and defanged observables; redact sensitive secrets before storage.
- **Vulnerability & Dependency Hygiene:** Check for injection patterns, unsafe shell/script execution, and vulnerable dependencies (`trivy fs .`, `semgrep`).
