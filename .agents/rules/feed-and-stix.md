---
trigger: glob
globs: "**/*feed*, **/*taxii*, **/*stix*, **/*hunt*, **/*adapter*"
description: "Enforce provenance tagging, indicator defanging, and secret redaction on threat feeds."
---
# Threat Feed & STIX/TAXII Rules

1. Label every ingested record with provenance (`open-source` vs. `closed-source`), source endpoint, confidence, and UTC timestamp.
2. Defang URLs/domains/IPs (`hxxp`/`hxxps`, `[.]`) for safe display and exports, and redact secret/credential fields.
3. Never embed live feed tokens or API keys in scripts or test fixtures; pass them via environment variables or CLI parameters.
