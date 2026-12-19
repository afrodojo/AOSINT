#!/usr/bin/env python3
"""
AOSINT / EDS 360 — Kali Linux & External Tool Sidecar Bridge
Runs authorized OSINT/recon tools locally, signs output with HMAC-SHA256,
and pushes normalized observables into AOSINT's verification queue.
"""
import argparse
import hashlib
import hmac
import json
import os
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone

def sign_bundle(payload_bytes: bytes, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()

def run_subfinder(domain: str):
    proc = subprocess.run(
        ["subfinder", "-d", domain, "-silent"],
        capture_output=True, text=True, check=False
    )
    items = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    return [
        {
            "indicator": host,
            "type": "domain",
            "category": "infrastructure",
            "source": "kali-sidecar",
            "confidence": 85,
            "status": "pending_analyst_verification",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "metadata": {"tool": "subfinder", "root_domain": domain},
            "limitations": "Passive subdomain enumeration via subfinder. Confirm active ownership before client release.",
        }
        for host in items
    ]

def main():
    parser = argparse.ArgumentParser(description="Push authorized Kali OSINT results to AOSINT.")
    parser.add_argument("--tool", choices=["subfinder"], required=True)
    parser.add_argument("--target", required=True, help="Authorized domain or CIDR")
    parser.add_argument("--case-id", default="INTERNAL-HUNT")
    parser.add_argument("--api-url", default=os.environ.get("AOSINT_API_URL", "https://aosint.eds-360.com"))
    args = parser.parse_args()

    api_key = os.environ.get("AOSINT_API_KEY", "")
    hmac_secret = os.environ.get("BUNDLE_HMAC_SECRET", "")
    if not api_key or not hmac_secret:
        print("Error: Set AOSINT_API_KEY and BUNDLE_HMAC_SECRET env vars.", file=sys.stderr)
        sys.exit(1)

    observables = run_subfinder(args.target) if args.tool == "subfinder" else []
    bundle = {
        "case_id": args.case_id,
        "source_enclave": "kali-sidecar-01",
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "observables": observables,
    }
    raw = json.dumps(bundle, sort_keys=True).encode("utf-8")
    sig = sign_bundle(raw, hmac_secret)

    req = urllib.request.Request(
        f"{args.api_url.rstrip('/')}/api/v1/observables/import-bundle",
        data=raw,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-API-Key": api_key,
            "X-AOSINT-Signature": f"sha256={sig}",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        print(f"Uploaded {len(observables)} observables -> HTTP {resp.status}")

if __name__ == "__main__":
    main()
