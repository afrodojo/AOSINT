import React, { useState } from 'react';

interface SopSection {
  id: string;
  badge: string;
  title: string;
  summary: string;
  steps: string[];
  code?: string;
}

const SOP_SECTIONS: SopSection[] = [
  {
    id: 'sop-01',
    badge: 'SOP-01',
    title: 'Cloud SaaS Onboarding & Tenant Configuration',
    summary: 'Authenticate, store scoped API keys, configure breach APIs, and verify automated feeds.',
    steps: [
      'Log in to https://aosint.eds-360.com and navigate to API & Webhooks to verify your active tenant.',
      'Store your scoped X-API-Key (observables:read, observables:write, exports:read) in Vault / AWS / Azure Key Vault.',
      'Provision your breach API key (starter white-label partner tier or HIBP Pro past 100+ active users).',
      'Confirm the 6-hour Ransomwatch cron (0 */6 * * *) is active and populating Live Intelligence Feed.',
    ],
  },
  {
    id: 'sop-02',
    badge: 'SOP-02',
    title: 'Air-Gapped / Bare-Metal Linux Deployment',
    summary: 'Install and verify the offline SQLite WAL + systemd package inside sovereign enclaves.',
    steps: [
      'Transfer aosint-baremetal-linux.tar.gz, manifest.sha256, and verify-enclave.sh across your approved diode.',
      'Verify SHA-256 checksums before extracting to /opt/aosint.',
      'Configure AOSINT_API_KEY, BUNDLE_HMAC_SECRET, and SQLITE_DB_PATH in /opt/aosint/.env.',
      'Enable the systemd service and verify health on http://127.0.0.1:8787/api/v1/health.',
    ],
    code: `sha256sum -c manifest.sha256
chmod +x verify-enclave.sh && ./verify-enclave.sh
sudo mkdir -p /opt/aosint && sudo tar -xzf aosint-baremetal-linux.tar.gz -C /opt/aosint
sudo cp /opt/aosint/deploy/onsite/aosint.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now aosint
curl -fsS http://127.0.0.1:8787/api/v1/health`,
  },
  {
    id: 'sop-03',
    badge: 'SOP-03',
    title: 'API & Case Workbench Integration',
    summary: 'Connect external case management tools using idempotent, signed JSON and STIX 2.1 bundles.',
    steps: [
      'Include X-API-Key: <your-scoped-key> on every request.',
      'Use GET /api/v1/observables?limit=50 to pull deduplicated indicators.',
      'Use POST /api/v1/observables/export-bundle and /import-bundle for signed cross-domain transfers.',
      'Run acceptance tests: duplicate-import idempotency, mismatched-subject isolation, and timeout handling.',
    ],
    code: `curl -sS -H "X-API-Key: $AOSINT_API_KEY" \\
  "https://aosint.eds-360.com/api/v1/observables?limit=50"`,
  },
  {
    id: 'sop-04',
    badge: 'SOP-04',
    title: 'Watchlists, Asset Mapping & God’s Eye Globe',
    summary: 'Map enclave CIDRs, track ML-KEM PQC readiness, and share team watchlists across enclaves.',
    steps: [
      'Open God’s Eye Globe and register enclave CIDRs, Asset Class, Lat/Lon, and baseline Mbps.',
      'Check ML-KEM PQC only on gateways running hybrid post-quantum key exchange (X25519MLKEM768).',
      'Create custom watchlists for POIs, Infrastructure/C2, APTs, AI threats, and PQC in the Watchlist Studio.',
      'Use Export / Import Team Watchlist (.json) to synchronize watchlists between teams or enclaves.',
    ],
  },
  {
    id: 'sop-05',
    badge: 'SOP-05',
    title: 'Analyst Verification Queue & Executive Briefs',
    summary: 'Protect client trust by gating high-false-positive findings before external release.',
    steps: [
      'Deliver deterministic matches directly (verified breach hits, SHA-256 hashes, mapped CIDR hits).',
      'Hold POI/social media, dark-web claims, data broker records, and APT attribution in Pending Analyst Verification.',
      'Approve or reject each queued item with reviewer notes in the Threat Briefs tab.',
      'Export the final boardroom-ready brief (.md or PDF) separately from internal self-assessment scores.',
    ],
  },
];

export function KnowledgeBasePanel() {
  const [query, setQuery] = useState('');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const filtered = SOP_SECTIONS.filter((s) => {
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return (
      s.title.toLowerCase().includes(q) ||
      s.summary.toLowerCase().includes(q) ||
      s.badge.toLowerCase().includes(q) ||
      s.steps.some((st) => st.toLowerCase().includes(q))
    );
  });

  const handleCopy = (id: string, text: string) => {
    navigator.clipboard?.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1800);
  };

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <p className="text-[11px] font-semibold uppercase tracking-wider text-cyan-400">
            CUSTOMER DOCUMENTATION • DEPLOYMENT & INTEGRATION SOPS
          </p>
          <h2 className="text-lg font-bold text-slate-100">
            EDS 360 / AOSINT Knowledge Base
          </h2>
          <p className="text-xs text-slate-400">
            Step-by-step instructions to configure, integrate, and operate Cloud SaaS and Air-Gapped Linux deployments.
          </p>
        </div>

        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search SOPs (e.g. air-gap, API, PQC)..."
          className="w-64 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
        />
      </div>

      <div className="space-y-3">
        {filtered.map((sec) => (
          <div
            key={sec.id}
            className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 space-y-2.5"
          >
            <div className="flex items-center gap-2">
              <span className="rounded bg-cyan-500/15 border border-cyan-500/30 px-2 py-0.5 text-[10px] font-mono font-semibold text-cyan-300">
                {sec.badge}
              </span>
              <h3 className="text-sm font-bold text-slate-100">{sec.title}</h3>
            </div>
            <p className="text-xs text-slate-400">{sec.summary}</p>
            <ol className="list-decimal pl-5 space-y-1 text-xs text-slate-200">
              {sec.steps.map((step, i) => (
                <li key={i}>{step}</li>
              ))}
            </ol>
            {sec.code && (
              <div className="relative">
                <pre className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-[11px] font-mono text-cyan-200 overflow-x-auto">
                  {sec.code}
                </pre>
                <button
                  type="button"
                  onClick={() => handleCopy(sec.id, sec.code!)}
                  className="absolute top-2 right-2 rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-[10px] text-slate-300 hover:border-cyan-500 hover:text-white"
                >
                  {copiedId === sec.id ? 'Copied' : 'Copy'}
                </button>
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
