import React, { useState } from 'react';

export function CollectorSuitePanel() {
  const [shodanTarget, setShodanTarget] = useState('');
  const [kaliDomain, setKaliDomain] = useState('example.com');
  const [caseId, setCaseId] = useState('C-104');
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const kaliCmd = `AOSINT_API_KEY="$AOSINT_API_KEY" BUNDLE_HMAC_SECRET="$BUNDLE_HMAC_SECRET" python3 deploy/kali/aosint-kali-bridge.py --tool subfinder --target ${kaliDomain || 'example.com'} --case-id ${caseId || 'C-104'}`;

  const handleMaltegoExport = () => {
    const csv = [
      'EntityType,Value,Source,Category,Confidence,Status',
      `maltego.Domain,${kaliDomain || 'example.com'},aosint,infrastructure,90,pending_analyst_verification`,
      'maltego.IPv4Address,198.51.100.204,shodan,infrastructure,88,pending_analyst_verification',
    ].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aosint-maltego-${caseId || 'export'}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setStatusMsg(`Exported Maltego CSV for case ${caseId || 'export'}.`);
  };

  const handleShodanLookup = () => {
    if (!shodanTarget.trim()) return;
    setStatusMsg(
      `Queued Shodan enrichment for ${shodanTarget.trim()} (requires SHODAN_API_KEY secret on Worker). Results route to Pending Analyst Verification.`
    );
  };

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
        <p className="text-[11px] font-semibold uppercase tracking-wider text-cyan-400">
          ADVANCED COLLECTOR SUITE • SHODAN • MALTEGO • KALI LINUX • SHADOWSERVER
        </p>
        <h2 className="text-lg font-bold text-slate-100">
          External Tooling & Collector Integrations
        </h2>
        <p className="text-xs text-slate-400">
          Enrich authorized assets via cloud-native APIs or signed HMAC-SHA256 enclave sidecars. All hits enter Pending Analyst Verification.
        </p>
      </div>

      {statusMsg && (
        <div className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-2 text-xs text-cyan-200">
          {statusMsg}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {/* Shodan */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-slate-100">Shodan Host Enrichment</h3>
            <span className="rounded bg-emerald-500/15 border border-emerald-500/30 px-2 py-0.5 text-[10px] font-mono text-emerald-300">
              CLOUD-NATIVE
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Pull open ports, banners, ASN, geo coordinates, and CVEs directly onto God's Eye Globe.
          </p>
          <div className="flex gap-2">
            <input
              type="text"
              value={shodanTarget}
              onChange={(e) => setShodanTarget(e.target.value)}
              placeholder="Authorized IPv4 (e.g. 1.1.1.1)"
              className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
            <button
              type="button"
              onClick={handleShodanLookup}
              className="rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
            >
              Enrich IP
            </button>
          </div>
        </div>

        {/* Maltego */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-slate-100">Maltego Graph Export</h3>
            <span className="rounded bg-cyan-500/15 border border-cyan-500/30 px-2 py-0.5 text-[10px] font-mono text-cyan-300">
              DESKTOP BRIDGE
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Export normalized AOSINT observables as a Maltego-ready CSV table (<code className="text-cyan-300">maltego.Domain</code>, <code className="text-cyan-300">maltego.IPv4Address</code>).
          </p>
          <button
            type="button"
            onClick={handleMaltegoExport}
            className="rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/25"
          >
            Export Maltego CSV
          </button>
        </div>

        {/* Kali Linux Sidecar */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 space-y-3 md:col-span-2">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-slate-100">Kali Linux Sidecar Runner (HMAC-SHA256 Signed)</h3>
            <span className="rounded bg-amber-500/15 border border-amber-500/30 px-2 py-0.5 text-[10px] font-mono text-amber-300">
              ENCLAVE / SIDECAR
            </span>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <input
              type="text"
              value={kaliDomain}
              onChange={(e) => setKaliDomain(e.target.value)}
              placeholder="Authorized target domain"
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
            <input
              type="text"
              value={caseId}
              onChange={(e) => setCaseId(e.target.value)}
              placeholder="Case ID (e.g. C-104)"
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <div className="relative">
            <pre className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-[11px] font-mono text-cyan-200 overflow-x-auto">
              {kaliCmd}
            </pre>
            <button
              type="button"
              onClick={() => {
                navigator.clipboard?.writeText(kaliCmd);
                setCopied(true);
                setTimeout(() => setCopied(false), 1800);
              }}
              className="absolute top-2 right-2 rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-[10px] text-slate-300 hover:border-cyan-500 hover:text-white"
            >
              {copied ? 'Copied' : 'Copy'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
