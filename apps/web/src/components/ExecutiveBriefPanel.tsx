import React, { useMemo, useState } from 'react';

interface ThreatHuntAsset {
  id: string;
  name: string;
  cidrOrIp: string;
  assetClass: string;
  baselineMbps: number;
  pqcReady: boolean;
}

interface WatchlistEntry {
  id: string;
  name: string;
  domain: string;
  teamScope: string;
  severity: 'critical' | 'high' | 'medium';
  summary: string;
}

export interface ReviewItem {
  id: string;
  title: string;
  category: 'POI / Social' | 'Dark Web / Leak' | 'APT Attribution' | 'Data Broker';
  indicator: string;
  confidence: number;
  status: 'pending' | 'approved' | 'rejected';
  reviewerNote?: string;
  updatedAt: string;
}

const HUNT_ASSETS_KEY = 'aosint_hunt_assets_v1';
const WATCHLIST_KEY = 'aosint_team_watchlists_v1';
const REVIEW_QUEUE_KEY = 'aosint_review_queue_v1';

const DEFAULT_REVIEW_ITEMS: ReviewItem[] = [
  {
    id: 'rev-101',
    title: 'Potential Ransomwatch mention matching subsidiary domain',
    category: 'Dark Web / Leak',
    indicator: 'eds-staging-portal[.]example',
    confidence: 68,
    status: 'pending',
    updatedAt: new Date().toISOString(),
  },
  {
    id: 'rev-102',
    title: 'Reused executive handle spotted on secondary code host',
    category: 'POI / Social',
    indicator: '@exec_ops_mirror',
    confidence: 61,
    status: 'pending',
    updatedAt: new Date().toISOString(),
  },
  {
    id: 'rev-103',
    title: 'GRE tunnel telemetry linked to Salt Typhoon cluster',
    category: 'APT Attribution',
    indicator: '198.51.100.204',
    confidence: 92,
    status: 'approved',
    reviewerNote: 'Verified against carrier border flow logs.',
    updatedAt: new Date().toISOString(),
  },
];

export function ExecutiveBriefPanel() {
  const [reviewItems, setReviewItems] = useState<ReviewItem[]>(() => {
    try {
      const raw = localStorage.getItem(REVIEW_QUEUE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed) && parsed.length > 0) return parsed;
      }
    } catch {
      // Fallback
    }
    return DEFAULT_REVIEW_ITEMS;
  });

  const [newItemTitle, setNewItemTitle] = useState('');
  const [newItemCategory, setNewItemCategory] = useState<ReviewItem['category']>('POI / Social');
  const [newItemIndicator, setNewItemIndicator] = useState('');
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  const huntAssets: ThreatHuntAsset[] = useMemo(() => {
    try {
      const raw = localStorage.getItem(HUNT_ASSETS_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) return parsed;
      }
    } catch {
      // Fallback
    }
    return [];
  }, []);

  const customWatchlist: WatchlistEntry[] = useMemo(() => {
    try {
      const raw = localStorage.getItem(WATCHLIST_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) return parsed;
      }
    } catch {
      // Fallback
    }
    return [];
  }, []);

  const persistReviews = (next: ReviewItem[]) => {
    setReviewItems(next);
    try {
      localStorage.setItem(REVIEW_QUEUE_KEY, JSON.stringify(next));
    } catch {
      // Ignore quota error
    }
  };

  const updateStatus = (id: string, status: ReviewItem['status'], note?: string) => {
    persistReviews(
      reviewItems.map((item) =>
        item.id === id
          ? { ...item, status, reviewerNote: note ?? item.reviewerNote, updatedAt: new Date().toISOString() }
          : item
      )
    );
  };

  const handleAddQueueItem = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newItemTitle.trim() || !newItemIndicator.trim()) return;
    const item: ReviewItem = {
      id: `rev-${Date.now()}`,
      title: newItemTitle.trim(),
      category: newItemCategory,
      indicator: newItemIndicator.trim(),
      confidence: 70,
      status: 'pending',
      updatedAt: new Date().toISOString(),
    };
    persistReviews([item, ...reviewItems]);
    setNewItemTitle('');
    setNewItemIndicator('');
  };

  // Compute PQC Readiness Scorecard from mapped enclave assets
  const totalAssets = huntAssets.length;
  const pqcReadyCount = huntAssets.filter((a) => a.pqcReady).length;
  const exposedAssets = huntAssets.filter((a) => !a.pqcReady);
  const pqcScorePct = totalAssets > 0 ? Math.round((pqcReadyCount / totalAssets) * 100) : 0;

  const pendingCount = reviewItems.filter((r) => r.status === 'pending').length;
  const approvedItems = reviewItems.filter((r) => r.status === 'approved');

  const handleExportMarkdown = () => {
    const now = new Date().toISOString().slice(0, 10);
    const lines = [
      `# EDS 360 / AOSINT — Executive Threat Brief & PQC Scorecard`,
      `**Generated:** ${now}`,
      ``,
      `## 1. Post-Quantum Cryptography (PQC) Readiness Scorecard`,
      `- **Enclave Assets Mapped:** ${totalAssets}`,
      `- **ML-KEM-768 Hybrid Ready:** ${pqcReadyCount} (${pqcScorePct}%)`,
      `- **Classical RSA/ECDH (HNDL Exposed):** ${exposedAssets.length}`,
      ...(exposedAssets.length > 0
        ? exposedAssets.map((a) => `  - \`${a.name}\` (\`${a.cidrOrIp}\` — ${a.assetClass})`)
        : [`  - No classical-only assets flagged in current inventory.`]),
      ``,
      `## 2. Client-Approved Findings (${approvedItems.length} Verified)`,
      ...(approvedItems.length > 0
        ? approvedItems.map(
            (i) => `- **[${i.category}]** ${i.title} — \`${i.indicator}\` (${i.confidence}% conf)`
          )
        : [`- No findings approved for client release yet.`]),
      ``,
      `## 3. Custom Team Watchlist Summary (${customWatchlist.length} Entities)`,
      ...(customWatchlist.length > 0
        ? customWatchlist.map((w) => `- **${w.name}** (${w.domain.toUpperCase()} / ${w.teamScope}) — ${w.severity}`)
        : [`- Using default APT, AI, and PQC watchlist profiles.`]),
      ``,
      `## 4. Top 3 Recommended Actions`,
      `1. Upgrade classical RSA/ECDH gateways listed above to hybrid **X25519MLKEM768** key exchange.`,
      `2. Review **${pendingCount}** queued analyst verification items before external distribution.`,
      `3. Export an HMAC-SHA256 signed **STIX 2.1** bundle for downstream SIEM/TIP ingestion.`,
    ];

    const blob = new Blob([lines.join('\n')], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `eds360-executive-threat-brief-${now}.md`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setExportNotice(`Downloaded eds360-executive-threat-brief-${now}.md`);
  };

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <p className="text-[11px] font-semibold uppercase tracking-wider text-cyan-400">
            BOARDROOM REPORTING • HUMAN-IN-THE-LOOP APPROVAL GATE
          </p>
          <h2 className="text-lg font-bold text-slate-100">
            Executive Threat Brief, PQC Scorecard & Analyst Review Queue
          </h2>
          <p className="text-xs text-slate-400">
            Hold POI, Dark Web, and APT attribution matches for analyst verification before releasing them in the client brief.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleExportMarkdown}
            className="rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
          >
            Export Brief (.md)
          </button>
          <button
            type="button"
            onClick={() => window.print()}
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/50 hover:text-white"
          >
            Print / Save PDF
          </button>
        </div>
      </div>

      {exportNotice && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-300">
          {exportNotice}
        </div>
      )}

      {/* KPI Cards: PQC Readiness Scorecard + Queue Status */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            PQC Readiness Score
          </div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-emerald-400">{pqcScorePct}%</span>
            <span className="text-xs text-slate-400">
              ({pqcReadyCount}/{totalAssets || 0} assets)
            </span>
          </div>
          <div className="mt-2 h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
            <div
              className="h-full bg-emerald-400 transition-all"
              style={{ width: `${pqcScorePct}%` }}
            />
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            HNDL Exposed Assets
          </div>
          <div className="mt-1 text-2xl font-bold text-amber-400">{exposedAssets.length}</div>
          <p className="mt-1 text-[11px] text-slate-400">
            Classical RSA/ECDH pending ML-KEM-768 upgrade
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            Pending Analyst Review
          </div>
          <div className="mt-1 text-2xl font-bold text-cyan-300">{pendingCount}</div>
          <p className="mt-1 text-[11px] text-slate-400">
            Held back from client release until approved
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            Approved Client Findings
          </div>
          <div className="mt-1 text-2xl font-bold text-slate-100">{approvedItems.length}</div>
          <p className="mt-1 text-[11px] text-slate-400">
            Included in Executive Brief & PDF export
          </p>
        </div>
      </div>

      {/* Analyst Verification Queue */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 space-y-3">
        <h3 className="text-sm font-semibold text-slate-100">
          Human-in-the-Loop Verification Queue
        </h3>

        <form onSubmit={handleAddQueueItem} className="grid grid-cols-1 gap-2 sm:grid-cols-4">
          <input
            type="text"
            required
            value={newItemTitle}
            onChange={(e) => setNewItemTitle(e.target.value)}
            placeholder="Finding title (e.g. Dark web domain mention)"
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none sm:col-span-2"
          />
          <div className="flex gap-2">
            <select
              value={newItemCategory}
              onChange={(e) => setNewItemCategory(e.target.value as ReviewItem['category'])}
              className="w-1/2 rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              <option value="POI / Social">POI / Social</option>
              <option value="Dark Web / Leak">Dark Web / Leak</option>
              <option value="APT Attribution">APT Attribution</option>
              <option value="Data Broker">Data Broker</option>
            </select>
            <input
              type="text"
              required
              value={newItemIndicator}
              onChange={(e) => setNewItemIndicator(e.target.value)}
              placeholder="Selector / IP / Domain"
              className="w-1/2 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            className="rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/25"
          >
            Queue for Review
          </button>
        </form>

        <div className="space-y-2">
          {reviewItems.map((item) => (
            <div
              key={item.id}
              className="rounded-lg border border-slate-800 bg-slate-950/80 p-3 flex flex-wrap items-center justify-between gap-3"
            >
              <div className="space-y-0.5 min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-mono uppercase text-slate-300">
                    {item.category}
                  </span>
                  <span className="text-xs font-semibold text-slate-100">{item.title}</span>
                  <span
                    className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                      item.status === 'approved'
                        ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                        : item.status === 'rejected'
                          ? 'bg-rose-500/15 text-rose-300 border border-rose-500/30'
                          : 'bg-amber-500/15 text-amber-300 border border-amber-500/30'
                    }`}
                  >
                    {item.status === 'pending' ? 'Pending Analyst Verification' : item.status}
                  </span>
                </div>
                <div className="text-[11px] text-slate-400 font-mono">
                  Selector: {item.indicator} • Confidence: {item.confidence}%
                  {item.reviewerNote ? ` • Note: ${item.reviewerNote}` : ''}
                </div>
              </div>

              <div className="flex items-center gap-2">
                {item.status !== 'approved' && (
                  <button
                    type="button"
                    onClick={() => updateStatus(item.id, 'approved', 'Approved for client brief')}
                    className="rounded-lg bg-emerald-500/20 border border-emerald-500/40 px-2.5 py-1 text-[11px] font-medium text-emerald-300 hover:bg-emerald-500/30"
                  >
                    Approve for Client
                  </button>
                )}
                {item.status !== 'rejected' && (
                  <button
                    type="button"
                    onClick={() => updateStatus(item.id, 'rejected', 'False positive / unverified')}
                    className="rounded-lg bg-rose-500/15 border border-rose-500/30 px-2.5 py-1 text-[11px] font-medium text-rose-300 hover:bg-rose-500/25"
                  >
                    Reject
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
