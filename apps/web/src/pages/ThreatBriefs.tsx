import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  FileText,
  Printer,
  Shield,
  Sparkles,
} from 'lucide-react';
import type {
  RiskLevel,
  StoredObservableRecord,
  ThreatBriefRecord,
  TlpClassification,
} from '@aosint/core';
import { AosintApiClient, triggerFileDownload } from '../lib/apiClient';
import { defangForDisplay } from '../lib/defang';

interface ThreatBriefsProps {
  client: AosintApiClient;
  selectedObservableIds: string[];
  onToggleSelectObservable: (id: string) => void;
}

const TLP_STYLES: Record<TlpClassification, string> = {
  'TLP:CLEAR': 'border-slate-500/40 bg-slate-500/15 text-slate-200',
  'TLP:GREEN': 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
  'TLP:AMBER': 'border-amber-500/40 bg-amber-500/15 text-amber-300',
  'TLP:RED': 'border-rose-500/40 bg-rose-500/15 text-rose-300',
};

const RISK_STYLES: Record<RiskLevel, string> = {
  LOW: 'bg-slate-700 text-slate-200',
  MEDIUM: 'bg-cyan-500/20 text-cyan-300',
  HIGH: 'bg-amber-500/20 text-amber-300',
  CRITICAL: 'bg-rose-500/20 text-rose-300',
};

export const ThreatBriefs: React.FC<ThreatBriefsProps> = ({
  client,
  selectedObservableIds,
  onToggleSelectObservable,
}) => {
  const [observables, setObservables] = useState<StoredObservableRecord[]>([]);
  const [briefs, setBriefs] = useState<ThreatBriefRecord[]>([]);
  const [activeBrief, setActiveBrief] = useState<ThreatBriefRecord | null>(null);

  const [title, setTitle] = useState('Executive Threat Intelligence Assessment');
  const [classification, setClassification] = useState<TlpClassification>('TLP:AMBER');
  const [analystNotes, setAnalystNotes] = useState('');
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedMd, setCopiedMd] = useState(false);

  const loadData = useCallback(async () => {
    setError(null);
    try {
      const [obsRes, briefRes] = await Promise.all([
        client.queryObservables({ limit: 100 }),
        client.listBriefs(),
      ]);
      setObservables(obsRes.items);
      setBriefs(briefRes.items);
      if (briefRes.items.length > 0 && !activeBrief) {
        setActiveBrief(briefRes.items[0]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load reporting workspace.');
    }
  }, [client, activeBrief]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (selectedObservableIds.length === 0) {
      setError('Select at least one observable to include in the Executive Threat Brief.');
      return;
    }

    setGenerating(true);
    setError(null);
    try {
      const res = await client.createBrief({
        title: title.trim() || 'Executive Threat Brief',
        observableIds: selectedObservableIds,
        classification,
        analystNotes: analystNotes.trim() || undefined,
      });
      setActiveBrief(res.item);
      setBriefs((prev) => [res.item, ...prev]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to generate threat brief.');
    } finally {
      setGenerating(false);
    }
  };

  const handleCopyMarkdown = async () => {
    if (!activeBrief) return;
    await navigator.clipboard.writeText(activeBrief.markdown);
    setCopiedMd(true);
    setTimeout(() => setCopiedMd(false), 1600);
  };

  const handleDownloadMarkdown = () => {
    if (!activeBrief) return;
    const slug = activeBrief.title.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 50);
    triggerFileDownload(`${slug || 'threat-brief'}.md`, activeBrief.markdown, 'text/markdown;charset=utf-8');
  };

  return (
    <div className="space-y-6">
      <div className="no-print">
        <h1 className="text-xl font-semibold text-white">Assessments &amp; Executive Threat Briefs</h1>
        <p className="text-sm text-slate-400">
          Select normalized observables and synthesize board-ready threat intelligence briefs with defanged IoCs.
        </p>
      </div>

      {error && (
        <div className="no-print flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        {/* Left Builder & Saved History */}
        <div className="no-print space-y-5 xl:col-span-5">
          <form
            onSubmit={handleGenerate}
            className="rounded-xl border border-slate-800 bg-obsidian-900 p-5 space-y-4"
          >
            <div className="flex items-center gap-2">
              <Sparkles className="h-4 w-4 text-cyan-400" />
              <h2 className="text-sm font-semibold text-white">Synthesize Executive Brief</h2>
            </div>

            <div>
              <label className="mb-1 block text-[11px] uppercase text-slate-400">Brief Title</label>
              <input
                type="text"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
                required
              />
            </div>

            <div>
              <label className="mb-1 block text-[11px] uppercase text-slate-400">
                TLP Classification
              </label>
              <div className="grid grid-cols-4 gap-1.5">
                {(['TLP:CLEAR', 'TLP:GREEN', 'TLP:AMBER', 'TLP:RED'] as TlpClassification[]).map(
                  (tlp) => (
                    <button
                      key={tlp}
                      type="button"
                      onClick={() => setClassification(tlp)}
                      className={`rounded-md border px-2 py-1.5 text-[10px] font-semibold transition ${
                        classification === tlp
                          ? TLP_STYLES[tlp]
                          : 'border-slate-700 bg-obsidian-950 text-slate-400'
                      }`}
                    >
                      {tlp}
                    </button>
                  )
                )}
              </div>
            </div>

            <div>
              <div className="mb-1.5 flex items-center justify-between">
                <label className="text-[11px] uppercase text-slate-400">
                  Included Observables ({selectedObservableIds.length} selected)
                </label>
              </div>
              <div className="max-h-48 space-y-1.5 overflow-y-auto rounded-lg border border-slate-800 bg-obsidian-950 p-2.5">
                {observables.length === 0 ? (
                  <p className="py-4 text-center text-xs text-slate-500">
                    No observables available yet. Seed or sync intel in the Live Feed first.
                  </p>
                ) : (
                  observables.map((obs) => {
                    const checked = selectedObservableIds.includes(obs.id);
                    return (
                      <label
                        key={obs.id}
                        className={`flex cursor-pointer items-center gap-2.5 rounded-md px-2 py-1.5 text-xs transition ${
                          checked ? 'bg-cyan-500/10 text-white' : 'text-slate-300 hover:bg-slate-800/60'
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => onToggleSelectObservable(obs.id)}
                          className="rounded border-slate-600 bg-obsidian-900 text-cyan-500"
                        />
                        <span className="min-w-0 flex-1 truncate font-mono text-[11px]">
                          {defangForDisplay(obs.indicator)}
                        </span>
                        <span className="shrink-0 rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                          {obs.confidence}%
                        </span>
                      </label>
                    );
                  })
                )}
              </div>
            </div>

            <div>
              <label className="mb-1 block text-[11px] uppercase text-slate-400">
                Analyst Commentary (Optional)
              </label>
              <textarea
                rows={3}
                value={analystNotes}
                onChange={(e) => setAnalystNotes(e.target.value)}
                placeholder="Add organizational context, business unit exposure, or escalation notes..."
                className="w-full rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-2 text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <button
              type="submit"
              disabled={generating || selectedObservableIds.length === 0}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-500 px-4 py-2.5 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <FileText className="h-4 w-4" />
              {generating ? 'Synthesizing Brief...' : 'Generate Executive Threat Brief'}
            </button>
          </form>

          {/* Historical Briefs */}
          <div className="rounded-xl border border-slate-800 bg-obsidian-900 p-4 space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Saved Briefs ({briefs.length})
            </h3>
            <div className="space-y-1.5">
              {briefs.length === 0 ? (
                <p className="text-xs text-slate-500">No threat briefs generated yet.</p>
              ) : (
                briefs.map((b) => (
                  <button
                    key={b.id}
                    onClick={() => setActiveBrief(b)}
                    className={`flex w-full items-center justify-between rounded-lg border px-3 py-2 text-left text-xs transition ${
                      activeBrief?.id === b.id
                        ? 'border-cyan-500/50 bg-cyan-500/10 text-white'
                        : 'border-slate-800 bg-obsidian-950/50 text-slate-300 hover:bg-slate-800/50'
                    }`}
                  >
                    <div className="min-w-0 flex-1 pr-2">
                      <div className="truncate font-medium">{b.title}</div>
                      <div className="text-[10px] text-slate-500">
                        {new Date(b.created_at).toLocaleString()} · {b.observable_ids.length} IoCs
                      </div>
                    </div>
                    <span className={`rounded px-2 py-0.5 text-[10px] font-bold ${RISK_STYLES[b.risk_level]}`}>
                      {b.risk_level}
                    </span>
                  </button>
                ))
              )}
            </div>
          </div>
        </div>

        {/* Right Executive Threat Brief Preview */}
        <div className="xl:col-span-7">
          {!activeBrief ? (
            <div className="flex h-full min-h-[420px] flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 bg-obsidian-900/40 p-8 text-center">
              <Shield className="mb-3 h-10 w-10 text-slate-700" />
              <p className="text-sm font-medium text-slate-300">No Threat Brief Selected</p>
              <p className="mt-1 max-w-sm text-xs text-slate-500">
                Select one or more observables from the Live Intelligence Feed or picker on the left to generate an executive threat brief.
              </p>
            </div>
          ) : (
            <article className="print-card rounded-xl border border-slate-800 bg-obsidian-900 p-6 space-y-6">
              {/* Top Actions & Classification */}
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-4">
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`rounded border px-2 py-0.5 text-[10px] font-bold tracking-wider ${TLP_STYLES[activeBrief.classification]}`}
                    >
                      {activeBrief.classification}
                    </span>
                    <span
                      className={`rounded px-2 py-0.5 text-[10px] font-bold ${RISK_STYLES[activeBrief.risk_level]}`}
                    >
                      RISK: {activeBrief.risk_level}
                    </span>
                  </div>
                  <h2 className="text-lg font-bold text-white">{activeBrief.title}</h2>
                  <p className="text-xs text-slate-400">
                    Generated {new Date(activeBrief.created_at).toLocaleString()} · Brief ID:{' '}
                    <span className="font-mono">{activeBrief.id.slice(0, 8)}</span>
                  </p>
                </div>

                <div className="no-print flex items-center gap-2">
                  <button
                    onClick={handleCopyMarkdown}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-obsidian-800 px-2.5 py-1.5 text-xs text-slate-200 hover:text-cyan-300"
                  >
                    {copiedMd ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                    Copy MD
                  </button>
                  <button
                    onClick={handleDownloadMarkdown}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-obsidian-800 px-2.5 py-1.5 text-xs text-slate-200 hover:text-cyan-300"
                  >
                    <Download className="h-3.5 w-3.5" />
                    .md
                  </button>
                  <button
                    onClick={() => window.print()}
                    className="inline-flex items-center gap-1 rounded-lg bg-cyan-500 px-2.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
                  >
                    <Printer className="h-3.5 w-3.5" />
                    Print / PDF
                  </button>
                </div>
              </div>

              {/* Executive Summary */}
              <div className="space-y-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-400">
                  Executive Summary
                </h3>
                <p className="text-sm leading-relaxed text-slate-200">
                  {activeBrief.executive_summary}
                </p>
              </div>

              {/* KPI Grid */}
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div className="rounded-lg border border-slate-800 bg-obsidian-950 p-3">
                  <div className="text-[10px] uppercase text-slate-500">Observables</div>
                  <div className="mt-1 font-mono text-lg font-bold text-white">
                    {String(activeBrief.metrics.total_observables ?? 0)}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-obsidian-950 p-3">
                  <div className="text-[10px] uppercase text-slate-500">Total Sightings</div>
                  <div className="mt-1 font-mono text-lg font-bold text-cyan-400">
                    {String(activeBrief.metrics.total_sightings ?? 0)}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-obsidian-950 p-3">
                  <div className="text-[10px] uppercase text-slate-500">Peak Confidence</div>
                  <div className="mt-1 font-mono text-lg font-bold text-amber-300">
                    {String(activeBrief.metrics.max_confidence ?? 0)}%
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-obsidian-950 p-3">
                  <div className="text-[10px] uppercase text-slate-500">Threat Actors</div>
                  <div className="mt-1 font-mono text-lg font-bold text-rose-300">
                    {activeBrief.actors.length}
                  </div>
                </div>
              </div>

              {/* Actors & Exposed Data Classes */}
              {(activeBrief.actors.length > 0 || activeBrief.exposed_data_classes.length > 0) && (
                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div>
                    <h4 className="mb-1.5 text-[11px] font-semibold uppercase text-slate-400">
                      Attributed Actors
                    </h4>
                    <div className="flex flex-wrap gap-1.5">
                      {activeBrief.actors.length > 0 ? (
                        activeBrief.actors.map((actor) => (
                          <span
                            key={actor}
                            className="rounded-md border border-rose-500/30 bg-rose-500/15 px-2 py-0.5 text-xs font-medium text-rose-300"
                          >
                            {actor}
                          </span>
                        ))
                      ) : (
                        <span className="text-xs text-slate-500">None attributed</span>
                      )}
                    </div>
                  </div>
                  <div>
                    <h4 className="mb-1.5 text-[11px] font-semibold uppercase text-slate-400">
                      Exposed Breach Data Classes
                    </h4>
                    <div className="flex flex-wrap gap-1.5">
                      {activeBrief.exposed_data_classes.length > 0 ? (
                        activeBrief.exposed_data_classes.map((dc) => (
                          <span
                            key={dc}
                            className="rounded-md border border-amber-500/30 bg-amber-500/15 px-2 py-0.5 text-xs text-amber-300"
                          >
                            {dc}
                          </span>
                        ))
                      ) : (
                        <span className="text-xs text-slate-500">None observed</span>
                      )}
                    </div>
                  </div>
                </div>
              )}

              {/* Defanged Findings Table */}
              <div className="space-y-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-400">
                  Defanged Indicators of Compromise
                </h3>
                <div className="overflow-x-auto rounded-lg border border-slate-800">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-obsidian-950 text-[10px] uppercase text-slate-400">
                      <tr>
                        <th className="px-3 py-2">Indicator (Defanged)</th>
                        <th className="px-3 py-2">Type</th>
                        <th className="px-3 py-2">Confidence</th>
                        <th className="px-3 py-2">Actor</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {activeBrief.findings.map((f, idx) => (
                        <tr key={String(f.id || idx)}>
                          <td className="px-3 py-2 font-mono text-[11px] text-slate-100 break-all">
                            {defangForDisplay(String(f.indicator || ''))}
                          </td>
                          <td className="px-3 py-2 text-slate-300">{String(f.type || '')}</td>
                          <td className="px-3 py-2 font-mono text-cyan-300">
                            {String(f.confidence ?? 0)}%
                          </td>
                          <td className="px-3 py-2 text-rose-300">{String(f.actor || '—')}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Recommendations */}
              <div className="space-y-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-400">
                  Recommended Mitigations
                </h3>
                <ol className="list-decimal space-y-1.5 pl-5 text-xs leading-relaxed text-slate-200">
                  {activeBrief.recommendations.map((rec, i) => (
                    <li key={i}>{rec}</li>
                  ))}
                </ol>
              </div>

              {activeBrief.analyst_notes && (
                <div className="rounded-lg border border-slate-800 bg-obsidian-950 p-3.5 text-xs text-slate-300">
                  <div className="mb-1 text-[10px] font-semibold uppercase text-slate-500">
                    Analyst Notes
                  </div>
                  {activeBrief.analyst_notes}
                </div>
              )}
            </article>
          )}
        </div>
      </div>
    </div>
  );
};
