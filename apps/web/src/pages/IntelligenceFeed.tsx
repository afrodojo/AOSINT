import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Database,
  Download,
  FileText,
  Filter,
  RefreshCw,
  Search,
  ShieldAlert,
  Sparkles,
  X,
} from 'lucide-react';
import type { ObservableType, StoredObservableRecord } from '@aosint/core';
import {
  AosintApiClient,
  ObservableQueryParams,
  triggerFileDownload,
} from '../lib/apiClient';
import { defangForDisplay } from '../lib/defang';

interface IntelligenceFeedProps {
  client: AosintApiClient;
  selectedIds: string[];
  onToggleSelect: (id: string) => void;
  onSelectMany: (ids: string[]) => void;
  onClearSelection: () => void;
  onGenerateBriefFromSelection: () => void;
}

const CATEGORY_TABS: { label: string; value: ObservableType | '' }[] = [
  { label: 'All Intel', value: '' },
  { label: 'Ransomware', value: 'ransomware-leak' },
  { label: 'Credential Theft', value: 'credential-breach' },
  { label: 'Infrastructure (IP)', value: 'ipv4-addr' },
  { label: 'Vulnerabilities', value: 'vulnerability' },
];

function confidenceColor(score: number): string {
  if (score >= 85) return 'bg-rose-500/20 text-rose-300 border-rose-500/40';
  if (score >= 70) return 'bg-amber-500/20 text-amber-300 border-amber-500/40';
  if (score >= 45) return 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40';
  return 'bg-slate-700/50 text-slate-300 border-slate-600';
}

function typeBadgeColor(type: ObservableType): string {
  switch (type) {
    case 'ransomware-leak':
      return 'bg-rose-500/15 text-rose-300 border-rose-500/30';
    case 'credential-breach':
      return 'bg-amber-500/15 text-amber-300 border-amber-500/30';
    case 'vulnerability':
      return 'bg-purple-500/15 text-purple-300 border-purple-500/30';
    default:
      return 'bg-sky-500/15 text-sky-300 border-sky-500/30';
  }
}

export const IntelligenceFeed: React.FC<IntelligenceFeedProps> = ({
  client,
  selectedIds,
  onToggleSelect,
  onSelectMany,
  onClearSelection,
  onGenerateBriefFromSelection,
}) => {
  const [items, setItems] = useState<StoredObservableRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);

  // Filters
  const [typeFilter, setTypeFilter] = useState<ObservableType | ''>('');
  const [actorFilter, setActorFilter] = useState('');
  const [tagFilter, setTagFilter] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [minConfidence, setMinConfidence] = useState(0);
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [spatialOnly, setSpatialOnly] = useState(false);

  // Inspector & clipboard state
  const [inspected, setInspected] = useState<StoredObservableRecord | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const buildQueryParams = useCallback((): ObservableQueryParams => {
    return {
      type: typeFilter || undefined,
      actor: actorFilter.trim() || undefined,
      tag: tagFilter.trim() || undefined,
      q: searchQuery.trim() || undefined,
      minConfidence: minConfidence > 0 ? minConfidence : undefined,
      limit: 100,
      sort: 'timestamp',
      order: 'desc',
    };
  }, [typeFilter, actorFilter, tagFilter, searchQuery, minConfidence]);

  const loadFeed = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await client.queryObservables(buildQueryParams());
      setItems(res.items);
      setTotal(res.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load intelligence feed.');
    } finally {
      setLoading(false);
    }
  }, [client, buildQueryParams]);

  useEffect(() => {
    loadFeed();
  }, [loadFeed]);

  useEffect(() => {
    if (!autoRefresh) return;
    const id = setInterval(loadFeed, 15000);
    return () => clearInterval(id);
  }, [autoRefresh, loadFeed]);

  const handleCopyDefanged = async (record: StoredObservableRecord, e: React.MouseEvent) => {
    e.stopPropagation();
    const safe = defangForDisplay(record.indicator);
    await navigator.clipboard.writeText(safe);
    setCopiedId(record.id);
    setTimeout(() => setCopiedId(null), 1500);
  };

  const handleExport = async (format: 'json' | 'stix21') => {
    try {
      const res = await client.downloadExport(
        format,
        buildQueryParams(),
        selectedIds.length > 0 ? selectedIds : undefined
      );
      triggerFileDownload(res.filename, res.content, res.contentType);
      setStatusBanner(
        `Exported ${selectedIds.length > 0 ? selectedIds.length : items.length} observables as ${format.toUpperCase()}.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Export failed.');
    }
  };

  const handleSyncFeeds = async () => {
    setSyncing(true);
    setError(null);
    setStatusBanner(null);
    try {
      const summary = await client.triggerFeedSync();
      setStatusBanner(
        `Feed sync complete: ${summary.created} created, ${summary.updated} deduplicated/boosted.`
      );
      await loadFeed();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Feed sync failed.');
    } finally {
      setSyncing(false);
    }
  };

  const handleSeedDemo = async () => {
    setSyncing(true);
    setError(null);
    try {
      await client.ingestObservables({
        format: 'ransomwatch',
        posts: [
          {
            post_title: 'Meridian Logistics Holdings',
            group_name: 'lockbit3',
            discovered: new Date().toISOString(),
            description: 'Archive posted at http://lockbit7z2jwcskx.onion/post/meridian-holdings',
            website: 'meridianlogistics.example',
            post_url: 'http://lockbit7z2jwcskx.onion/post/meridian-holdings',
            country: 'US',
            activity: 'Transportation',
          },
          {
            post_title: 'Helios Biotech Labs',
            group_name: 'blackcat',
            discovered: new Date(Date.now() - 3600_000).toISOString(),
            website: 'heliosbiotech.example',
            post_url: 'http://alphvmmm27o3abo.onion/victims/helios',
            country: 'DE',
            activity: 'Healthcare',
          },
        ],
      });

      await client.ingestObservables({
        format: 'dehashed',
        target: 'ops-admin@meridianlogistics.example',
        entries: [
          {
            email: 'ops-admin@meridianlogistics.example',
            username: 'ops_admin',
            password: 'RedactedSyntheticPasswordValue!',
            hashed_password: '$2b$10$syntheticHashStrippedAtIngestion',
            ip_address: '198.51.100.24',
            database_name: 'LogisticsPortal2026',
            verified: true,
          },
        ],
      });

      setStatusBanner(
        'Ingested sample Ransomwatch + Credential Breach metadata (all .onion URLs defanged, passwords scrubbed).'
      );
      await loadFeed();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sample ingestion failed.');
    } finally {
      setSyncing(false);
    }
  };

  const extractCoordinates = (meta?: Record<string, unknown> | null): string | null => {
    if (!meta || typeof meta !== 'object') return null;
    const coords = meta.coordinates as { lat?: unknown; lon?: unknown } | undefined;
    if (coords && typeof coords.lat === 'number' && typeof coords.lon === 'number') {
      return `${coords.lat.toFixed(4)}, ${coords.lon.toFixed(4)}`;
    }
    return null;
  };

  const visibleItems = spatialOnly
    ? items.filter(
        (obs) =>
          obs.source === 'gods-eye-view' ||
          (Array.isArray(obs.sources) && obs.sources.includes('gods-eye-view')) ||
          (Array.isArray(obs.tags) && obs.tags.includes('spatial-intel'))
      )
    : items;

  const allVisibleSelected =    items.length > 0 && items.every((item) => selectedIds.includes(item.id));

  const toggleAllVisible = () => {
    if (allVisibleSelected) {
      onClearSelection();
    } else {
      onSelectMany(items.map((item) => item.id));
    }
  };

  return (
    <div className="space-y-5">
      {/* Header Row */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-white">Live Intelligence Feed</h1>
          <p className="text-sm text-slate-400">
            Normalized STIX-inspired observables Â· Deduplicated in Supabase Â· All URLs strictly defanged
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={handleSeedDemo}
            disabled={syncing}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-obsidian-800 px-3 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/50 hover:text-cyan-300 disabled:opacity-50"
          >
            <Sparkles className="h-3.5 w-3.5 text-cyan-400" />
            Seed Sample Intel
          </button>

          <button
            onClick={handleSyncFeeds}
            disabled={syncing}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-2 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${syncing ? 'animate-spin' : ''}`} />
            Sync Feeds Now
          </button>

          <button
            onClick={() => handleExport('json')}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-obsidian-800 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" />
            JSON
          </button>

          <button
            onClick={() => handleExport('stix21')}
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20"
          >
            <Download className="h-3.5 w-3.5" />
            STIX 2.1
          </button>
        </div>
      </div>

      {/* Category Tabs & Multi-Facet Filter Bar */}
      <div className="rounded-xl border border-slate-800 bg-obsidian-900 p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap gap-1.5">
            {CATEGORY_TABS.map((tab) => (
              <button
                key={tab.label}
                onClick={() => setTypeFilter(tab.value)}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  typeFilter === tab.value
                    ? 'bg-cyan-500 text-slate-950'
                    : 'bg-obsidian-800 text-slate-300 hover:bg-slate-800 hover:text-white'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-400">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
              className="rounded border-slate-600 bg-obsidian-950 text-cyan-500 focus:ring-cyan-500"
            />
            Live Poll (15s)
          </label>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search indicator, breach, metadata..."
              className="w-full rounded-lg border border-slate-700 bg-obsidian-950 py-2 pl-9 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="relative">
            <ShieldAlert className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
            <input
              type="text"
              value={actorFilter}
              onChange={(e) => setActorFilter(e.target.value)}
              placeholder="Threat actor (e.g. lockbit3)"
              className="w-full rounded-lg border border-slate-700 bg-obsidian-950 py-2 pl-9 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="relative">
            <Filter className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
            <input
              type="text"
              value={tagFilter}
              onChange={(e) => setTagFilter(e.target.value)}
              placeholder="Tags (comma-separated)"
              className="w-full rounded-lg border border-slate-700 bg-obsidian-950 py-2 pl-9 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="flex flex-col justify-center rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-1.5">
            <div className="flex items-center justify-between text-[11px] text-slate-400">
              <span>Min Confidence</span>
              <span className="font-mono font-semibold text-cyan-400">{minConfidence}%</span>
            </div>
            <input
              type="range"
              min={0}
              max={100}
              step={5}
              value={minConfidence}
              onChange={(e) => setMinConfidence(Number(e.target.value))}
              className="mt-1 h-1.5 w-full cursor-pointer accent-cyan-500"
            />
          </div>
        </div>
      </div>

      {/* Banners */}
      {statusBanner && (
        <div className="flex items-center justify-between rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-4 py-2.5 text-xs text-cyan-200">
          <span>{statusBanner}</span>
          <button onClick={() => setStatusBanner(null)} className="text-cyan-400 hover:text-white">
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {error && (
        <div className="flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Bulk Selection Bar */}
      {selectedIds.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-cyan-500/40 bg-cyan-950/40 px-4 py-3">
          <div className="text-xs font-medium text-cyan-200">
            <span className="font-bold text-white">{selectedIds.length}</span> observable
            {selectedIds.length === 1 ? '' : 's'} selected
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={onGenerateBriefFromSelection}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
            >
              <FileText className="h-3.5 w-3.5" />
              Generate Threat Brief
            </button>
            <button
              onClick={() => handleExport('stix21')}
              className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20"
            >
              <Download className="h-3.5 w-3.5" />
              Export Selected STIX 2.1
            </button>
            <button
              onClick={onClearSelection}
              className="rounded-lg px-2.5 py-1.5 text-xs text-slate-400 hover:text-white"
            >
              Clear
            </button>
          </div>
        </div>
      )}

      {/* Observables Table */}
      <div className="overflow-hidden rounded-xl border border-slate-800 bg-obsidian-900">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-obsidian-950/70 text-[11px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="w-10 px-4 py-3">
                  <input
                    type="checkbox"
                    checked={allVisibleSelected}
                    onChange={toggleAllVisible}
                    className="rounded border-slate-600 bg-obsidian-950 text-cyan-500"
                  />
                </th>
                <th className="px-4 py-3">Indicator (Defanged)</th>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Actor / Source</th>
                <th className="px-4 py-3">Confidence</th>
                <th className="px-4 py-3">Sightings</th>
                <th className="px-4 py-3">Last Seen</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {loading && visibleItems.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center text-slate-400">
                    Loading normalized threat intelligence...
                  </td>
                </tr>
              ) : visibleItems.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center">
                    <Database className="mx-auto mb-2 h-8 w-8 text-slate-600" />
                    <p className="text-sm font-medium text-slate-300">No observables match your filters</p>
                    <p className="mt-1 text-xs text-slate-500">
                      Click &ldquo;Seed Sample Intel&rdquo; or &ldquo;Sync Feeds Now&rdquo; to ingest live threat intelligence.
                    </p>
                  </td>
                </tr>
              ) : (
                visibleItems.map((obs) => {
                  const safeIndicator = defangForDisplay(obs.indicator);
                  const isSelected = selectedIds.includes(obs.id);
                  const actor = obs.actor || (typeof obs.metadata?.actor === 'string' ? obs.metadata.actor : null);

                  return (
                    <tr
                      key={obs.id}
                      onClick={() => setInspected(obs)}
                      className={`cursor-pointer transition hover:bg-obsidian-800/70 ${
                        isSelected ? 'bg-cyan-500/5' : ''
                      }`}
                    >
                      <td className="px-4 py-3" onClick={(e) => e.stopPropagation()}>
                        <input
                          type="checkbox"
                          checked={isSelected}
                          onChange={() => onToggleSelect(obs.id)}
                          className="rounded border-slate-600 bg-obsidian-950 text-cyan-500"
                        />
                      </td>
                      <td className="max-w-md px-4 py-3">
                        <div className="flex items-center gap-2">
                          {/* OPSEC Rule 4: Strictly non-clickable span, never <a> */}
                                                  <span
                            className="truncate font-mono text-xs text-slate-100"
                            title={safeIndicator}
                          >
                            {safeIndicator}
                          </span>
                          {extractCoordinates(obs.metadata) && (
                            <span className="shrink-0 rounded bg-cyan-500/15 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                              {extractCoordinates(obs.metadata)}
                            </span>
                          )}
                          <button
                            onClick={(e) => handleCopyDefanged(obs, e)}
                            title="Copy defanged indicator"
                            className="shrink-0 rounded p-1 text-slate-500 hover:bg-slate-700/60 hover:text-cyan-300"
                          >
                            {copiedId === obs.id ? (
                              <Check className="h-3.5 w-3.5 text-emerald-400" />
                            ) : (
                              <Copy className="h-3.5 w-3.5" />
                            )}
                          </button>
                        </div>
                        {obs.tags.length > 0 && (
                          <div className="mt-1 flex flex-wrap gap-1">
                            {obs.tags.slice(0, 4).map((tag) => (
                              <span
                                key={tag}
                                className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-400"
                              >
                                #{tag}
                              </span>
                            ))}
                          </div>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3">
                        <span
                          className={`inline-flex rounded-md border px-2 py-0.5 text-[11px] font-medium ${typeBadgeColor(obs.type)}`}
                        >
                          {obs.type}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3">
                        {actor && (
                          <div className="font-medium text-rose-300">{actor}</div>
                        )}
                        <div className="text-[11px] text-slate-400">
                          {(obs.sources || [obs.source]).join(', ')}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3">
                        <span
                          className={`inline-flex rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold ${confidenceColor(obs.confidence)}`}
                        >
                          {obs.confidence}%
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-slate-300">
                        Ã—{obs.sighting_count || 1}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-slate-400">
                        {new Date(obs.last_seen || obs.timestamp).toLocaleString()}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
        <div className="flex items-center justify-between border-t border-slate-800 px-4 py-2.5 text-xs text-slate-500">
          <span>
            Showing {items.length} of {total} observables
          </span>
          <span>OPSEC Mode: URL Defanging Active Â· Zero Plaintext Credentials</span>
        </div>
      </div>

      {/* Slide-Over Observable Detail Inspector */}
      {inspected && (
        <div className="fixed inset-0 z-40 flex justify-end bg-black/60 backdrop-blur-sm">
          <div className="flex h-full w-full max-w-xl flex-col border-l border-slate-800 bg-obsidian-900 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
              <div>
                <h3 className="text-sm font-semibold text-white">Observable Inspector</h3>
                <p className="mt-0.5 font-mono text-xs text-cyan-400 break-all">
                  {defangForDisplay(inspected.indicator)}
                </p>
              </div>
              <button
                onClick={() => setInspected(null)}
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="flex-1 space-y-5 overflow-y-auto p-5 text-xs">
              <div className="grid grid-cols-3 gap-3">
                <div className="rounded-lg border border-slate-800 bg-obsidian-950 p-3">
                  <div className="text-[10px] uppercase text-slate-500">Confidence</div>
                  <div className="mt-1 font-mono text-lg font-bold text-white">
                    {inspected.confidence}%
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-obsidian-950 p-3">
                  <div className="text-[10px] uppercase text-slate-500">Sightings</div>
                  <div className="mt-1 font-mono text-lg font-bold text-cyan-400">
                    Ã—{inspected.sighting_count || 1}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-obsidian-950 p-3">
                  <div className="text-[10px] uppercase text-slate-500">Type</div>
                  <div className="mt-1 font-medium text-slate-200">{inspected.type}</div>
                </div>
              </div>

              <div>
                <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Structured Metadata (Zero Plaintext Credentials)
                </h4>
                <pre className="max-h-60 overflow-auto rounded-lg border border-slate-800 bg-obsidian-950 p-3 font-mono text-[11px] text-slate-200">
                  {JSON.stringify(inspected.metadata, null, 2)}
                </pre>
              </div>

              <div>
                <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Scrubbed & Defanged Raw Payload
                </h4>
                <pre className="max-h-60 overflow-auto rounded-lg border border-slate-800 bg-obsidian-950 p-3 font-mono text-[11px] text-slate-400">
                  {JSON.stringify(inspected.raw_data, null, 2)}
                </pre>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};


