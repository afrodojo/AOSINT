import React, { useEffect, useState } from 'react';
import { AosintApiClient } from '../lib/apiClient';

type FeedItem = {
  id: string;
  name: string;
  url: string;
  source_tag: string;
  format: string;
  poll_interval_minutes: number;
  enabled: boolean;
  created_at: string;
};

type ConnectorItem = {
  id: string;
  name: string;
  platform: string;
  default_source: string;
  default_confidence: number;
  enabled: boolean;
};

type KeyItem = {
  id: string;
  name: string;
  key_prefix: string;
  scopes: string[];
  rate_limit_rpm: number;
  created_at: string;
  revoked_at?: string;
};

interface FeedsAndConnectorsPanelProps {
  client: AosintApiClient;
}

export const FeedsAndConnectorsPanel: React.FC<FeedsAndConnectorsPanelProps> = ({ client }) => {
  const [feeds, setFeeds] = useState<FeedItem[]>([]);
  const [connectors, setConnectors] = useState<ConnectorItem[]>([]);
  const [keys, setKeys] = useState<KeyItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const [feedName, setFeedName] = useState('');
  const [feedUrl, setFeedUrl] = useState('');
  const [feedTag, setFeedTag] = useState('');

  const [connName, setConnName] = useState('');
  const [connPlatform, setConnPlatform] = useState<'siem' | 'edr' | 'firewall' | 'dns' | 'geospatial' | 'custom'>('firewall');
  const [connSource, setConnSource] = useState('');

  const [keyName, setKeyName] = useState('');
  const [keyScopePreset, setKeyScopePreset] = useState<'write' | 'read-write' | 'export'>('write');
  const [mintedSecret, setMintedSecret] = useState<string | null>(null);

  const loadAll = async () => {
    setLoading(true);
    try {
      const [fRes, cRes, kRes] = await Promise.all([
        client.listFeeds(),
        client.listConnectors(),
        client.listKeys().catch(() => ({ items: [] })),
      ]);
      setFeeds(fRes.items || []);
      setConnectors(cRes.items || []);
      setKeys(kRes.items || []);
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : 'Failed to load feeds, connectors, and keys.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAll();
  }, [client]);

  const handleAddFeed = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!feedName.trim() || !feedUrl.trim()) return;
    setStatusMsg(null);
    try {
      const res = await client.createFeed({
        name: feedName.trim(),
        url: feedUrl.trim(),
        source_tag: feedTag.trim() || undefined,
      });
      setFeedName('');
      setFeedUrl('');
      setFeedTag('');
      setStatusMsg(`Registered feed ${res.item.name} (${res.item.id}).`);
      await loadAll();
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : 'Failed to register feed.');
    }
  };

  const handleTestFeed = async (id: string) => {
    setStatusMsg(`Polling feed ${id}...`);
    try {
      const res = await client.testFeed(id);
      setStatusMsg(`Feed ${id}: parsed ${res.parsed_count}, created ${res.created}, updated ${res.updated}.`);
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : 'Feed test failed.');
    }
  };

  const handleDeleteFeed = async (id: string) => {
    try {
      await client.deleteFeed(id);
      setStatusMsg(`Removed feed ${id}.`);
      await loadAll();
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : 'Delete failed.');
    }
  };

  const handleAddConnector = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!connName.trim()) return;
    setStatusMsg(null);
    try {
      const res = await client.createConnector({
        name: connName.trim(),
        platform: connPlatform,
        default_source: connSource.trim() || undefined,
      });
      setConnName('');
      setConnSource('');
      setStatusMsg(`Registered connector ${res.item.name} (${res.item.id}) -> POST /api/v1/observables/ingest`);
      await loadAll();
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : 'Failed to register connector.');
    }
  };

  const handleMintKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!keyName.trim()) return;
    setStatusMsg(null);
    setMintedSecret(null);
    const scopes =
      keyScopePreset === 'read-write'
        ? ['observables:read', 'observables:write']
        : keyScopePreset === 'export'
          ? ['observables:read', 'exports:read']
          : ['observables:write'];
    try {
      const res = await client.createKey({ name: keyName.trim(), scopes });
      setKeyName('');
      setMintedSecret(res.api_key);
      setStatusMsg(`Issued scoped collector key ${res.name} (${res.key_prefix}...). Copy it now.`);
      await loadAll();
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : 'Failed to mint collector key.');
    }
  };

  const handleRevokeKey = async (id: string) => {
    try {
      await client.revokeKey(id);
      setStatusMsg(`Revoked collector key ${id}.`);
      await loadAll();
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : 'Failed to revoke key.');
    }
  };

  const [bundleMinConfidence, setBundleMinConfidence] = useState<number>(80);
  const [bundleClassification, setBundleClassification] = useState<string>('ENCLAVE-INTERNAL');
  const [bundleFormat, setBundleFormat] = useState<'aosint' | 'stix21'>('aosint');
  const [bundleBusy, setBundleBusy] = useState<boolean>(false);
  const [bundleStatus, setBundleStatus] = useState<{ tone: 'ok' | 'err'; text: string } | null>(null);

  const resolveApiBase = () => {
    const origin = typeof window !== 'undefined' ? window.location.origin : '';
    return `${origin}/api/v1`;
  };

  const handleExportSignedBundle = async () => {
    setBundleBusy(true);
    setBundleStatus(null);
    try {
      const storedKey =
        (typeof localStorage !== 'undefined' &&
          (localStorage.getItem('aosint_api_key') || localStorage.getItem('AOSINT_API_KEY'))) ||
        '';
      const res = await fetch(`${resolveApiBase()}/observables/export-bundle`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(storedKey ? { 'X-API-Key': storedKey } : {}),
        },
        body: JSON.stringify({
          format: bundleFormat,
          min_confidence: bundleMinConfidence,
          classification_label: bundleClassification.trim() || 'ENCLAVE-INTERNAL',
          limit: 2000,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data?.message || `Export failed (HTTP ${res.status})`);
      }

      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = bundleFormat === 'stix21' ? `aosint-stix21-${data.x_aosint_provenance?.bundle_id || Date.now()}.json` : `aosint-bundle-${data.bundle_id || Date.now()}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);

      setBundleStatus({
        tone: 'ok',
        text: `Exported ${bundleFormat === 'stix21' ? `${data.x_aosint_provenance?.observable_count ?? 0} STIX 2.1 indicators (${data.id})` : `${data.observable_count} indicators (${data.bundle_id})`} signed with HMAC-SHA256.`,
      });
    } catch (err) {
      setBundleStatus({
        tone: 'err',
        text: err instanceof Error ? err.message : 'Failed to export signed indicator bundle.',
      });
    } finally {
      setBundleBusy(false);
    }
  };

  const handleImportSignedBundle = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;

    setBundleBusy(true);
    setBundleStatus(null);
    try {
      const rawText = await file.text();
      const parsed = JSON.parse(rawText);
      const storedKey =
        (typeof localStorage !== 'undefined' &&
          (localStorage.getItem('aosint_api_key') || localStorage.getItem('AOSINT_API_KEY'))) ||
        '';
      const res = await fetch(`${resolveApiBase()}/observables/import-bundle`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(storedKey ? { 'X-API-Key': storedKey } : {}),
        },
        body: JSON.stringify(parsed),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data?.message || `Import rejected (HTTP ${res.status})`);
      }

      setBundleStatus({
        tone: 'ok',
        text: `Verified & imported ${data.ingested} indicators (${data.created} new, ${data.updated} updated) from ${data.origin_tenant_id || 'enclave'}.`,
      });
    } catch (err) {
      setBundleStatus({
        tone: 'err',
        text: err instanceof Error ? err.message : 'Bundle verification or import failed.',
      });
    } finally {
      setBundleBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">Custom Feeds &amp; Infrastructure APIs</h2>
          <p className="text-xs text-slate-400">
            Register external JSON/IOC feeds for scheduled sync, configure SIEM/EDR/firewall connectors, and issue scoped collector API keys.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadAll()}
          disabled={loading}
          className="rounded border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
        >
          {loading ? 'Refreshing...' : 'Refresh'}
        </button>
      </div>

      {statusMsg && (
        <div className="rounded border border-cyan-800/60 bg-cyan-950/40 px-3 py-2 text-xs text-cyan-200">
          {statusMsg}
        </div>
      )}

      {mintedSecret && (
        <div className="rounded border border-amber-600/70 bg-amber-950/40 p-3 space-y-1.5">
          <div className="text-xs font-semibold text-amber-300">
            New Collector API Key (shown once — store in your SIEM/EDR/Firewall secret manager):
          </div>
          <div className="flex items-center justify-between gap-2 rounded bg-slate-950 px-3 py-2 font-mono text-xs text-emerald-300">
            <span className="break-all">{mintedSecret}</span>
            <button
              type="button"
              onClick={() => void navigator.clipboard?.writeText(mintedSecret)}
              className="shrink-0 rounded border border-slate-700 bg-slate-800 px-2 py-1 text-[11px] text-slate-200 hover:bg-slate-700"
            >
              Copy
            </button>
          </div>
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 space-y-4">
          <h3 className="text-sm font-semibold text-slate-200">Custom Threat Feeds</h3>
          <form onSubmit={handleAddFeed} className="space-y-2">
            <input
              type="text"
              placeholder="Feed Name (e.g. Internal C2 IP Feed)"
              value={feedName}
              onChange={(e) => setFeedName(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100"
            />
            <input
              type="url"
              placeholder="https://example.com/indicators.json"
              value={feedUrl}
              onChange={(e) => setFeedUrl(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100"
            />
            <div className="flex gap-2">
              <input
                type="text"
                placeholder="Source tag (optional)"
                value={feedTag}
                onChange={(e) => setFeedTag(e.target.value)}
                className="flex-1 rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100"
              />
              <button
                type="submit"
                className="rounded bg-cyan-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-cyan-500"
              >
                Add Feed
              </button>
            </div>
          </form>

          <div className="divide-y divide-slate-800">
            {feeds.length === 0 ? (
              <p className="py-3 text-xs text-slate-500">No custom feeds registered yet.</p>
            ) : (
              feeds.map((f) => (
                <div key={f.id} className="flex items-center justify-between gap-2 py-2.5 text-xs">
                  <div className="min-w-0">
                    <div className="font-medium text-slate-200 truncate">{f.name}</div>
                    <div className="text-slate-400 truncate">{f.source_tag} • {f.url}</div>
                  </div>
                  <div className="flex shrink-0 gap-1.5">
                    <button
                      type="button"
                      onClick={() => void handleTestFeed(f.id)}
                      className="rounded border border-emerald-700/70 bg-emerald-950/50 px-2 py-1 text-[11px] text-emerald-300 hover:bg-emerald-900/50"
                    >
                      Test &amp; Ingest
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleDeleteFeed(f.id)}
                      className="rounded border border-rose-800/70 bg-rose-950/40 px-2 py-1 text-[11px] text-rose-300 hover:bg-rose-900/40"
                    >
                      Delete
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 space-y-4">
          <h3 className="text-sm font-semibold text-slate-200">Infrastructure API Connectors</h3>
          <form onSubmit={handleAddConnector} className="space-y-2">
            <input
              type="text"
              placeholder="Connector Name (e.g. Edge Firewall / SIEM Relay)"
              value={connName}
              onChange={(e) => setConnName(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100"
            />
            <div className="flex gap-2">
              <select
                value={connPlatform}
                onChange={(e) => setConnPlatform(e.target.value as typeof connPlatform)}
                className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
              >
                <option value="firewall">Firewall</option>
                <option value="siem">SIEM</option>
                <option value="edr">EDR</option>
                <option value="dns">DNS</option>
                <option value="geospatial">Geospatial</option>
                <option value="custom">Custom</option>
              </select>
              <input
                type="text"
                placeholder="Default source tag (e.g. infra-firewall)"
                value={connSource}
                onChange={(e) => setConnSource(e.target.value)}
                className="flex-1 rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100"
              />
              <button
                type="submit"
                className="rounded bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-500"
              >
                Register
              </button>
            </div>
          </form>

          <div className="rounded border border-slate-800 bg-slate-950 p-2.5 text-[11px] text-slate-300 font-mono overflow-x-auto">
            POST {typeof window !== 'undefined' ? window.location.origin : ''}/api/v1/observables/ingest
          </div>

          <div className="divide-y divide-slate-800">
            {connectors.length === 0 ? (
              <p className="py-3 text-xs text-slate-500">No infrastructure connectors registered yet.</p>
            ) : (
              connectors.map((c) => (
                <div key={c.id} className="flex items-center justify-between py-2 text-xs">
                  <div>
                    <div className="font-medium text-slate-200">{c.name}</div>
                    <div className="text-slate-400">{c.platform} • source: {c.default_source}</div>
                  </div>
                  <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-cyan-300">{c.id}</span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-200">Scoped Collector API Keys</h3>
          <p className="text-xs text-slate-400">
            Issue least-privilege API keys for external infrastructure collectors without sharing your primary tenant admin key.
          </p>
        </div>

        <form onSubmit={handleMintKey} className="flex flex-wrap gap-2">
          <input
            type="text"
            placeholder="Collector Name (e.g. Splunk Forwarder / Palo Alto Firewall)"
            value={keyName}
            onChange={(e) => setKeyName(e.target.value)}
            className="min-w-[220px] flex-1 rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100"
          />
          <select
            value={keyScopePreset}
            onChange={(e) => setKeyScopePreset(e.target.value as typeof keyScopePreset)}
            className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
          >
            <option value="write">Ingest Only (observables:write)</option>
            <option value="read-write">Ingest + Query (observables:read, observables:write)</option>
            <option value="export">STIX / JSON Export (observables:read, exports:read)</option>
          </select>
          <button
            type="submit"
            className="rounded bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500"
          >
            Mint Collector Key
          </button>
        </form>

        <div className="divide-y divide-slate-800">
          {keys.length === 0 ? (
            <p className="py-2 text-xs text-slate-500">No collector keys issued yet.</p>
          ) : (
            keys.map((k) => (
              <div key={k.id} className="flex items-center justify-between gap-2 py-2 text-xs">
                <div>
                  <div className="font-medium text-slate-200">
                    {k.name}{' '}
                    <span className="font-mono text-[11px] text-slate-400">({k.key_prefix}...)</span>
                  </div>
                  <div className="text-slate-400">
                    Scopes: {k.scopes.join(', ')} • {k.revoked_at ? `Revoked ${k.revoked_at}` : 'Active'}
                  </div>
                </div>
                {!k.revoked_at && (
                  <button
                    type="button"
                    onClick={() => void handleRevokeKey(k.id)}
                    className="rounded border border-rose-800/70 bg-rose-950/40 px-2.5 py-1 text-[11px] text-rose-300 hover:bg-rose-900/40"
                  >
                    Revoke
                  </button>
                )}
              </div>
            ))
          )}
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Cross-Domain Air-Gap Bundle Transfer
            </h3>
            <p className="text-xs text-slate-400">
              Export or ingest HMAC-SHA256 signed JSON indicator packs for sneakernet / data-diode transfer between disconnected enclaves.
            </p>
          </div>
          <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 text-[11px] font-medium text-cyan-300">
            HMAC-SHA256 Verified
          </span>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
          <label className="block text-xs text-slate-300">
            Min Confidence (%)
            <input
              type="number"
              min={0}
              max={100}
              value={bundleMinConfidence}
              onChange={(e) => setBundleMinConfidence(Math.max(0, Math.min(100, Number(e.target.value) || 0)))}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </label>

          <label className="block text-xs text-slate-300">
            Classification Label
            <input
              type="text"
              value={bundleClassification}
              onChange={(e) => setBundleClassification(e.target.value)}
              placeholder="ENCLAVE-INTERNAL"
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </label>

                    <label className="block text-xs text-slate-300">
            Bundle Format
            <select
              value={bundleFormat}
              onChange={(e) => setBundleFormat(e.target.value as 'aosint' | 'stix21')}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              <option value="aosint">Signed AOSINT JSON</option>
              <option value="stix21">STIX 2.1 Bundle (TIP/SIEM)</option>
            </select>
          </label>

          <div className="flex flex-wrap items-end gap-2">
            <button
              type="button"
              disabled={bundleBusy}
              onClick={handleExportSignedBundle}
              className="rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
            >
              {bundleBusy ? 'Working...' : 'Export Signed Bundle'}
            </button>

            <label className="cursor-pointer rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/60 hover:text-white">
              Import Bundle (.json)
              <input
                type="file"
                accept=".json,application/json"
                disabled={bundleBusy}
                onChange={handleImportSignedBundle}
                className="hidden"
              />
            </label>
          </div>
        </div>

        {bundleStatus && (
          <div
            className={`rounded-lg border px-3 py-2 text-xs ${
              bundleStatus.tone === 'ok'
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                : 'border-rose-500/40 bg-rose-500/10 text-rose-300'
            }`}
          >
            {bundleStatus.text}
          </div>
        )}
      </div>
    </div>
  );
};



