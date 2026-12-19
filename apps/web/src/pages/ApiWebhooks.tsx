import React, { useCallback, useEffect, useState } from 'react';
import {
  Check,
  Copy,
  KeyRound,
  Plus,
  Send,
  Terminal,
  Trash2,
  Webhook,
  AlertTriangle,
} from 'lucide-react';
import type { ApiKeyScope, WebhookDeliveryRecord, WebhookEventType } from '@aosint/core';
import {
  API_BASE_URL,
  AosintApiClient,
  CreatedApiKeyResponse,
  CreatedWebhookResponse,
  MaskedApiKey,
  MaskedWebhook,
} from '../lib/apiClient';

interface ApiWebhooksProps {
  client: AosintApiClient;
}

const ALL_SCOPES: { id: ApiKeyScope; label: string }[] = [
  { id: 'observables:read', label: 'Read Observables' },
  { id: 'observables:write', label: 'Ingest Observables' },
  { id: 'exports:read', label: 'Export JSON / STIX 2.1' },
  { id: 'webhooks:manage', label: 'Manage Webhooks' },
  { id: 'briefs:write', label: 'Generate Threat Briefs' },
  { id: 'keys:manage', label: 'Manage API Keys' },
];

const ALL_EVENTS: WebhookEventType[] = [
  'observable.high_confidence',
  'observable.created',
  'observable.confidence_increased',
];

export const ApiWebhooks: React.FC<ApiWebhooksProps> = ({ client }) => {
  const [keys, setKeys] = useState<MaskedApiKey[]>([]);
  const [webhooks, setWebhooks] = useState<MaskedWebhook[]>([]);
  const [error, setError] = useState<string | null>(null);

  // Create API key state
  const [keyName, setKeyName] = useState('');
  const [keyScopes, setKeyScopes] = useState<ApiKeyScope[]>(['observables:read', 'exports:read']);
  const [newlyCreatedKey, setNewlyCreatedKey] = useState<CreatedApiKeyResponse | null>(null);

  // Create Webhook state
  const [whName, setWhName] = useState('');
  const [whUrl, setWhUrl] = useState('');
  const [whMinConf, setWhMinConf] = useState(80);
  const [whEvents, setWhEvents] = useState<WebhookEventType[]>(['observable.high_confidence']);
  const [whTags, setWhTags] = useState('');
  const [newlyCreatedWebhook, setNewlyCreatedWebhook] = useState<CreatedWebhookResponse | null>(null);

  // Delivery test feedback
  const [testResults, setTestResults] = useState<Record<string, WebhookDeliveryRecord>>({});
  const [testingId, setTestingId] = useState<string | null>(null);

  // cURL examples
  const [curlTab, setCurlTab] = useState<'query' | 'ransomware' | 'stix' | 'ingest'>('query');
  const [copiedToken, setCopiedToken] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setError(null);
    try {
      const [kRes, wRes] = await Promise.all([client.listApiKeys(), client.listWebhooks()]);
      setKeys(kRes.items);
      setWebhooks(wRes.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load API keys and webhooks.');
    }
  }, [client]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const copyText = async (id: string, text: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedToken(id);
    setTimeout(() => setCopiedToken(null), 1600);
  };

  const handleCreateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!keyName.trim() || keyScopes.length === 0) return;
    setError(null);
    try {
      const created = await client.createApiKey({
        name: keyName.trim(),
        scopes: keyScopes,
        mode: 'live',
      });
      setNewlyCreatedKey(created);
      setKeyName('');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create API key.');
    }
  };

  const handleRevokeKey = async (id: string) => {
    try {
      await client.revokeApiKey(id);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke key.');
    }
  };

  const handleCreateWebhook = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!whName.trim() || !whUrl.trim()) return;
    setError(null);
    try {
      const created = await client.createWebhook({
        name: whName.trim(),
        url: whUrl.trim(),
        events: whEvents,
        min_confidence: whMinConf,
        filter_tags: whTags
          .split(',')
          .map((t) => t.trim())
          .filter(Boolean),
      });
      setNewlyCreatedWebhook(created);
      setWhName('');
      setWhUrl('');
      setWhTags('');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to register webhook.');
    }
  };

  const handleTestWebhook = async (id: string) => {
    setTestingId(id);
    setError(null);
    try {
      const res = await client.testWebhook(id);
      setTestResults((prev) => ({ ...prev, [id]: res.delivery }));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Webhook test failed.');
    } finally {
      setTestingId(null);
    }
  };

  const handleToggleWebhook = async (wh: MaskedWebhook) => {
    try {
      await client.updateWebhook(wh.id, { active: !wh.active });
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update webhook.');
    }
  };

  const handleDeleteWebhook = async (id: string) => {
    try {
      await client.deleteWebhook(id);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete webhook.');
    }
  };

  const origin =
    API_BASE_URL.startsWith('http')
      ? API_BASE_URL
      : `${window.location.origin}${API_BASE_URL}`;

  const curlSnippets: Record<typeof curlTab, string> = {
    query: `curl -s "${origin}/observables?minConfidence=80&limit=50" \\\n  -H "X-API-Key: <YOUR_AOSINT_API_KEY>"`,
    ransomware: `curl -s "${origin}/observables?type=ransomware-leak&actor=lockbit3" \\\n  -H "X-API-Key: <YOUR_AOSINT_API_KEY>"`,
    stix: `curl -s "${origin}/exports/observables?format=stix21&minConfidence=75" \\\n  -H "X-API-Key: <YOUR_AOSINT_API_KEY>" \\\n  -o aosint-feed.stix.json`,
    ingest: `curl -s -X POST "${origin}/observables/ingest" \\\n  -H "X-API-Key: <YOUR_AOSINT_API_KEY>" \\\n  -H "Content-Type: application/json" \\\n  -d '{"format":"ransomwatch","posts":[{"post_title":"Acme Corp","group_name":"lockbit3","post_url":"http://example.onion/acme"}]}'`,
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-white">API &amp; Webhook Management</h1>
        <p className="text-sm text-slate-400">
          Provision tenant-scoped X-API-Key credentials, copy SIEM cURL templates, and test signed outbound webhooks.
        </p>
      </div>

      {error && (
        <div className="flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* 1. API Keys Section */}
      <section className="rounded-xl border border-slate-800 bg-obsidian-900 p-5 space-y-4">
        <div className="flex items-center gap-2">
          <KeyRound className="h-4 w-4 text-cyan-400" />
          <h2 className="text-sm font-semibold text-white">Tenant API Keys (X-API-Key)</h2>
        </div>

        {newlyCreatedKey && (
          <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-4 space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-emerald-300">
                New API Key Generated — Copy Now (Shown Once)
              </span>
              <button
                onClick={() => setNewlyCreatedKey(null)}
                className="text-xs text-slate-400 hover:text-white"
              >
                Dismiss
              </button>
            </div>
            <div className="flex items-center gap-2">
              <code className="flex-1 overflow-x-auto rounded bg-obsidian-950 px-3 py-2 font-mono text-xs text-emerald-200">
                {newlyCreatedKey.api_key}
              </code>
              <button
                onClick={() => copyText('new-key', newlyCreatedKey.api_key)}
                className="inline-flex items-center gap-1 rounded-lg bg-emerald-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
              >
                {copiedToken === 'new-key' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                Copy
              </button>
            </div>
          </div>
        )}

        <form onSubmit={handleCreateKey} className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          <div className="lg:col-span-4">
            <label className="mb-1 block text-[11px] uppercase tracking-wider text-slate-400">
              Key Label
            </label>
            <input
              type="text"
              value={keyName}
              onChange={(e) => setKeyName(e.target.value)}
              placeholder="e.g. Splunk SIEM Production"
              className="w-full rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-2 text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              required
            />
          </div>
          <div className="lg:col-span-6">
            <label className="mb-1 block text-[11px] uppercase tracking-wider text-slate-400">
              Scopes
            </label>
            <div className="flex flex-wrap gap-2">
              {ALL_SCOPES.map((s) => {
                const active = keyScopes.includes(s.id);
                return (
                  <button
                    key={s.id}
                    type="button"
                    onClick={() =>
                      setKeyScopes((prev) =>
                        active ? prev.filter((x) => x !== s.id) : [...prev, s.id]
                      )
                    }
                    className={`rounded-md border px-2.5 py-1 text-[11px] transition ${
                      active
                        ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-300'
                        : 'border-slate-700 bg-obsidian-950 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {s.label}
                  </button>
                );
              })}
            </div>
          </div>
          <div className="flex items-end lg:col-span-2">
            <button
              type="submit"
              className="flex w-full items-center justify-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
            >
              <Plus className="h-3.5 w-3.5" />
              Generate Key
            </button>
          </div>
        </form>

        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left text-xs">
            <thead className="bg-obsidian-950/70 text-[11px] uppercase text-slate-400">
              <tr>
                <th className="px-3.5 py-2.5">Name</th>
                <th className="px-3.5 py-2.5">Prefix</th>
                <th className="px-3.5 py-2.5">Scopes</th>
                <th className="px-3.5 py-2.5">Status</th>
                <th className="px-3.5 py-2.5 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {keys.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-3.5 py-6 text-center text-slate-500">
                    No generated API keys yet. Create one above for external SIEM or CI access.
                  </td>
                </tr>
              ) : (
                keys.map((k) => (
                  <tr key={k.id}>
                    <td className="px-3.5 py-2.5 font-medium text-white">{k.name}</td>
                    <td className="px-3.5 py-2.5 font-mono text-cyan-300">{k.key_prefix}••••</td>
                    <td className="px-3.5 py-2.5">
                      <div className="flex flex-wrap gap-1">
                        {k.scopes.map((sc) => (
                          <span key={sc} className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">
                            {sc}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-3.5 py-2.5">
                      {k.revoked_at ? (
                        <span className="rounded-full bg-rose-500/15 px-2 py-0.5 text-[10px] font-medium text-rose-300">
                          Revoked
                        </span>
                      ) : (
                        <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-[10px] font-medium text-emerald-300">
                          Active
                        </span>
                      )}
                    </td>
                    <td className="px-3.5 py-2.5 text-right">
                      {!k.revoked_at && (
                        <button
                          onClick={() => handleRevokeKey(k.id)}
                          className="inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] text-rose-400 hover:bg-rose-500/10"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* 2. Copy-Ready cURL Examples */}
      <section className="rounded-xl border border-slate-800 bg-obsidian-900 p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-white">SIEM &amp; B2B cURL Examples</h2>
          </div>
          <div className="flex gap-1">
            {(
              [
                ['query', 'Query High-Conf'],
                ['ransomware', 'Ransomware Filter'],
                ['stix', 'STIX 2.1 Bundle'],
                ['ingest', 'Push Ingest'],
              ] as const
            ).map(([tabKey, label]) => (
              <button
                key={tabKey}
                onClick={() => setCurlTab(tabKey)}
                className={`rounded-md px-2.5 py-1 text-[11px] font-medium ${
                  curlTab === tabKey
                    ? 'bg-cyan-500 text-slate-950'
                    : 'bg-obsidian-800 text-slate-400 hover:text-white'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="relative">
          <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-obsidian-950 p-4 font-mono text-xs text-cyan-200">
            {curlSnippets[curlTab]}
          </pre>
          <button
            onClick={() => copyText(`curl-${curlTab}`, curlSnippets[curlTab])}
            className="absolute right-3 top-3 inline-flex items-center gap-1 rounded-md border border-slate-700 bg-obsidian-800 px-2.5 py-1 text-[11px] text-slate-200 hover:border-cyan-500/50 hover:text-cyan-300"
          >
            {copiedToken === `curl-${curlTab}` ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-400" /> Copied
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" /> Copy cURL
              </>
            )}
          </button>
        </div>
      </section>

      {/* 3. Outbound Webhooks Section */}
      <section className="rounded-xl border border-slate-800 bg-obsidian-900 p-5 space-y-4">
        <div className="flex items-center gap-2">
          <Webhook className="h-4 w-4 text-cyan-400" />
          <h2 className="text-sm font-semibold text-white">
            Outbound High-Confidence Alert Webhooks (HMAC-SHA-256)
          </h2>
        </div>

        {newlyCreatedWebhook && (
          <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-4 space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-emerald-300">
                Webhook Signing Secret — Save to Verify X-AOSINT-Signature
              </span>
              <button
                onClick={() => setNewlyCreatedWebhook(null)}
                className="text-xs text-slate-400 hover:text-white"
              >
                Dismiss
              </button>
            </div>
            <div className="flex items-center gap-2">
              <code className="flex-1 overflow-x-auto rounded bg-obsidian-950 px-3 py-2 font-mono text-xs text-emerald-200">
                {newlyCreatedWebhook.signing_secret}
              </code>
              <button
                onClick={() => copyText('whsec', newlyCreatedWebhook.signing_secret)}
                className="inline-flex items-center gap-1 rounded-lg bg-emerald-500 px-3 py-2 text-xs font-semibold text-slate-950"
              >
                {copiedToken === 'whsec' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                Copy
              </button>
            </div>
          </div>
        )}

        <form onSubmit={handleCreateWebhook} className="grid grid-cols-1 gap-3 md:grid-cols-12">
          <div className="md:col-span-3">
            <label className="mb-1 block text-[11px] uppercase text-slate-400">Name</label>
            <input
              type="text"
              value={whName}
              onChange={(e) => setWhName(e.target.value)}
              placeholder="SOC PagerDuty / Slack"
              className="w-full rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              required
            />
          </div>
          <div className="md:col-span-4">
            <label className="mb-1 block text-[11px] uppercase text-slate-400">Target HTTPS URL</label>
            <input
              type="url"
              value={whUrl}
              onChange={(e) => setWhUrl(e.target.value)}
              placeholder="https://hooks.example.com/aosint"
              className="w-full rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-2 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
              required
            />
          </div>
          <div className="md:col-span-2">
            <label className="mb-1 block text-[11px] uppercase text-slate-400">
              Min Confidence ({whMinConf}%)
            </label>
            <input
              type="range"
              min={0}
              max={100}
              step={5}
              value={whMinConf}
              onChange={(e) => setWhMinConf(Number(e.target.value))}
              className="mt-2 w-full accent-cyan-500"
            />
          </div>
          <div className="md:col-span-3 flex items-end">
            <button
              type="submit"
              className="flex w-full items-center justify-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
            >
              <Plus className="h-3.5 w-3.5" />
              Register Webhook
            </button>
          </div>

          <div className="md:col-span-7 flex flex-wrap items-center gap-2">
            <span className="text-[11px] uppercase text-slate-500">Events:</span>
            {ALL_EVENTS.map((ev) => {
              const active = whEvents.includes(ev);
              return (
                <button
                  key={ev}
                  type="button"
                  onClick={() =>
                    setWhEvents((prev) =>
                      active && prev.length > 1
                        ? prev.filter((x) => x !== ev)
                        : active
                          ? prev
                          : [...prev, ev]
                    )
                  }
                  className={`rounded-md border px-2 py-0.5 font-mono text-[10px] ${
                    active
                      ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-300'
                      : 'border-slate-700 bg-obsidian-950 text-slate-400'
                  }`}
                >
                  {ev}
                </button>
              );
            })}
          </div>
          <div className="md:col-span-5">
            <input
              type="text"
              value={whTags}
              onChange={(e) => setWhTags(e.target.value)}
              placeholder="Optional tag filters (e.g. ransomware, verified-breach)"
              className="w-full rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-1.5 text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>
        </form>

        <div className="space-y-2.5">
          {webhooks.length === 0 ? (
            <div className="rounded-lg border border-slate-800 bg-obsidian-950/50 px-4 py-6 text-center text-xs text-slate-500">
              No webhooks registered yet. Register an HTTPS endpoint to receive signed high-confidence alerts.
            </div>
          ) : (
            webhooks.map((wh) => {
              const testRes = testResults[wh.id];
              return (
                <div
                  key={wh.id}
                  className="rounded-lg border border-slate-800 bg-obsidian-950/60 p-4 space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-white text-xs">{wh.name}</span>
                        <span
                          className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                            wh.active
                              ? 'bg-emerald-500/15 text-emerald-300'
                              : 'bg-slate-700 text-slate-400'
                          }`}
                        >
                          {wh.active ? 'Active' : 'Paused'}
                        </span>
                        <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                          ≥ {wh.min_confidence}% conf
                        </span>
                      </div>
                      <div className="mt-1 font-mono text-[11px] text-slate-400">{wh.url}</div>
                    </div>

                    <div className="flex items-center gap-2">
                      <button
                        onClick={() => handleTestWebhook(wh.id)}
                        disabled={testingId === wh.id}
                        className="inline-flex items-center gap-1 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1.5 text-[11px] font-medium text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-50"
                      >
                        <Send className="h-3 w-3" />
                        {testingId === wh.id ? 'Testing...' : 'Test Delivery'}
                      </button>
                      <button
                        onClick={() => handleToggleWebhook(wh)}
                        className="rounded-lg border border-slate-700 px-2.5 py-1.5 text-[11px] text-slate-300 hover:bg-slate-800"
                      >
                        {wh.active ? 'Pause' : 'Enable'}
                      </button>
                      <button
                        onClick={() => handleDeleteWebhook(wh.id)}
                        className="rounded-lg p-1.5 text-rose-400 hover:bg-rose-500/10"
                        title="Delete webhook"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>

                  {testRes && (
                    <div
                      className={`rounded-md border px-3 py-2 font-mono text-[11px] ${
                        testRes.success
                          ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                          : 'border-rose-500/40 bg-rose-500/10 text-rose-300'
                      }`}
                    >
                      Test delivery {testRes.success ? 'succeeded' : 'failed'} · HTTP{' '}
                      {testRes.status_code ?? 'ERR'} · {testRes.latency_ms ?? 0}ms
                      {testRes.error ? ` · ${testRes.error}` : ''}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </section>
    </div>
  );
};
