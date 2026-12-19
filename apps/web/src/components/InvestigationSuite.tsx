import React, { useCallback, useEffect, useState } from 'react';
import type { AosintApiClient } from '../lib/apiClient';
import type { TierId } from './PublicPortal';

export interface InvestigationSuiteProps {
  client?: AosintApiClient;
  currentTier: TierId;
  tenantName?: string;
  onRequestUpgrade: () => void;
}

type SuiteTab = 'incidents' | 'apts' | 'evidence' | 'monitoring' | 'scripts_gpo';

interface IncidentItem {
  id: string;
  title: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  status: 'Triage' | 'Containing' | 'Eradicating' | 'Monitoring' | 'Closed';
  aptGroup: string;
  linkedIndicators: string[];
  updatedAt: string;
}

interface AptProfile {
  id: string;
  name: string;
  aliases: string;
  sectors: string[];
  ttps: string[];
  activeIndicators?: number;
  recommendedAction?: string;
}

interface EvidenceRecord {
  id: string;
  incidentId: string;
  artifactName: string;
  kind: string;
  sha256: string;
  collectedBy: string;
  collectedAt: string;
  custodyNote: string;
}

interface MonitorRule {
  id: string;
  name: string;
  targetScope: string;
  minConfidence: number;
  intervalMinutes: number;
  destination: string;
  enabled: boolean;
}

interface ScriptOrGpoPack {
  id: string;
  name: string;
  type: string;
  target: string;
  description?: string;
  codePreview: string;
}

const INITIAL_INCIDENTS: IncidentItem[] = [
  {
    id: 'INC-2026-104',
    title: 'Suspicious C2 & Credential Harvest Attempt on Edge Gateway',
    severity: 'High',
    status: 'Containing',
    aptGroup: 'APT-X / LockBit-Cluster',
    linkedIndicators: ['198[.]51[.]100[.]42', 'auth-sync[.]example[.]com'],
    updatedAt: '2026-12-16 11:40 UTC',
  },
];

const INITIAL_APTS: AptProfile[] = [
  {
    id: 'APT-01',
    name: 'Cobalt Mirage',
    aliases: 'UNC-EMERG-19, Mirage Spider',
    sectors: ['Healthcare', 'Transportation', 'Defense Supply Chain'],
    ttps: ['T1078 Valid Accounts', 'T1566 Spearphishing', 'T1021 Remote Services', 'T1486 Data Encrypted'],
    activeIndicators: 14,
    recommendedAction: 'Enforce MFA/LAPS, block flagged C2 domains/IPs, and run SIEM auth/process hunt.',
  },
];

const INITIAL_EVIDENCE: EvidenceRecord[] = [
  {
    id: 'EVD-9001',
    incidentId: 'INC-2026-104',
    artifactName: 'dns-nxdomain-extract.json',
    kind: 'Network/DNS',
    sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    collectedBy: 'SOC Lead',
    collectedAt: '2026-12-16 11:45 UTC',
    custodyNote: 'Initial chain-of-custody snapshot for Emerging Defense Solutions investigation.',
  },
];

const INITIAL_MONITORS: MonitorRule[] = [
  {
    id: 'MON-01',
    name: 'Watchlist & Ransomwatch Continuous Monitor',
    targetScope: 'tags:watchlist-match,ransomwatch',
    minConfidence: 80,
    intervalMinutes: 15,
    destination: 'Splunk HEC / SIEM / Webhook',
    enabled: true,
  },
];

const INITIAL_PACKS: ScriptOrGpoPack[] = [
  {
    id: 'GPO-01',
    name: 'PowerShell Script Block & Module Logging Baseline',
    type: 'Windows GPO Baseline',
    target: 'Domain Controllers & Workstations',
    description: 'Enables verbose PowerShell logging and transcription for DFIR auditability.',
    codePreview: 'Enable ScriptBlockLogging + ModuleLogging + Transcription for DFIR auditability.',
  },
];

function rankTier(t: TierId): number {
  if (t === 'enterprise') return 3;
  if (t === 'pro') return 2;
  return 1;
}

export const InvestigationSuite: React.FC<InvestigationSuiteProps> = ({
  client,
  currentTier,
  tenantName,
  onRequestUpgrade,
}) => {
  const [tab, setTab] = useState<SuiteTab>('incidents');
  const [incidents, setIncidents] = useState<IncidentItem[]>(INITIAL_INCIDENTS);
  const [apts, setApts] = useState<AptProfile[]>(INITIAL_APTS);
  const [evidence, setEvidence] = useState<EvidenceRecord[]>(INITIAL_EVIDENCE);
  const [monitors, setMonitors] = useState<MonitorRule[]>(INITIAL_MONITORS);
  const [packs, setPacks] = useState<ScriptOrGpoPack[]>(INITIAL_PACKS);

  const [statusBanner, setStatusBanner] = useState<string | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  const [newIncTitle, setNewIncTitle] = useState('');
  const [newIncSeverity, setNewIncSeverity] = useState<IncidentItem['severity']>('High');
  const [newIncApt, setNewIncApt] = useState('Cobalt Mirage');

  const [newEvIncident, setNewEvIncident] = useState('INC-2026-104');
  const [newEvName, setNewEvName] = useState('');
  const [newEvKind, setNewEvKind] = useState('Auth/SIEM Log');
  const [newEvHash, setNewEvHash] = useState('');
  const [newEvNote, setNewEvNote] = useState('');

  const [newPackName, setNewPackName] = useState('');
  const [newPackType, setNewPackType] = useState('PowerShell Script');
  const [newPackTarget, setNewPackTarget] = useState('Windows Endpoints');
  const [newPackCode, setNewPackCode] = useState('');

  const hasProAccess = rankTier(currentTier) >= rankTier('pro');
  const hasEnterpriseAccess = rankTier(currentTier) >= rankTier('enterprise');

  const apiRequest = useCallback(
    async <T,>(path: string, init?: RequestInit): Promise<T | null> => {
      if (!client) return null;
      const baseUrl =
        ((client as unknown as { baseUrl?: string }).baseUrl ||
          (typeof window !== 'undefined' ? window.location.origin : '')).replace(/\/api\/v1\/?$/, '').replace(/\/api\/v1\/?$/, '').replace(/\/+$/, '');
      const apiKey =
        (client as unknown as { apiKey?: string }).apiKey || '';
      const res = await fetch(`${baseUrl}/api/v1${path}`, {
        ...init,
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          ...(apiKey ? { 'X-API-Key': apiKey } : {}),
          ...(init?.headers || {}),
        },
      });
      const data = (await res.json().catch(() => ({}))) as T & {
        error?: string;
        message?: string;
      };
      if (!res.ok) {
        if (res.status === 403 && data?.error === 'PLAN_UPGRADE_REQUIRED') {
          onRequestUpgrade();
        }
        throw new Error(data?.message || `Request failed (${res.status})`);
      }
      return data;
    },
    [client, onRequestUpgrade]
  );

  useEffect(() => {
    if (!client) return;
    let active = true;
    (async () => {
      try {
        const [incData, aptData, evData, monData, packData] = await Promise.all([
          apiRequest<{ items?: IncidentItem[] }>('/investigations/incidents'),
          apiRequest<{ items?: AptProfile[] }>('/investigations/apts'),
          apiRequest<{ items?: EvidenceRecord[] }>('/investigations/evidence'),
          apiRequest<{ items?: MonitorRule[] }>('/investigations/monitors'),
          apiRequest<{ items?: Array<ScriptOrGpoPack & { code?: string }> }>('/investigations/scripts-gpos'),
        ]);
        if (!active) return;
        if (incData?.items?.length) setIncidents(incData.items);
        if (aptData?.items?.length) setApts(aptData.items);
        if (evData?.items?.length) setEvidence(evData.items);
        if (monData?.items?.length) setMonitors(monData.items);
        if (packData?.items?.length) {
          setPacks(
            packData.items.map((p) => ({
              id: p.id,
              name: p.name,
              type: p.type,
              target: p.target,
              description: p.description || 'Stored DFIR script / GPO pack.',
              codePreview: p.codePreview || p.code || '',
            }))
          );
        }
        setErrorBanner(null);
      } catch (err) {
        if (!active) return;
        setErrorBanner(err instanceof Error ? err.message : 'Unable to sync DFIR state.');
      }
    })();
    return () => {
      active = false;
    };
  }, [apiRequest, client]);

  const handleCreateIncident = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!hasProAccess) {
      onRequestUpgrade();
      return;
    }
    if (!newIncTitle.trim()) return;
    try {
      setErrorBanner(null);
      const created = await apiRequest<{ item: IncidentItem }>('/investigations/incidents', {
        method: 'POST',
        body: JSON.stringify({
          title: newIncTitle.trim(),
          severity: newIncSeverity,
          aptGroup: newIncApt.trim() || 'Unassigned',
        }),
      });
      if (created?.item) {
        setIncidents((prev) => [created.item, ...prev]);
        setStatusBanner(`Created incident ${created.item.id}`);
      } else {
        const fallback: IncidentItem = {
          id: `INC-2026-${Math.floor(200 + Math.random() * 799)}`,
          title: newIncTitle.trim(),
          severity: newIncSeverity,
          status: 'Triage',
          aptGroup: newIncApt.trim() || 'Unassigned',
          linkedIndicators: [],
          updatedAt: new Date().toISOString(),
        };
        setIncidents((prev) => [fallback, ...prev]);
      }
      setNewIncTitle('');
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Failed to create incident.');
    }
  };

  const handleCycleIncidentStatus = (id: string) => {
    if (!hasProAccess) {
      onRequestUpgrade();
      return;
    }
    const order: IncidentItem['status'][] = ['Triage', 'Containing', 'Eradicating', 'Monitoring', 'Closed'];
    setIncidents((prev) =>
      prev.map((inc) => {
        if (inc.id !== id) return inc;
        const nextIdx = (order.indexOf(inc.status) + 1) % order.length;
        return {
          ...inc,
          status: order[nextIdx],
          updatedAt: new Date().toISOString().replace('T', ' ').slice(0, 16) + ' UTC',
        };
      })
    );
  };

  const handleAddEvidence = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!hasProAccess) {
      onRequestUpgrade();
      return;
    }
    if (!newEvName.trim()) return;
    try {
      setErrorBanner(null);
      const payload = {
        incidentId: newEvIncident,
        artifactName: newEvName.trim(),
        kind: newEvKind,
        sha256: newEvHash.trim() || 'pending-sha256-verification',
        collectedBy: tenantName || 'Analyst',
        custodyNote: newEvNote.trim() || 'Logged in Body of Evidence chain of custody.',
      };
      const created = await apiRequest<{ item: EvidenceRecord }>('/investigations/evidence', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      if (created?.item) {
        setEvidence((prev) => [created.item, ...prev]);
        setStatusBanner(`Logged evidence ${created.item.id} under ${created.item.incidentId}`);
      } else {
        setEvidence((prev) => [
          {
            id: `EVD-${Math.floor(1000 + Math.random() * 8999)}`,
            ...payload,
            collectedAt: new Date().toISOString(),
          },
          ...prev,
        ]);
      }
      setNewEvName('');
      setNewEvHash('');
      setNewEvNote('');
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Failed to log evidence.');
    }
  };

  const handleToggleMonitor = async (m: MonitorRule) => {
    if (!hasProAccess) {
      onRequestUpgrade();
      return;
    }
    try {
      setErrorBanner(null);
      const updated = await apiRequest<{ item: MonitorRule }>(`/investigations/monitors/${m.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !m.enabled }),
      });
      setMonitors((prev) =>
        prev.map((item) => (item.id === m.id ? (updated?.item || { ...item, enabled: !item.enabled }) : item))
      );
      setStatusBanner(`Updated monitor ${m.id}`);
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Failed to toggle monitor.');
    }
  };

  const handleCreatePack = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!hasEnterpriseAccess) {
      onRequestUpgrade();
      return;
    }
    if (!newPackName.trim() || !newPackCode.trim()) return;
    try {
      setErrorBanner(null);
      const created = await apiRequest<{ item: ScriptOrGpoPack & { code?: string } }>(
        '/investigations/scripts-gpos',
        {
          method: 'POST',
          body: JSON.stringify({
            name: newPackName.trim(),
            type: newPackType,
            target: newPackTarget.trim() || 'Enterprise Fleet',
            code: newPackCode.trim(),
          }),
        }
      );
      if (created?.item) {
        setPacks((prev) => [
          {
            id: created.item.id,
            name: created.item.name,
            type: created.item.type,
            target: created.item.target,
            description: 'Custom script / GPO pack stored via /api/v1/investigations/scripts-gpos.',
            codePreview: created.item.codePreview || created.item.code || newPackCode.trim(),
          },
          ...prev,
        ]);
        setStatusBanner(`Saved script/GPO pack ${created.item.id}`);
      }
      setNewPackName('');
      setNewPackCode('');
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Failed to save script/GPO pack.');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-800 bg-obsidian-900 p-5">
        <div>
          <div className="text-[11px] font-semibold uppercase tracking-wider text-cyan-400">
            Emerging Defense Solutions · Investigation &amp; DFIR Command
          </div>
          <h1 className="mt-1 text-xl font-bold text-white">
            Incident Response, APT Tracking, Evidence &amp; Script/GPO Operations
          </h1>
          <p className="mt-1 text-xs text-slate-400">
            Coordinate active incidents, track APT clusters, maintain chain-of-custody evidence, run continuous monitoring rules, and manage custom scripts &amp; GPO baselines.
          </p>
        </div>

        <div className="rounded-lg border border-slate-700 bg-obsidian-950 px-3.5 py-2 text-right">
          <div className="text-[10px] uppercase text-slate-500">Current Tier</div>
          <div className="text-xs font-bold text-emerald-400">{currentTier.toUpperCase()}</div>
          {!hasProAccess && (
            <button
              type="button"
              onClick={onRequestUpgrade}
              className="mt-1 text-[11px] font-semibold text-amber-400 underline"
            >
              Upgrade to SOC &amp; Threat Team to edit
            </button>
          )}
        </div>
      </div>

      {statusBanner && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-200">
          {statusBanner}
        </div>
      )}
      {errorBanner && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
          {errorBanner}
        </div>
      )}

      {!hasProAccess && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 text-xs text-amber-200 flex flex-wrap items-center justify-between gap-3">
          <span>
            <strong>Tier Restriction:</strong> Analyst Starter provides read-only visibility. Upgrading to <strong>SOC &amp; Threat Team ($299/mo or $2,868.00/yr)</strong> unlocks creating/updating incidents, logging chain-of-custody evidence, and toggling continuous monitors; <strong>Defense &amp; Enterprise ($2,500/mo or $24,000.00/yr)</strong> unlocks custom script/GPO deployment.
          </span>
          <button
            type="button"
            onClick={onRequestUpgrade}
            className="rounded-lg bg-amber-400 px-3 py-1.5 font-semibold text-slate-950 hover:bg-amber-300"
          >
            View Plans &amp; Upgrade
          </button>
        </div>
      )}

      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
        {(
          [
            ['incidents', 'Incident Response'],
            ['apts', 'APT Tracking'],
            ['evidence', 'Body of Evidence'],
            ['monitoring', 'Continuous Monitoring'],
            ['scripts_gpo', 'Custom Scripts & GPOs'],
          ] as [SuiteTab, string][]
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            onClick={() => setTab(id)}
            className={`rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
              tab === id
                ? 'bg-cyan-500 text-slate-950'
                : 'border border-slate-800 bg-obsidian-900 text-slate-300 hover:border-slate-700'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === 'incidents' && (
        <div className="space-y-5">
          <form onSubmit={handleCreateIncident} className="grid gap-3 rounded-xl border border-slate-800 bg-obsidian-900 p-4 md:grid-cols-4">
            <input
              type="text"
              value={newIncTitle}
              onChange={(e) => setNewIncTitle(e.target.value)}
              placeholder="New incident title..."
              className="rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-2 text-xs text-white md:col-span-2"
            />
            <select
              value={newIncSeverity}
              onChange={(e) => setNewIncSeverity(e.target.value as IncidentItem['severity'])}
              className="rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-2 text-xs text-white"
            >
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
            <button
              type="submit"
              className="rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
            >
              Open Incident
            </button>
            <input
              type="text"
              value={newIncApt}
              onChange={(e) => setNewIncApt(e.target.value)}
              placeholder="Associated APT cluster..."
              className="rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-2 text-xs text-white md:col-span-4"
            />
          </form>

          <div className="grid gap-4 md:grid-cols-2">
            {incidents.map((inc) => (
              <div key={inc.id} className="rounded-xl border border-slate-800 bg-obsidian-900 p-4 space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-mono font-bold text-cyan-400">{inc.id}</span>
                  <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] font-semibold text-amber-300">
                    {inc.severity} · {inc.status}
                  </span>
                </div>
                <h3 className="text-sm font-bold text-white">{inc.title}</h3>
                <div className="text-xs text-slate-400">APT / Cluster: <strong className="text-slate-200">{inc.aptGroup}</strong></div>
                <div className="text-xs text-slate-400">
                  Indicators: <span className="font-mono text-slate-300">{inc.linkedIndicators.join(', ') || 'None linked yet'}</span>
                </div>
                <div className="flex items-center justify-between pt-2 border-t border-slate-800 text-[11px] text-slate-500">
                  <span>Updated: {inc.updatedAt}</span>
                  <button
                    type="button"
                    onClick={() => handleCycleIncidentStatus(inc.id)}
                    className="rounded border border-slate-700 bg-obsidian-950 px-2.5 py-1 text-xs font-medium text-cyan-300 hover:border-cyan-500"
                  >
                    Advance Stage
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'apts' && (
        <div className="grid gap-4 md:grid-cols-2">
          {apts.map((apt) => (
            <div key={apt.id} className="rounded-xl border border-slate-800 bg-obsidian-900 p-4 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono font-bold text-rose-400">{apt.id}</span>
                <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                  {apt.activeIndicators ?? 14} active observables
                </span>
              </div>
              <h3 className="text-base font-bold text-white">{apt.name}</h3>
              <div className="text-xs text-slate-400">Aliases: {apt.aliases}</div>
              <div className="text-xs text-slate-300">Sectors: {apt.sectors.join(', ')}</div>
              <div className="flex flex-wrap gap-1.5 pt-1">
                {apt.ttps.map((ttp) => (
                  <span key={ttp} className="rounded bg-obsidian-950 border border-slate-800 px-2 py-0.5 text-[11px] text-cyan-300">
                    {ttp}
                  </span>
                ))}
              </div>
              <p className="text-xs text-slate-400 pt-2 border-t border-slate-800">
                <strong className="text-slate-200">Recommended Countermeasure:</strong>{' '}
                {apt.recommendedAction || 'Correlate TTPs with active watchlists and SIEM telemetry.'}
              </p>
            </div>
          ))}
        </div>
      )}

      {tab === 'evidence' && (
        <div className="space-y-5">
          <form onSubmit={handleAddEvidence} className="grid gap-3 rounded-xl border border-slate-800 bg-obsidian-900 p-4 md:grid-cols-4">
            <select
              value={newEvIncident}
              onChange={(e) => setNewEvIncident(e.target.value)}
              className="rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-2 text-xs text-white"
            >
              {incidents.map((i) => (
                <option key={i.id} value={i.id}>{i.id}</option>
              ))}
            </select>
            <input
              type="text"
              value={newEvName}
              onChange={(e) => setNewEvName(e.target.value)}
              placeholder="Artifact / log filename..."
              className="rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-2 text-xs text-white"
            />
            <select
              value={newEvKind}
              onChange={(e) => setNewEvKind(e.target.value)}
              className="rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-2 text-xs text-white"
            >
              <option value="Auth/SIEM Log">Auth/SIEM Log</option>
              <option value="Network/DNS">Network/DNS</option>
              <option value="Memory/Process">Memory/Process</option>
              <option value="Malware/Script">Malware/Script</option>
              <option value="GPO Snapshot">GPO Snapshot</option>
            </select>
            <button
              type="submit"
              className="rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
            >
              Record Evidence
            </button>
            <input
              type="text"
              value={newEvHash}
              onChange={(e) => setNewEvHash(e.target.value)}
              placeholder="SHA-256 hash (optional)"
              className="rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-2 text-xs text-white md:col-span-2"
            />
            <input
              type="text"
              value={newEvNote}
              onChange={(e) => setNewEvNote(e.target.value)}
              placeholder="Chain-of-custody notes..."
              className="rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-2 text-xs text-white md:col-span-2"
            />
          </form>

          <div className="space-y-3">
            {evidence.map((ev) => (
              <div key={ev.id} className="rounded-xl border border-slate-800 bg-obsidian-900 p-4 space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-mono font-bold text-emerald-400">{ev.id} · {ev.incidentId}</span>
                  <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">{ev.kind}</span>
                </div>
                <div className="text-sm font-bold text-white">{ev.artifactName}</div>
                <div className="font-mono text-[11px] text-slate-400 break-all">SHA-256: {ev.sha256}</div>
                <div className="text-xs text-slate-300">{ev.custodyNote}</div>
                <div className="text-[11px] text-slate-500">Collected by {ev.collectedBy} at {ev.collectedAt}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'monitoring' && (
        <div className="grid gap-4 md:grid-cols-2">
          {monitors.map((m) => (
            <div key={m.id} className="rounded-xl border border-slate-800 bg-obsidian-900 p-4 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono font-bold text-cyan-400">{m.id}</span>
                <span className={`rounded px-2 py-0.5 text-[11px] font-semibold ${m.enabled ? 'bg-emerald-500/20 text-emerald-300' : 'bg-slate-800 text-slate-400'}`}>
                  {m.enabled ? 'ACTIVE' : 'PAUSED'}
                </span>
              </div>
              <h3 className="text-sm font-bold text-white">{m.name}</h3>
              <div className="text-xs text-slate-300">Scope: <span className="font-mono">{m.targetScope}</span></div>
              <div className="text-xs text-slate-400">
                Confidence &gt;= {m.minConfidence} · Every {m.intervalMinutes} min · Target: {m.destination}
              </div>
              <button
                type="button"
                onClick={() => handleToggleMonitor(m)}
                className="mt-2 rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-1.5 text-xs font-semibold text-cyan-300 hover:border-cyan-500"
              >
                {m.enabled ? 'Pause Monitor' : 'Enable Monitor'}
              </button>
            </div>
          ))}
        </div>
      )}

      {tab === 'scripts_gpo' && (
        <div className="space-y-5">
          <form onSubmit={handleCreatePack} className="grid gap-3 rounded-xl border border-slate-800 bg-obsidian-900 p-4 md:grid-cols-3">
            <input
              type="text"
              value={newPackName}
              onChange={(e) => setNewPackName(e.target.value)}
              placeholder="Script or GPO baseline name..."
              className="rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-2 text-xs text-white"
            />
            <select
              value={newPackType}
              onChange={(e) => setNewPackType(e.target.value)}
              className="rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-2 text-xs text-white"
            >
              <option value="PowerShell Script">PowerShell Script</option>
              <option value="Windows GPO Baseline">Windows GPO Baseline</option>
              <option value="SIEM Hunt Query">SIEM Hunt Query</option>
              <option value="Containment Playbook">Containment Playbook</option>
            </select>
            <input
              type="text"
              value={newPackTarget}
              onChange={(e) => setNewPackTarget(e.target.value)}
              placeholder="Target (e.g. Domain Controllers, SIEM)..."
              className="rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-2 text-xs text-white"
            />
            <textarea
              rows={3}
              value={newPackCode}
              onChange={(e) => setNewPackCode(e.target.value)}
              placeholder="Paste PowerShell script, GPO setting path, or hunt query..."
              className="rounded-lg border border-slate-700 bg-obsidian-950 px-3 py-2 font-mono text-xs text-white md:col-span-3"
            />
            <button
              type="submit"
              className="rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 md:col-span-3 md:justify-self-start"
            >
              {hasEnterpriseAccess ? 'Save Script / GPO Pack' : 'Upgrade to Enterprise to Save Pack'}
            </button>
          </form>

          <div className="space-y-4">
            {packs.map((p) => (
              <div key={p.id} className="rounded-xl border border-slate-800 bg-obsidian-900 p-4 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-mono font-bold text-cyan-400">{p.id} · {p.type}</span>
                  <span className="text-xs text-slate-400">Target: {p.target}</span>
                </div>
                <h3 className="text-sm font-bold text-white">{p.name}</h3>
                {p.description && <p className="text-xs text-slate-400">{p.description}</p>}
                <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-obsidian-950 p-3 font-mono text-xs text-slate-200">
                  {p.codePreview}
                </pre>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

export default InvestigationSuite;






