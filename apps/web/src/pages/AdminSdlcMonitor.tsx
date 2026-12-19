import React, { useCallback, useEffect, useState } from 'react';
import { Activity, Building2, Play, RefreshCw, ShieldCheck } from 'lucide-react';
import type { TenantRecord } from '@aosint/core';
import type { AosintApiClient } from '../lib/apiClient';

interface AdminSdlcMonitorProps {
  client: AosintApiClient;
  tenant: TenantRecord;
  effectiveTier: string;
}

interface SyncSummary {
  triggered_at: string;
  cron?: string;
  tenant_id: string;
  ransomwatch_collected: number;
  threat_feed_collected: number;
  breach_collected: number;
  gods_eye_view_collected?: number;
  watchlist_matched: number;
  created: number;
  updated: number;
  webhooks_dispatched: number;
  errors: string[];
}

export const AdminSdlcMonitor: React.FC<AdminSdlcMonitorProps> = ({
  client,
  tenant,
  effectiveTier,
}) => {
  const [profile, setProfile] = useState<{
    tenant: TenantRecord;
    current_key?: {
      id: string;
      key_prefix: string;
      scopes: string[];
      rate_limit_rpm: number;
      last_used_at: string | null;
    };
  } | null>(null);
  const [syncSummary, setSyncSummary] = useState<SyncSummary | null>(null);
  const [loadingProfile, setLoadingProfile] = useState<boolean>(false);
  const [syncing, setSyncing] = useState<boolean>(false);
  const [pushingEvent, setPushingEvent] = useState<boolean>(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const loadProfile = useCallback(async () => {
    setLoadingProfile(true);
    setErrorMessage(null);
    try {
      const res = await client.getTenantProfile();
      setProfile(res as unknown as typeof profile);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to load tenant profile.');
    } finally {
      setLoadingProfile(false);
    }
  }, [client]);

  useEffect(() => {
    void loadProfile();
  }, [loadProfile]);

  const handleRunSync = async () => {
    setSyncing(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const apiWithSync = client as unknown as {
        syncIngestion?: () => Promise<SyncSummary>;
      };
      if (!apiWithSync.syncIngestion) {
        throw new Error('syncIngestion() not yet added to AosintApiClient.');
      }
      const res = await apiWithSync.syncIngestion();
      setSyncSummary(res);
      setStatusMessage(`Ingestion sync completed at ${res.triggered_at}`);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Ingestion sync failed.');
    } finally {
      setSyncing(false);
    }
  };

  const handlePushSampleSpatialEvent = async () => {
    setPushingEvent(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const apiWithIngest = client as unknown as {
        ingestNormalizedObservables?: (
          obs: Array<{
            indicator: string;
            type: string;
            confidence: number;
            source: string;
            timestamp: string;
            tags?: string[];
            metadata?: Record<string, unknown>;
          }>
        ) => Promise<{ ingested: number; created: number; updated: number }>;
      };
      if (!apiWithIngest.ingestNormalizedObservables) {
        throw new Error('ingestNormalizedObservables() not yet added to AosintApiClient.');
      }
      const nowIso = new Date().toISOString();
      const res = await apiWithIngest.ingestNormalizedObservables([
        {
          indicator: '198.51.100.42',
          type: 'ipv4-addr',
          confidence: 80,
          source: 'gods-eye-view',
          timestamp: nowIso,
          tags: ['gods-eye-view', 'spatial-intel', 'layer:telemetry'],
          metadata: {
            layer: 'telemetry',
            coordinates: { lat: 38.9072, lon: -77.0369 },
            observed_at: nowIso,
          },
        },
      ]);
      setStatusMessage(
        `Ingested ${res.ingested} spatial observable(s) (created: ${res.created}, updated: ${res.updated}).`
      );
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to push spatial observable.');
    } finally {
      setPushingEvent(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-white">Admin &amp; SDLC Telemetry Monitor</h1>
          <p className="text-xs text-slate-400">
            Monitor client/tenant entitlements, scheduled &amp; on-demand ingestion runs, and gods-eye-view stream health.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => void loadProfile()}
            disabled={loadingProfile}
            className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-obsidian-800 px-3 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loadingProfile ? 'animate-spin' : ''}`} />
            Refresh Tenant
          </button>
          <button
            onClick={() => void handlePushSampleSpatialEvent()}
            disabled={pushingEvent}
            className="flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-2 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/20"
          >
            <Activity className="h-3.5 w-3.5" />
            {pushingEvent ? 'Pushing...' : 'Push Spatial Event'}
          </button>
          <button
            onClick={() => void handleRunSync()}
            disabled={syncing}
            className="flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
          >
            <Play className="h-3.5 w-3.5" />
            {syncing ? 'Syncing...' : 'Run Ingestion Sync'}
          </button>
        </div>
      </div>

      {statusMessage && (
        <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-300">
          {statusMessage}
        </div>
      )}
      {errorMessage && (
        <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
          {errorMessage}
        </div>
      )}

      {/* Client & Admin Entitlement Card */}
      <div className="grid gap-4 md:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-obsidian-900 p-4">
          <div className="mb-3 flex items-center gap-2 text-sm font-semibold text-white">
            <Building2 className="h-4 w-4 text-cyan-400" />
            Client &amp; Tenant Entitlement
          </div>
          <dl className="grid grid-cols-2 gap-y-2 text-xs">
            <dt className="text-slate-400">Tenant Name</dt>
            <dd className="font-medium text-white">{tenant.name}</dd>
            <dt className="text-slate-400">Tenant ID</dt>
            <dd className="font-mono text-slate-300">{tenant.id}</dd>
            <dt className="text-slate-400">Effective Tier</dt>
            <dd className="font-semibold uppercase text-emerald-400">{effectiveTier}</dd>
            <dt className="text-slate-400">Rate Limit</dt>
            <dd className="text-slate-300">
              {profile?.current_key?.rate_limit_rpm ?? 240} req/min
            </dd>
          </dl>
        </div>

        <div className="rounded-xl border border-slate-800 bg-obsidian-900 p-4">
          <div className="mb-3 flex items-center gap-2 text-sm font-semibold text-white">
            <ShieldCheck className="h-4 w-4 text-cyan-400" />
            API Key &amp; Scopes
          </div>
          <div className="text-xs text-slate-400">
            Active Key Prefix:{' '}
            <span className="font-mono text-slate-200">
              {profile?.current_key?.key_prefix || 'aosint_live_...'}
            </span>
          </div>
          <div className="mt-3 flex flex-wrap gap-1.5">
            {(profile?.current_key?.scopes || ['observables:read', 'observables:write']).map((scope) => (
              <span
                key={scope}
                className="rounded-md border border-slate-700 bg-obsidian-950 px-2 py-0.5 font-mono text-[11px] text-cyan-300"
              >
                {scope}
              </span>
            ))}
          </div>
        </div>
      </div>

      {/* Latest SDLC / Ingestion Sync Summary */}
      {syncSummary && (
        <div className="rounded-xl border border-slate-800 bg-obsidian-900 p-4">
          <div className="mb-3 text-sm font-semibold text-white">
            Latest Ingestion Sync ({syncSummary.triggered_at})
          </div>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-lg border border-slate-800 bg-obsidian-950 p-3">
              <div className="text-[11px] text-slate-400">God&apos;s Eye View</div>
              <div className="mt-1 text-lg font-bold text-cyan-300">
                {syncSummary.gods_eye_view_collected ?? 0}
              </div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-obsidian-950 p-3">
              <div className="text-[11px] text-slate-400">Ransomwatch</div>
              <div className="mt-1 text-lg font-bold text-white">
                {syncSummary.ransomwatch_collected}
              </div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-obsidian-950 p-3">
              <div className="text-[11px] text-slate-400">Created / Updated</div>
              <div className="mt-1 text-lg font-bold text-emerald-400">
                +{syncSummary.created} / ~{syncSummary.updated}
              </div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-obsidian-950 p-3">
              <div className="text-[11px] text-slate-400">Errors</div>
              <div className="mt-1 text-lg font-bold text-amber-300">
                {syncSummary.errors.length}
              </div>
            </div>
          </div>
          {syncSummary.errors.length > 0 && (
            <ul className="mt-3 list-disc space-y-1 pl-5 text-xs text-rose-300">
              {syncSummary.errors.map((err, idx) => (
                <li key={idx}>{err}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
};
