import { Hono } from 'hono';
import { ObservableDeduplicator, type NormalizedObservable } from '@aosint/core';
import { AppEnv, requireScope } from '../middleware/apiKeyAuth';
import { requireMinimumPlan } from './billing';

export interface TenantFeedConfig {
  id: string;
  tenant_id: string;
  name: string;
  url: string;
  source_tag: string;
  format: 'json-array' | 'normalized-batch';
  poll_interval_minutes: number;
  enabled: boolean;
  last_run_at?: string | null;
  last_error?: string | null;
  created_at: string;
}

export interface InfrastructureConnector {
  id: string;
  tenant_id: string;
  name: string;
  platform: 'siem' | 'edr' | 'firewall' | 'dns' | 'geospatial' | 'custom';
  default_source: string;
  default_confidence: number;
  enabled: boolean;
  created_at: string;
}

const memoryFeeds = new Map<string, TenantFeedConfig[]>();
const memoryConnectors = new Map<string, InfrastructureConnector[]>();

function getSb(env: AppEnv['Bindings']) {
  const url = (env as { SUPABASE_URL?: string }).SUPABASE_URL;
  const key = (env as { SUPABASE_SERVICE_ROLE_KEY?: string }).SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !key) return null;
  return { url: url.replace(/\/+$/, ''), key };
}

function sbHeaders(key: string, prefer?: string): Record<string, string> {
  const headers: Record<string, string> = {
    apikey: key,
    Authorization: `Bearer ${key}`,
    'Content-Type': 'application/json',
  };
  if (prefer) headers.Prefer = prefer;
  return headers;
}

export async function listTenantFeeds(
  env: AppEnv['Bindings'],
  tenantId: string
): Promise<TenantFeedConfig[]> {
  const sb = getSb(env);
  if (!sb) {
    return memoryFeeds.get(tenantId) || [];
  }
  const res = await fetch(
    `${sb.url}/rest/v1/tenant_feeds?tenant_id=eq.${encodeURIComponent(tenantId)}&order=created_at.desc`,
    { headers: sbHeaders(sb.key) }
  );
  if (!res.ok) {
    return memoryFeeds.get(tenantId) || [];
  }
  return (await res.json()) as TenantFeedConfig[];
}

export async function pollTenantCustomFeeds(
  env: AppEnv['Bindings'],
  tenantId: string,
  perFeedLimit = 10
): Promise<{ observables: NormalizedObservable[]; errors: string[] }> {
  const feeds = (await listTenantFeeds(env, tenantId)).filter((f) => f.enabled);
  const observables: NormalizedObservable[] = [];
  const errors: string[] = [];
  const nowIso = new Date().toISOString();

  for (const feed of feeds.slice(0, 3)) {
    try {
      const resp = await fetch(feed.url, { headers: { Accept: 'application/json' } });
      if (!resp.ok) {
        errors.push(`feed:${feed.source_tag}: HTTP ${resp.status}`);
        continue;
      }
      const rawText = await resp.text();
      let candidateArray: unknown[] = [];
      try {
        const raw = JSON.parse(rawText) as unknown;
        candidateArray = Array.isArray(raw)
          ? raw
          : raw && typeof raw === 'object'
            ? (((raw as Record<string, unknown>).observables ||
                (raw as Record<string, unknown>).items ||
                (raw as Record<string, unknown>).events ||
                (raw as Record<string, unknown>).data ||
                []) as unknown[])
            : [];
      } catch {
        candidateArray = rawText
          .split(/\r?\n/)
          .map((line) => line.replace(/#.*$/, '').trim())
          .filter((line) => /^\d{1,3}(?:\.\d{1,3}){3}$/.test(line))
          .slice(0, perFeedLimit)
          .map((ip) => ({ indicator: ip, type: 'ipv4-addr', confidence: 75 }));
      }

      const validTypes = new Set([
        'ipv4-addr',
        'ipv6-addr',
        'domain-name',
        'url',
        'file-hash-sha256',
        'ransomware-leak',
        'credential-breach',
        'vulnerability',
      ]);

      for (const entry of candidateArray.slice(0, perFeedLimit)) {
        if (!entry || typeof entry !== 'object') continue;
        const obj = entry as Record<string, unknown>;
        const indicator = String(obj.indicator || obj.ioc || obj.value || obj.ip || obj.domain || '').trim();
        if (!indicator) continue;
        const rawType = String(obj.type || 'ipv4-addr').trim();
        const type = (validTypes.has(rawType) ? rawType : 'ipv4-addr') as NormalizedObservable['type'];
        observables.push({
          indicator,
          type,
          confidence: Math.max(0, Math.min(100, Number(obj.confidence ?? 75) || 75)),
          source: feed.source_tag,
          timestamp: typeof obj.timestamp === 'string' && obj.timestamp ? obj.timestamp : nowIso,
          tags: Array.isArray(obj.tags) ? obj.tags.map(String) : ['custom-feed', `feed:${feed.source_tag}`],
          raw_data: obj as Record<string, unknown>,
          metadata: {
            ...(obj.metadata && typeof obj.metadata === 'object' ? (obj.metadata as Record<string, unknown>) : {}),
            ...(typeof obj.actor === 'string' && obj.actor ? { actor: obj.actor } : {}),
          },
        });
      }
    } catch (err) {
      errors.push(`feed:${feed.source_tag}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  return { observables, errors };
}

export function createFeedRoutes() {
  const router = new Hono<AppEnv>();

  router.get('/feeds', requireScope('observables:read'), async (c) => {
    const tenant = c.get('tenant');
    const items = await listTenantFeeds(c.env, tenant.id);
    return c.json({ items, tenant_id: tenant.id });
  });

  router.post('/feeds', requireMinimumPlan('pro'), requireScope('observables:write'), async (c) => {
    const tenant = c.get('tenant');
    const body = await c.req.json().catch(() => ({}));
    const name = String(body.name || '').trim();
    const url = String(body.url || '').trim();

    if (!name || !url) {
      return c.json({ error: 'VALIDATION_ERROR', message: 'name and url are required.' }, 400);
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(url);
      if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
        throw new Error('Invalid protocol');
      }
    } catch {
      return c.json({ error: 'VALIDATION_ERROR', message: 'url must be a valid http or https URL.' }, 400);
    }

    const record: TenantFeedConfig = {
      id: `feed_${crypto.randomUUID().slice(0, 8)}`,
      tenant_id: tenant.id,
      name,
      url: parsedUrl.toString(),
      source_tag: String(body.source_tag || name)
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9._-]+/g, '-'),
      format: body.format === 'normalized-batch' ? 'normalized-batch' : 'json-array',
      poll_interval_minutes: Math.max(5, Math.min(1440, Number(body.poll_interval_minutes) || 60)),
      enabled: body.enabled !== false,
      last_run_at: null,
      last_error: null,
      created_at: new Date().toISOString(),
    };

    const sb = getSb(c.env);
    if (sb) {
      const res = await fetch(`${sb.url}/rest/v1/tenant_feeds`, {
        method: 'POST',
        headers: sbHeaders(sb.key, 'return=representation'),
        body: JSON.stringify(record),
      });
      if (res.ok) {
        const rows = (await res.json()) as TenantFeedConfig[];
        return c.json({ item: rows[0] || record, storage: 'supabase' }, 201);
      }
    }

    const list = memoryFeeds.get(tenant.id) || [];
    list.unshift(record);
    memoryFeeds.set(tenant.id, list);
    return c.json({ item: record, storage: 'memory' }, 201);
  });

  router.delete('/feeds/:id', requireMinimumPlan('pro'), requireScope('observables:write'), async (c) => {
    const tenant = c.get('tenant');
    const id = c.req.param('id');
    const sb = getSb(c.env);
    if (sb) {
      await fetch(
        `${sb.url}/rest/v1/tenant_feeds?id=eq.${encodeURIComponent(id)}&tenant_id=eq.${encodeURIComponent(tenant.id)}`,
        { method: 'DELETE', headers: sbHeaders(sb.key) }
      );
    }
    const list = memoryFeeds.get(tenant.id) || [];
    memoryFeeds.set(
      tenant.id,
      list.filter((f) => f.id !== id)
    );
    return c.json({ deleted: true, id });
  });

  router.post('/feeds/:id/test', requireMinimumPlan('pro'), requireScope('observables:write'), async (c) => {
    const tenant = c.get('tenant');
    const id = c.req.param('id');
    const body = await c.req.json().catch(() => ({}));
    const feeds = await listTenantFeeds(c.env, tenant.id);
    const feed =
      feeds.find((f) => f.id === id) ||
      (typeof body.url === 'string' && body.url.trim()
        ? {
            id,
            tenant_id: tenant.id,
            name: String(body.name || id),
            url: body.url.trim(),
            source_tag: String(body.source_tag || 'custom-feed').trim().toLowerCase(),
            format: 'json-array' as const,
            poll_interval_minutes: 60,
            enabled: true,
            created_at: new Date().toISOString(),
          }
        : undefined);
    if (!feed) {
      return c.json({ error: 'NOT_FOUND', message: 'Feed not found for tenant. Create tenant_feeds in Supabase or pass { url, source_tag } in body.' }, 404);
    }

    const resp = await fetch(feed.url, { headers: { Accept: 'application/json' } });
    if (!resp.ok) {
      return c.json(
        { ok: false, status: resp.status, error: `Upstream returned HTTP ${resp.status}` },
        502
      );
    }

    const rawText = await resp.text();
    let candidateArray: unknown[] = [];
    try {
      const raw = JSON.parse(rawText) as unknown;
      candidateArray = Array.isArray(raw)
        ? raw
        : raw && typeof raw === 'object'
          ? (((raw as Record<string, unknown>).observables ||
              (raw as Record<string, unknown>).items ||
              (raw as Record<string, unknown>).events ||
              (raw as Record<string, unknown>).data ||
              []) as unknown[])
          : [];
    } catch {
      candidateArray = rawText
        .split(/\r?\n/)
        .map((line) => line.replace(/#.*$/, '').trim())
        .filter((line) => /^\d{1,3}(?:\.\d{1,3}){3}$/.test(line))
        .slice(0, 15)
        .map((ip) => ({ indicator: ip, type: 'ipv4-addr', confidence: 75 }));
    }

    const nowIso = new Date().toISOString();
    const normalized: NormalizedObservable[] = [];
    if (Array.isArray(candidateArray)) {
      for (const entry of candidateArray.slice(0, 15)) {
        if (!entry || typeof entry !== 'object') continue;
        const obj = entry as Record<string, unknown>;
        const indicator = String(obj.indicator || obj.ioc || obj.value || obj.ip || obj.domain || '').trim();
        if (!indicator) continue;
        const rawType = String(obj.type || 'ipv4-addr').trim();
        const validTypes = new Set([
          'ipv4-addr',
          'ipv6-addr',
          'domain-name',
          'url',
          'file-hash-sha256',
          'ransomware-leak',
          'credential-breach',
          'vulnerability',
        ]);
        const type = (validTypes.has(rawType) ? rawType : 'ipv4-addr') as NormalizedObservable['type'];
        normalized.push({
          indicator,
          type,
          confidence: Math.max(0, Math.min(100, Number(obj.confidence ?? 75) || 75)),
          source: feed.source_tag,
          timestamp: typeof obj.timestamp === 'string' && obj.timestamp ? obj.timestamp : nowIso,
          tags: Array.isArray(obj.tags)
            ? obj.tags.map(String)
            : ['custom-feed', `feed:${feed.source_tag}`],
          raw_data: obj as Record<string, unknown>,
          metadata: {
            ...(obj.metadata && typeof obj.metadata === 'object'
              ? (obj.metadata as Record<string, unknown>)
              : {}),
            ...(typeof obj.actor === 'string' && obj.actor ? { actor: obj.actor } : {}),
          },
        });
      }
    }

    const db = c.get('db');
    const deduplicator = new ObservableDeduplicator(db);
    const ingestResult = await deduplicator.upsertBatch(normalized, { tenantId: tenant.id });

    return c.json({
      ok: true,
      feed_id: feed.id,
      parsed_count: normalized.length,
      ...ingestResult,
    });
  });

  router.get('/connectors', requireScope('observables:read'), async (c) => {
    const tenant = c.get('tenant');
    const items = memoryConnectors.get(tenant.id) || [];
    return c.json({
      items,
      ingest_endpoint: '/api/v1/observables/ingest',
      expected_payload_shape: {
        format: 'normalized',
        observables: [
          {
            indicator: '198.51.100.50',
            type: 'ipv4-addr',
            confidence: 85,
            source: 'infra-siem',
            timestamp: '2026-12-16T17:30:00.000Z',
            tags: ['infra', 'c2'],
            raw_data: {},
          metadata: { coordinates: { lat: 38.9072, lon: -77.0369 } },
          },
        ],
      },
    });
  });

  router.post('/connectors', requireMinimumPlan('pro'), requireScope('observables:write'), async (c) => {
    const tenant = c.get('tenant');
    const body = await c.req.json().catch(() => ({}));
    const name = String(body.name || '').trim();
    if (!name) {
      return c.json({ error: 'VALIDATION_ERROR', message: 'name is required.' }, 400);
    }

    const allowedPlatforms = new Set(['siem', 'edr', 'firewall', 'dns', 'geospatial', 'custom']);
    const platform = allowedPlatforms.has(String(body.platform))
      ? (String(body.platform) as InfrastructureConnector['platform'])
      : 'custom';

    const connector: InfrastructureConnector = {
      id: `conn_${crypto.randomUUID().slice(0, 8)}`,
      tenant_id: tenant.id,
      name,
      platform,
      default_source: String(body.default_source || `infra-${platform}`)
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9._-]+/g, '-'),
      default_confidence: Math.max(0, Math.min(100, Number(body.default_confidence ?? 80) || 80)),
      enabled: body.enabled !== false,
      created_at: new Date().toISOString(),
    };

    const list = memoryConnectors.get(tenant.id) || [];
    list.unshift(connector);
    memoryConnectors.set(tenant.id, list);

    return c.json({ item: connector, ingest_endpoint: '/api/v1/observables/ingest' }, 201);
  });

  return router;
}






