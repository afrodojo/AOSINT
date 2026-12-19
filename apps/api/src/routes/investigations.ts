import { Hono } from 'hono';
import type { WorkerEnv } from '../env';
import type { AppEnv } from '../middleware/apiKeyAuth';
import { requireMinimumPlan } from './billing';

interface IncidentRecord {
  id: string;
  title: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  status: 'Triage' | 'Containing' | 'Eradicating' | 'Monitoring' | 'Closed';
  aptGroup: string;
  linkedIndicators: string[];
  updatedAt: string;
}

interface EvidenceItem {
  id: string;
  incidentId: string;
  artifactName: string;
  kind: string;
  sha256: string;
  collectedBy: string;
  collectedAt: string;
  custodyNote: string;
}

interface MonitorItem {
  id: string;
  name: string;
  targetScope: string;
  minConfidence: number;
  intervalMinutes: number;
  destination: string;
  enabled: boolean;
}

interface ScriptGpoItem {
  id: string;
  name: string;
  type: string;
  target: string;
  code: string;
}

const incidentsStore: IncidentRecord[] = [
  {
    id: 'INC-2026-104',
    title: 'Suspicious C2 & Credential Harvest Attempt on Edge Gateway',
    severity: 'High',
    status: 'Containing',
    aptGroup: 'APT-X / LockBit-Cluster',
    linkedIndicators: ['198[.]51[.]100[.]42', 'auth-sync[.]example[.]com'],
    updatedAt: new Date().toISOString(),
  },
];

const evidenceStore: EvidenceItem[] = [
  {
    id: 'EVD-9001',
    incidentId: 'INC-2026-104',
    artifactName: 'dns-nxdomain-extract.json',
    kind: 'Network/DNS',
    sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    collectedBy: 'SOC Lead',
    collectedAt: new Date().toISOString(),
    custodyNote: 'Initial chain-of-custody snapshot for Emerging Defense Solutions investigation.',
  },
];

const monitorsStore: MonitorItem[] = [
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

const scriptsGpoStore: ScriptGpoItem[] = [
  {
    id: 'GPO-01',
    name: 'PowerShell Script Block & Module Logging Baseline',
    type: 'Windows GPO Baseline',
    target: 'Domain Controllers & Workstations',
    code: 'Enable ScriptBlockLogging + ModuleLogging + Transcription for DFIR auditability.',
  },
];

function getSupabaseConfig(env?: WorkerEnv): { url: string; key: string } | null {
  if (!env) return null;
  const key = env.SUPABASE_SECRET_KEY || env.SUPABASE_SERVICE_ROLE_KEY;
  if (!env.SUPABASE_URL || !key || env.SUPABASE_URL.includes('your_') || key.includes('your_')) {
    return null;
  }
  return {
    url: env.SUPABASE_URL.replace(/\/+$/, ''),
    key,
  };
}

function sbHeaders(key: string, prefer = ''): Record<string, string> {
  const headers: Record<string, string> = {
    apikey: key,
    Authorization: `Bearer ${key}`,
    'Content-Type': 'application/json',
  };
  if (prefer) headers.Prefer = prefer;
  return headers;
}

function mapIncidentRow(row: Record<string, unknown>): IncidentRecord {
  const rawIndicators = row.linked_indicators;
  const linkedIndicators = Array.isArray(rawIndicators)
    ? rawIndicators.map((x) => String(x))
    : [];
  return {
    id: String(row.id || ''),
    title: String(row.title || ''),
    severity: (row.severity || 'High') as IncidentRecord['severity'],
    status: (row.status || 'Triage') as IncidentRecord['status'],
    aptGroup: String(row.apt_group || 'Unassigned'),
    linkedIndicators,
    updatedAt: String(row.updated_at || new Date().toISOString()),
  };
}

function mapEvidenceRow(row: Record<string, unknown>): EvidenceItem {
  return {
    id: String(row.id || ''),
    incidentId: String(row.incident_id || 'INC-2026-104'),
    artifactName: String(row.artifact_name || ''),
    kind: String(row.kind || 'Artifact'),
    sha256: String(row.sha256 || ''),
    collectedBy: String(row.collected_by || 'Analyst'),
    collectedAt: String(row.collected_at || new Date().toISOString()),
    custodyNote: String(row.custody_note || ''),
  };
}

function mapMonitorRow(row: Record<string, unknown>): MonitorItem {
  return {
    id: String(row.id || ''),
    name: String(row.name || ''),
    targetScope: String(row.target_scope || ''),
    minConfidence: Number(row.min_confidence ?? 80),
    intervalMinutes: Number(row.interval_minutes ?? 15),
    destination: String(row.destination || ''),
    enabled: Boolean(row.enabled),
  };
}

function mapScriptGpoRow(row: Record<string, unknown>): ScriptGpoItem {
  return {
    id: String(row.id || ''),
    name: String(row.name || ''),
    type: String(row.type || 'PowerShell Script'),
    target: String(row.target || ''),
    code: String(row.code || ''),
  };
}

export function createInvestigationRoutes() {
  const routes = new Hono<AppEnv>();

  // Incidents
  routes.get('/investigations/incidents', async (c) => {
    const sb = getSupabaseConfig(c.env);
    if (!sb) {
      return c.json({ items: incidentsStore, storage: 'memory', owner: 'Emerging Defense Solutions' });
    }
    const res = await fetch(`${sb.url}/rest/v1/dfir_incidents?order=updated_at.desc`, {
      headers: sbHeaders(sb.key),
    });
    if (!res.ok) {
      return c.json({ error: 'DB_ERROR', message: await res.text() }, 500);
    }
    const rows = (await res.json()) as Record<string, unknown>[];
    return c.json({ items: rows.map(mapIncidentRow), storage: 'supabase', owner: 'Emerging Defense Solutions' });
  });

  routes.post('/investigations/incidents', requireMinimumPlan('pro'), async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const title = String(body.title || '').trim();
    if (!title) {
      return c.json({ error: 'INVALID_REQUEST', message: 'Incident title is required.' }, 400);
    }
    const created: IncidentRecord = {
      id: `INC-2026-${Math.floor(200 + Math.random() * 799)}`,
      title,
      severity: (body.severity || 'High') as IncidentRecord['severity'],
      status: 'Triage',
      aptGroup: String(body.aptGroup || 'Unassigned'),
      linkedIndicators: Array.isArray(body.linkedIndicators) ? body.linkedIndicators : [],
      updatedAt: new Date().toISOString(),
    };

    const sb = getSupabaseConfig(c.env);
    if (!sb) {
      incidentsStore.unshift(created);
      return c.json({ item: created, storage: 'memory' }, 201);
    }

    const res = await fetch(`${sb.url}/rest/v1/dfir_incidents`, {
      method: 'POST',
      headers: sbHeaders(sb.key, 'return=representation'),
      body: JSON.stringify({
        id: created.id,
        title: created.title,
        severity: created.severity,
        status: created.status,
        apt_group: created.aptGroup,
        linked_indicators: created.linkedIndicators,
        updated_at: created.updatedAt,
      }),
    });
    if (!res.ok) {
      return c.json({ error: 'DB_ERROR', message: await res.text() }, 500);
    }
    const inserted = (await res.json()) as Record<string, unknown>[];
    return c.json({ item: inserted[0] ? mapIncidentRow(inserted[0]) : created, storage: 'supabase' }, 201);
  });

  // APT catalog
  routes.get('/investigations/apts', (c) => {
    return c.json({
      items: [
        {
          id: 'APT-01',
          name: 'Cobalt Mirage',
          aliases: 'UNC-EMERG-19',
          sectors: ['Healthcare', 'Transportation', 'Defense Supply Chain'],
          ttps: ['T1078', 'T1566', 'T1021', 'T1486'],
        },
      ],
    });
  });

  // Body of Evidence (chain of custody)
  routes.get('/investigations/evidence', async (c) => {
    const sb = getSupabaseConfig(c.env);
    if (!sb) {
      return c.json({ items: evidenceStore, storage: 'memory' });
    }
    const res = await fetch(`${sb.url}/rest/v1/dfir_evidence?order=collected_at.desc`, {
      headers: sbHeaders(sb.key),
    });
    if (!res.ok) {
      return c.json({ error: 'DB_ERROR', message: await res.text() }, 500);
    }
    const rows = (await res.json()) as Record<string, unknown>[];
    return c.json({ items: rows.map(mapEvidenceRow), storage: 'supabase' });
  });

  routes.post('/investigations/evidence', requireMinimumPlan('pro'), async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const artifactName = String(body.artifactName || '').trim();
    if (!artifactName) {
      return c.json({ error: 'INVALID_REQUEST', message: 'artifactName is required.' }, 400);
    }
    const created: EvidenceItem = {
      id: `EVD-${Math.floor(1000 + Math.random() * 8999)}`,
      incidentId: String(body.incidentId || 'INC-2026-104'),
      artifactName,
      kind: String(body.kind || 'Artifact'),
      sha256: String(body.sha256 || 'pending-sha256'),
      collectedBy: String(body.collectedBy || 'Analyst'),
      collectedAt: new Date().toISOString(),
      custodyNote: String(body.custodyNote || 'Recorded in Body of Evidence.'),
    };

    const sb = getSupabaseConfig(c.env);
    if (!sb) {
      evidenceStore.unshift(created);
      return c.json({ item: created, storage: 'memory' }, 201);
    }

    const res = await fetch(`${sb.url}/rest/v1/dfir_evidence`, {
      method: 'POST',
      headers: sbHeaders(sb.key, 'return=representation'),
      body: JSON.stringify({
        id: created.id,
        incident_id: created.incidentId,
        artifact_name: created.artifactName,
        kind: created.kind,
        sha256: created.sha256,
        collected_by: created.collectedBy,
        collected_at: created.collectedAt,
        custody_note: created.custodyNote,
      }),
    });
    if (!res.ok) {
      return c.json({ error: 'DB_ERROR', message: await res.text() }, 500);
    }
    const inserted = (await res.json()) as Record<string, unknown>[];
    return c.json({ item: inserted[0] ? mapEvidenceRow(inserted[0]) : created, storage: 'supabase' }, 201);
  });

  // Continuous Monitoring rules
  routes.get('/investigations/monitors', async (c) => {
    const sb = getSupabaseConfig(c.env);
    if (!sb) {
      return c.json({ items: monitorsStore, storage: 'memory' });
    }
    const res = await fetch(`${sb.url}/rest/v1/dfir_monitors?order=id.asc`, {
      headers: sbHeaders(sb.key),
    });
    if (!res.ok) {
      return c.json({ error: 'DB_ERROR', message: await res.text() }, 500);
    }
    const rows = (await res.json()) as Record<string, unknown>[];
    return c.json({ items: rows.map(mapMonitorRow), storage: 'supabase' });
  });

  routes.patch('/investigations/monitors/:id', requireMinimumPlan('pro'), async (c) => {
    const id = c.req.param('id');
    const body = await c.req.json().catch(() => ({}));
    const nextEnabled = typeof body.enabled === 'boolean' ? body.enabled : undefined;

    const sb = getSupabaseConfig(c.env);
    if (!sb) {
      const found = monitorsStore.find((m) => m.id === id);
      if (!found) {
        return c.json({ error: 'NOT_FOUND', message: `Monitor ${id} not found.` }, 404);
      }
      if (typeof nextEnabled === 'boolean') found.enabled = nextEnabled;
      return c.json({ item: found, storage: 'memory' });
    }

    if (typeof nextEnabled !== 'boolean') {
      return c.json({ error: 'INVALID_REQUEST', message: 'enabled boolean is required.' }, 400);
    }

    const res = await fetch(
      `${sb.url}/rest/v1/dfir_monitors?id=eq.${encodeURIComponent(id)}`,
      {
        method: 'PATCH',
        headers: sbHeaders(sb.key, 'return=representation'),
        body: JSON.stringify({ enabled: nextEnabled }),
      }
    );
    if (!res.ok) {
      return c.json({ error: 'DB_ERROR', message: await res.text() }, 500);
    }
    const updated = (await res.json()) as Record<string, unknown>[];
    if (!updated[0]) {
      return c.json({ error: 'NOT_FOUND', message: `Monitor ${id} not found.` }, 404);
    }
    return c.json({ item: mapMonitorRow(updated[0]), storage: 'supabase' });
  });

  // Custom Scripts & GPOs
  routes.get('/investigations/scripts-gpos', async (c) => {
    const sb = getSupabaseConfig(c.env);
    if (!sb) {
      return c.json({ items: scriptsGpoStore, storage: 'memory' });
    }
    const res = await fetch(`${sb.url}/rest/v1/dfir_scripts_gpos?order=id.desc`, {
      headers: sbHeaders(sb.key),
    });
    if (!res.ok) {
      return c.json({ error: 'DB_ERROR', message: await res.text() }, 500);
    }
    const rows = (await res.json()) as Record<string, unknown>[];
    return c.json({ items: rows.map(mapScriptGpoRow), storage: 'supabase' });
  });

  routes.post('/investigations/scripts-gpos', requireMinimumPlan('enterprise'), async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const name = String(body.name || '').trim();
    const code = String(body.code || '').trim();
    if (!name || !code) {
      return c.json({ error: 'INVALID_REQUEST', message: 'name and code are required.' }, 400);
    }
    const created: ScriptGpoItem = {
      id: `PACK-${Math.floor(100 + Math.random() * 899)}`,
      name,
      type: String(body.type || 'PowerShell Script'),
      target: String(body.target || 'Enterprise Fleet'),
      code,
    };

    const sb = getSupabaseConfig(c.env);
    if (!sb) {
      scriptsGpoStore.unshift(created);
      return c.json({ item: created, storage: 'memory' }, 201);
    }

    const res = await fetch(`${sb.url}/rest/v1/dfir_scripts_gpos`, {
      method: 'POST',
      headers: sbHeaders(sb.key, 'return=representation'),
      body: JSON.stringify(created),
    });
    if (!res.ok) {
      return c.json({ error: 'DB_ERROR', message: await res.text() }, 500);
    }
    const inserted = (await res.json()) as Record<string, unknown>[];
    return c.json({ item: inserted[0] ? mapScriptGpoRow(inserted[0]) : created, storage: 'supabase' }, 201);
  });

  return routes;
}
