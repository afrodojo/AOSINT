export type TargetType = 'DOMAIN' | 'IP' | 'USER' | 'EMAIL' | 'URL' | 'HASH';
export type ObservableType = 'domain' | 'ip' | 'email' | 'url' | 'hash' | 'username' | string;
export type TlpClassification = 'TLP:CLEAR' | 'TLP:GREEN' | 'TLP:AMBER' | 'TLP:AMBER+STRICT' | 'TLP:RED' | string;
export type WebhookEventType = string;

export type ApiKeyScope =
  | 'observables:read'
  | 'observables:write'
  | 'keys:read'
  | 'keys:manage'
  | 'webhooks:read'
  | 'webhooks:manage'
  | 'briefs:read'
  | 'briefs:write'
  | 'exports:read'
  | 'feeds:read'
  | 'billing:read'
  | string;

export const ALL_API_KEY_SCOPES: ReadonlyArray<ApiKeyScope> = [
  'observables:read',
  'observables:write',
  'keys:read',
  'keys:manage',
  'webhooks:read',
  'webhooks:manage',
  'briefs:read',
  'briefs:write',
  'exports:read',
  'feeds:read',
  'billing:read',
];

export interface IntelligenceFinding {
  id: string;
  jobId?: string;
  target: string;
  entityType: 'INFRASTRUCTURE' | 'VULNERABILITY' | 'BREACH' | 'SUBDOMAIN' | 'SOCIAL_PROFILE';
  source: string;
  confidence: number;
  data: Record<string, unknown>;
  timestamp: string;
}

export interface AssessmentJob {
  jobId: string;
  target: string;
  targetType: TargetType;
  status: 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'FAILED';
  progress: number;
  createdAt: string;
  updatedAt: string;
  options?: {
    adapters?: string[];
    priority?: number;
  };
}

export interface TenantRecord {
  id: string;
  name: string;
  slug?: string;
  plan?: string;
  subscription_status?: string;
  api_key?: string;
  created_at?: string;
  [key: string]: unknown;
}

export interface ApiKeyRecord {
  id: string;
  tenant_id: string;
  name?: string;
  key_prefix?: string;
  key_hash?: string;
  scopes?: ApiKeyScope[];
  revoked_at?: string | null;
  expires_at?: string | null;
  created_at?: string;
  last_used_at?: string | null;
  [key: string]: unknown;
}

export interface NormalizedObservable {
  id?: string;
  tenant_id?: string;
  type?: ObservableType;
  value: string;
  source?: string;
  confidence?: number;
  tags?: string[];
  metadata?: Record<string, unknown>;
  observed_at?: string;
  created_at?: string;
  [key: string]: unknown;
}

export interface StoredObservableRecord extends NormalizedObservable {
  id: string;
  created_at: string;
}

export interface PersistedObservable extends StoredObservableRecord {}

export interface ThreatBriefRecord {
  id: string;
  tenant_id?: string;
  title: string;
  tlp?: TlpClassification;  summary?: string;
  content?: string;
  created_at: string;
  [key: string]: unknown;
}

export interface WebhookRecord {
  id: string;
  tenant_id?: string;
  url: string;
  secret?: string;
  events?: WebhookEventType[];
  active?: boolean;
  created_at?: string;
  [key: string]: unknown;
}

export interface WebhookDeliveryRecord {
  id: string;
  webhook_id: string;
  event?: string;
  status_code?: number;
  delivered_at?: string;
  [key: string]: unknown;
}

export interface DataRepositoryClient {
  list<T = Record<string, unknown>>(table: string, filter?: Record<string, unknown>): Promise<T[]>;
  getById<T = Record<string, unknown>>(table: string, id: string): Promise<T | null>;
  create<T extends Record<string, unknown> = Record<string, unknown>>(
    table: string,
    data: Omit<T, 'id'> & { id?: string }
  ): Promise<T>;
  update<T = Record<string, unknown>>(
    table: string,
    id: string,
    patch: Record<string, unknown>
  ): Promise<T>;
  delete(table: string, id: string): Promise<void>;
  upsert?<T extends Record<string, unknown> = Record<string, unknown>>(
    table: string,
    data: Omit<T, 'id'> & { id?: string }
  ): Promise<T>;
}

export class InMemoryRepositoryClient implements DataRepositoryClient {
  private readonly tables = new Map<string, Map<string, Record<string, unknown>>>();

  private getTable(name: string): Map<string, Record<string, unknown>> {
    let tbl = this.tables.get(name);
    if (!tbl) {
      tbl = new Map();
      this.tables.set(name, tbl);
    }
    return tbl;
  }

  async list<T = Record<string, unknown>>(table: string, filter?: Record<string, unknown>): Promise<T[]> {
    const rows = Array.from(this.getTable(table).values());
    if (!filter || Object.keys(filter).length === 0) {
      return rows as T[];
    }
    return rows.filter((row) =>
      Object.entries(filter).every(([k, v]) => v === undefined || row[k] === v)
    ) as T[];
  }

  async getById<T = Record<string, unknown>>(table: string, id: string): Promise<T | null> {
    const row = this.getTable(table).get(id);
    return (row ? (row as T) : null);
  }

  async create<T extends Record<string, unknown> = Record<string, unknown>>(
    table: string,
    data: Omit<T, 'id'> & { id?: string }
  ): Promise<T> {
    const tbl = this.getTable(table);
    const id = data.id || crypto.randomUUID();
    const record: Record<string, unknown> = {
      created_at: new Date().toISOString(),
      ...data,
      id,
    };
    tbl.set(id, record);
    return record as T;
  }

  async update<T = Record<string, unknown>>(
    table: string,
    id: string,
    patch: Record<string, unknown>
  ): Promise<T> {
    const tbl = this.getTable(table);
    const existing = tbl.get(id) || { id };
    const updated = { ...existing, ...patch, id };
    tbl.set(id, updated);
    return updated as T;
  }

  async delete(table: string, id: string): Promise<void> {
    this.getTable(table).delete(id);
  }

  async upsert<T extends Record<string, unknown> = Record<string, unknown>>(
    table: string,
    data: Omit<T, 'id'> & { id?: string }
  ): Promise<T> {
    if (data.id && this.getTable(table).has(data.id)) {
      return this.update<T>(table, data.id, data as Record<string, unknown>);
    }
    return this.create<T>(table, data);
  }
}

class SupabaseRestRepositoryClient implements DataRepositoryClient {
  private readonly baseUrl: string;
  private readonly apiKey: string;
  private readonly fallback = new InMemoryRepositoryClient();

  constructor(url: string, key: string) {
    this.baseUrl = url.replace(/\/+$/, '');
    this.apiKey = key;
  }

  private headers(prefer?: string): Record<string, string> {
    const h: Record<string, string> = {
      apikey: this.apiKey,
      Authorization: `Bearer ${this.apiKey}`,
      'Content-Type': 'application/json',
    };
    if (prefer) h.Prefer = prefer;
    return h;
  }

  async list<T = Record<string, unknown>>(table: string, filter?: Record<string, unknown>): Promise<T[]> {
    try {
      const qs = new URLSearchParams({ select: '*' });
      if (filter) {
        for (const [k, v] of Object.entries(filter)) {
          if (v !== undefined && v !== null) {
            qs.set(k, `eq.${String(v)}`);
          }
        }
      }
      const res = await fetch(`${this.baseUrl}/rest/v1/${encodeURIComponent(table)}?${qs.toString()}`, {
        headers: this.headers(),
      });
      if (!res.ok) return this.fallback.list<T>(table, filter);
      return (await res.json()) as T[];
    } catch {
      return this.fallback.list<T>(table, filter);
    }
  }

  async getById<T = Record<string, unknown>>(table: string, id: string): Promise<T | null> {
    try {
      const qs = new URLSearchParams({
        select: '*',
        id: `eq.${id}`,
        limit: '1',
      });
      const res = await fetch(`${this.baseUrl}/rest/v1/${encodeURIComponent(table)}?${qs.toString()}`, {
        headers: this.headers(),
      });
      if (!res.ok) return this.fallback.getById<T>(table, id);
      const rows = (await res.json()) as T[];
      return rows[0] ?? null;
    } catch {
      return this.fallback.getById<T>(table, id);
    }
  }

  async create<T extends Record<string, unknown> = Record<string, unknown>>(
    table: string,
    data: Omit<T, 'id'> & { id?: string }
  ): Promise<T> {
    try {
      const payload = {
        id: data.id || crypto.randomUUID(),
        ...data,
      };
      const res = await fetch(`${this.baseUrl}/rest/v1/${encodeURIComponent(table)}`, {
        method: 'POST',
        headers: this.headers('return=representation'),
        body: JSON.stringify(payload),
      });
      if (!res.ok) return this.fallback.create<T>(table, payload as Omit<T, 'id'> & { id?: string });
      const rows = (await res.json()) as T[];
      return rows[0] ?? (payload as unknown as T);
    } catch {
      return this.fallback.create<T>(table, data);
    }
  }

  async update<T = Record<string, unknown>>(
    table: string,
    id: string,
    patch: Record<string, unknown>
  ): Promise<T> {
    try {
      const qs = new URLSearchParams({ id: `eq.${id}` });
      const res = await fetch(`${this.baseUrl}/rest/v1/${encodeURIComponent(table)}?${qs.toString()}`, {
        method: 'PATCH',
        headers: this.headers('return=representation'),
        body: JSON.stringify(patch),
      });
      if (!res.ok) return this.fallback.update<T>(table, id, patch);
      const rows = (await res.json()) as T[];
      return rows[0] ?? ({ id, ...patch } as unknown as T);
    } catch {
      return this.fallback.update<T>(table, id, patch);
    }
  }

  async delete(table: string, id: string): Promise<void> {
    try {
      const qs = new URLSearchParams({ id: `eq.${id}` });
      await fetch(`${this.baseUrl}/rest/v1/${encodeURIComponent(table)}?${qs.toString()}`, {
        method: 'DELETE',
        headers: this.headers(),
      });
    } catch {
      // ignore network failure on delete
    }
    await this.fallback.delete(table, id);
  }

  async upsert<T extends Record<string, unknown> = Record<string, unknown>>(
    table: string,
    data: Omit<T, 'id'> & { id?: string }
  ): Promise<T> {
    try {
      const payload = {
        id: data.id || crypto.randomUUID(),
        ...data,
      };
      const res = await fetch(`${this.baseUrl}/rest/v1/${encodeURIComponent(table)}`, {
        method: 'POST',
        headers: this.headers('resolution=merge-duplicates,return=representation'),
        body: JSON.stringify(payload),
      });
      if (!res.ok) return this.fallback.upsert<T>(table, payload as Omit<T, 'id'> & { id?: string });
      const rows = (await res.json()) as T[];
      return rows[0] ?? (payload as unknown as T);
    } catch {
      return this.fallback.upsert<T>(table, data);
    }
  }
}

export function createSupabaseClientFromEnv(env: Record<string, string | undefined>): DataRepositoryClient {
  const url = env.SUPABASE_URL;
  const key = env.SUPABASE_SECRET_KEY || env.SUPABASE_SERVICE_ROLE_KEY || env.SUPABASE_ANON_KEY;
  if (url && key && !url.includes('your_') && !key.includes('your_')) {
    return new SupabaseRestRepositoryClient(url, key);
  }
  return new InMemoryRepositoryClient();
}

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const enc = new TextEncoder();
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', cryptoKey, enc.encode(message));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function hashApiKey(rawKey: string, pepper = ''): Promise<string> {
  return hmacSha256Hex(pepper || 'aosint-default-pepper', rawKey);
}

export function generateApiKey(mode = 'live'): { rawKey: string; keyPrefix: string } {
  const prefix = `aosint_${mode}_`;
  const randomPart = crypto.randomUUID().replace(/-/g, '') + crypto.randomUUID().replace(/-/g, '').slice(0, 16);
  const rawKey = `${prefix}${randomPart}`;
  return { rawKey, keyPrefix: rawKey.slice(0, 14) };
}

export function generateWebhookSecret(): string {
  return `whsec_${crypto.randomUUID().replace(/-/g, '')}`;
}

export function validateWebhookUrl(rawUrl: string, allowLocalhost = false): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol === 'https:') return true;
    if (allowLocalhost && parsed.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(parsed.hostname)) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export function defangDeep<T>(input: T): T {
  if (typeof input === 'string') {
    return input
      .replace(/https?:\/\//gi, (m) => m.replace('://', '[://]'))
      .replace(/\./g, '[.]') as unknown as T;
  }
  if (Array.isArray(input)) {
    return input.map((item) => defangDeep(item)) as unknown as T;
  }
  if (input && typeof input === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(input as Record<string, unknown>)) {
      out[k] = defangDeep(v);
    }
    return out as T;
  }
  return input;
}

const PROHIBITED_CREDENTIAL_KEYS = new Set([
  'password',
  'passwd',
  'secret',
  'api_key',
  'apikey',
  'token',
  'private_key',
  'credentials',
]);

export function containsProhibitedCredentialKeys(obj: unknown): boolean {
  if (!obj || typeof obj !== 'object') return false;
  if (Array.isArray(obj)) {
    return obj.some((item) => containsProhibitedCredentialKeys(item));
  }
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    if (PROHIBITED_CREDENTIAL_KEYS.has(k.toLowerCase())) return true;
    if (containsProhibitedCredentialKeys(v)) return true;
  }
  return false;
}

export class NarrativeEnricher {
  async enrich(items: NormalizedObservable[]): Promise<NormalizedObservable[]> {
    return items.map((item) => ({
      ...item,
      narrative: item.metadata?.narrative || `Observed ${item.type || 'observable'} ${item.value}`,
    }));
  }
}

export class ObservableDeduplicator {
  private readonly items: PersistedObservable[] = [];

  constructor(private readonly db?: DataRepositoryClient) {}

  async add(obs: NormalizedObservable): Promise<PersistedObservable> {
    const existing = this.items.find((i) => i.value === obs.value && i.tenant_id === obs.tenant_id);
    if (existing) {
      return existing;
    }
    const record: PersistedObservable = {
      id: obs.id || crypto.randomUUID(),
      created_at: obs.created_at || new Date().toISOString(),
      ...obs,
    };
    this.items.push(record);
    if (this.db?.create) {
      await this.db.create('osint_observables', record).catch(() => {});
    }
    return record;
  }

  async upsertBatch(
    observables: NormalizedObservable[],
    context?: { tenantId?: string }
  ): Promise<{ results: Array<{ record: PersistedObservable; events: string[] }> }> {
    const results: Array<{ record: PersistedObservable; events: string[] }> = [];
    for (const obs of observables) {
      const normalizedObs: NormalizedObservable = context?.tenantId && !obs.tenant_id
        ? { ...obs, tenant_id: context.tenantId }
        : obs;
      const record = await this.add(normalizedObs);
      results.push({ record, events: [] });
    }
    return { results };
  }

  async query(filter?: Record<string, unknown>): Promise<{ items: PersistedObservable[]; total: number }> {
    let source = [...this.items];
    if (this.db?.list && source.length === 0) {
      const dbItems = await this.db.list<PersistedObservable>('osint_observables').catch(() => []);
      source = dbItems;
    }
    if (filter?.tenant_id) {
      source = source.filter((i) => !i.tenant_id || i.tenant_id === filter.tenant_id);
    }
    return { items: source, total: source.length };
  }
}

export async function dispatchMatchingWebhooks(
  db: DataRepositoryClient | undefined,
  event: string,
  payload: Record<string, unknown>
): Promise<void> {
  if (!db?.list) return;
  const hooks = await db.list<WebhookRecord>('webhooks').catch(() => []);
  for (const hook of hooks) {
    if (hook.active === false || !hook.url) continue;
    if (Array.isArray(hook.events) && hook.events.length > 0 && !hook.events.includes(event)) continue;
    try {
      await fetch(hook.url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ event, payload, timestamp: new Date().toISOString() }),
      });
    } catch {
      // ignore webhook delivery failures
    }
  }
}

export class CredentialBreachAdapter {
  constructor(private readonly config?: Record<string, unknown>) {}

  async poll(): Promise<NormalizedObservable[]> {
    void this.config;
    return [];
  }
}

export function generateThreatBrief(input: {
  title?: string;
  tlp?: TlpClassification;
  summary?: string;
  tenant_id?: string;
  observables?: NormalizedObservable[];
}): ThreatBriefRecord {
  const count = input.observables?.length ?? 0;
  return {
    id: crypto.randomUUID(),
    tenant_id: input.tenant_id,
    title: input.title || 'AOSINT Threat Assessment Brief',
    tlp: input.tlp || 'TLP:AMBER',
    summary: `Generated threat brief covering ${count} observable(s).`,
    content: input.summary || `Threat brief generated at ${new Date().toISOString()} (${count} observables).`,
    created_at: new Date().toISOString(),
  };
}

export function buildStix21Bundle(observables: NormalizedObservable[]): Record<string, unknown> {
  return {
    type: 'bundle',
    id: `bundle--${crypto.randomUUID()}`,
    objects: observables.map((obs) => ({
      type: 'indicator',
      spec_version: '2.1',
      id: `indicator--${obs.id || crypto.randomUUID()}`,
      created: obs.created_at || new Date().toISOString(),
      modified: obs.created_at || new Date().toISOString(),
      pattern: `[file:name = '${String(obs.value).replace(/'/g, "\\'")}']`,
      pattern_type: 'stix',
      valid_from: obs.created_at || new Date().toISOString(),
    })),
  };
}

