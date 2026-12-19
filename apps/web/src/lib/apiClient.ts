import type {
  ApiKeyScope,
  ObservableType,
  StoredObservableRecord,
  TenantRecord,
  ThreatBriefRecord,
  TlpClassification,
  WebhookDeliveryRecord,
  WebhookEventType,
} from '@aosint/core';

export interface MaskedApiKey {
  id: string;
  tenant_id: string;
  name: string;
  key_prefix: string;
  scopes: ApiKeyScope[];
  rate_limit_rpm: number;
  last_used_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface CreatedApiKeyResponse extends MaskedApiKey {
  api_key: string;
  warning: string;
}

export interface MaskedWebhook {
  id: string;
  tenant_id: string;
  name: string;
  url: string;
  signing_secret_masked: string;
  events: WebhookEventType[];
  min_confidence: number;
  filter_types: string[];
  filter_tags: string[];
  filter_actors: string[];
  active: boolean;
  created_at: string;
}

export interface CreatedWebhookResponse extends MaskedWebhook {
  signing_secret: string;
  warning: string;
}

export interface ObservableQueryParams {
  type?: ObservableType | '';
  tag?: string;
  actor?: string;
  source?: string;
  minConfidence?: number;
  q?: string;
  limit?: number;
  offset?: number;
  sort?: 'timestamp' | 'confidence' | 'sighting_count';
  order?: 'asc' | 'desc';
}

export const API_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL || '/api/v1'
).replace(/\/+$/, '');

export class AosintApiError extends Error {
  constructor(
    message: string,
    public readonly status: number,
    public readonly code?: string
  ) {
    super(message);
    this.name = 'AosintApiError';
  }
}

/**
 * Dual-Mode API-First Client (Rule 1 & Rule 5):
 * Every analyst suite feature strictly consumes versioned `/api/v1/...` endpoints with `X-API-Key`.
 */
export class AosintApiClient {
  constructor(private readonly apiKey: string, private readonly baseUrl: string = API_BASE_URL) {}

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const response = await fetch(`${this.baseUrl}${path}`, {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'X-API-Key': this.apiKey,
        ...(init.headers || {}),
      },
    });

    if (!response.ok) {
      const errBody = (await response.json().catch(() => null)) as
        | { error?: string; message?: string }
        | null;
      throw new AosintApiError(
        errBody?.message || errBody?.error || `HTTP ${response.status}`,
        response.status,
        errBody?.error
      );
    }

    return (await response.json()) as T;
  }

  getTenantProfile(): Promise<{
    tenant: TenantRecord;
    current_key: MaskedApiKey;
    available_scopes: ApiKeyScope[];
  }> {
    return this.request('/tenants/me');
  }

  queryObservables(params: ObservableQueryParams = {}): Promise<{
    items: StoredObservableRecord[];
    total: number;
    limit: number;
    offset: number;
    tenant_id: string;
  }> {
    const qs = new URLSearchParams();
    if (params.type) qs.set('type', params.type);
    if (params.tag) qs.set('tag', params.tag);
    if (params.actor) qs.set('actor', params.actor);
    if (params.source) qs.set('source', params.source);
    if (params.minConfidence !== undefined && params.minConfidence > 0) {
      qs.set('minConfidence', String(params.minConfidence));
    }
    if (params.q) qs.set('q', params.q);
    if (params.limit) qs.set('limit', String(params.limit));
    if (params.offset) qs.set('offset', String(params.offset));
    if (params.sort) qs.set('sort', params.sort);
    if (params.order) qs.set('order', params.order);

    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request(`/observables${suffix}`);
  }

  ingestObservables(payload: Record<string, unknown>): Promise<{
    ingested: number;
    created: number;
    updated: number;
  }> {
    return this.request('/observables/ingest', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  triggerFeedSync(): Promise<{
    ransomwatch_collected: number;
    breach_collected: number;
    created: number;
    updated: number;
    errors: string[];
  }> {
    return this.request('/ingestion/sync', { method: 'POST' });
  }

  async downloadExport(
    format: 'json' | 'stix21',
    params: ObservableQueryParams = {},
    ids?: string[]
  ): Promise<{ filename: string; content: string; contentType: string }> {
    const qs = new URLSearchParams({ format });
    if (params.type) qs.set('type', params.type);
    if (params.tag) qs.set('tag', params.tag);
    if (params.actor) qs.set('actor', params.actor);
    if (params.minConfidence !== undefined && params.minConfidence > 0) {
      qs.set('minConfidence', String(params.minConfidence));
    }
    if (params.q) qs.set('q', params.q);
    if (ids && ids.length > 0) qs.set('ids', ids.join(','));

    const response = await fetch(`${this.baseUrl}/exports/observables?${qs.toString()}`, {
      headers: { 'X-API-Key': this.apiKey },
    });

    if (!response.ok) {
      throw new AosintApiError(`Export failed (HTTP ${response.status})`, response.status);
    }

    const content = await response.text();
    const contentType = response.headers.get('Content-Type') || 'application/json';
    const filename =
      format === 'stix21' ? 'aosint-observables.stix.json' : 'aosint-observables.json';

    return { filename, content, contentType };
  }

  listApiKeys(): Promise<{ items: MaskedApiKey[]; total: number }> {
    return this.request('/api-keys');
  }

  createApiKey(body: {
    name: string;
    scopes: ApiKeyScope[];
    mode?: 'live' | 'test';
  }): Promise<CreatedApiKeyResponse> {
    return this.request('/api-keys', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  revokeApiKey(id: string): Promise<{ revoked: boolean; item: MaskedApiKey }> {
    return this.request(`/api-keys/${encodeURIComponent(id)}`, { method: 'DELETE' });
  }

  listWebhooks(): Promise<{ items: MaskedWebhook[]; total: number }> {
    return this.request('/webhooks');
  }

  createWebhook(body: {
    name: string;
    url: string;
    events: WebhookEventType[];
    min_confidence: number;
    filter_types?: string[];
    filter_tags?: string[];
    filter_actors?: string[];
  }): Promise<CreatedWebhookResponse> {
    return this.request('/webhooks', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  updateWebhook(
    id: string,
    patch: Partial<{ active: boolean; min_confidence: number; name: string }>
  ): Promise<{ item: MaskedWebhook }> {
    return this.request(`/webhooks/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(patch),
    });
  }

  deleteWebhook(id: string): Promise<{ deleted: boolean; id: string }> {
    return this.request(`/webhooks/${encodeURIComponent(id)}`, { method: 'DELETE' });
  }

  testWebhook(id: string): Promise<{
    delivery: WebhookDeliveryRecord;
    signature_header: string;
  }> {
    return this.request(`/webhooks/${encodeURIComponent(id)}/test`, { method: 'POST' });
  }

  listWebhookDeliveries(id: string): Promise<{ items: WebhookDeliveryRecord[]; total: number }> {
    return this.request(`/webhooks/${encodeURIComponent(id)}/deliveries`);
  }

  listBriefs(): Promise<{ items: ThreatBriefRecord[]; total: number }> {
    return this.request('/briefs');
  }

  createBrief(body: {
    title: string;
    observableIds: string[];
    classification: TlpClassification;
    analystNotes?: string;
  }): Promise<{ item: ThreatBriefRecord }> {
    return this.request('/briefs', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  syncIngestion(): Promise<{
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
  }> {
    return this.request('/ingestion/sync', {
      method: 'POST',
      body: JSON.stringify({}),
    });
  }

  listFeeds(): Promise<{ items: Array<{ id: string; name: string; url: string; source_tag: string; format: string; poll_interval_minutes: number; enabled: boolean; created_at: string }> }> {
    return this.request('/feeds');
  }

  createFeed(input: {
    name: string;
    url: string;
    source_tag?: string;
    format?: 'json-array' | 'normalized-batch';
    poll_interval_minutes?: number;
  }): Promise<{ item: { id: string; name: string; url: string; source_tag: string } }> {
    return this.request('/feeds', {
      method: 'POST',
      body: JSON.stringify(input),
    });
  }

  testFeed(id: string): Promise<{ ok: boolean; parsed_count: number; created: number; updated: number }> {
    return this.request(`/feeds/${encodeURIComponent(id)}/test`, {
      method: 'POST',
      body: JSON.stringify({}),
    });
  }

  deleteFeed(id: string): Promise<{ deleted: boolean; id: string }> {
    return this.request(`/feeds/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  }

  listConnectors(): Promise<{
    items: Array<{ id: string; name: string; platform: string; default_source: string; default_confidence: number; enabled: boolean }>;
    ingest_endpoint: string;
  }> {
    return this.request('/connectors');
  }

  createConnector(input: {
    name: string;
    platform: 'siem' | 'edr' | 'firewall' | 'dns' | 'geospatial' | 'custom';
    default_source?: string;
    default_confidence?: number;
  }): Promise<{ item: { id: string; name: string; platform: string; default_source: string } }> {
    return this.request('/connectors', {
      method: 'POST',
      body: JSON.stringify(input),
    });
  }
  listKeys(): Promise<{
    items: Array<{
      id: string;
      name: string;
      key_prefix: string;
      scopes: string[];
      rate_limit_rpm: number;
      created_at: string;
      revoked_at?: string;
    }>;
  }> {
    return this.request('/keys');
  }

  createKey(input: {
    name: string;
    scopes?: string[];
    rate_limit_rpm?: number;
  }): Promise<{
    id: string;
    name: string;
    key_prefix: string;
    scopes: string[];
    api_key: string;
    note: string;
  }> {
    return this.request('/keys', {
      method: 'POST',
      body: JSON.stringify(input),
    });
  }

  revokeKey(id: string): Promise<{ revoked: boolean; id: string }> {
    return this.request(`/keys/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  }
  ingestNormalizedObservables(
    observables: Array<{
      indicator: string;
      type: string;
      confidence: number;
      source: string;
      timestamp: string;
      tags?: string[];
      metadata?: Record<string, unknown>;
    }>
  ): Promise<{
    ingested: number;
    created: number;
    updated: number;
  }> {
    return this.request('/observables/ingest', {
      method: 'POST',
      body: JSON.stringify({
        format: 'normalized',
        observables,
      }),
    });
  }
}
/**
 * Triggers a browser file download from an in-memory text payload.
 */
export function triggerFileDownload(filename: string, content: string, contentType: string): void {
  const blob = new Blob([content], { type: contentType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}




