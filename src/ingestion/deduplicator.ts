import { DataRepositoryClient } from '../storage/supabaseClient';
import {
  NormalizedObservable,
  ObservableFilter,
  StoredObservableRecord,
} from '../types/observable';
import { WebhookEventType } from '../types/platform';
import { validateNormalizedObservable } from '../schemas/observable';
import {
  buildIndicatorKey,
  canonicalizeIndicator,
  defangDeep,
  scrubCredentials,
} from '../utils/opsec';

export interface DeduplicationOptions {
  /** Confidence increment when corroborated by a new distinct source (default: +10) */
  newSourceConfidenceBoost?: number;
  /** Confidence increment on repeat sighting from the same source (default: +3) */
  sameSourceConfidenceBoost?: number;
  /** Maximum confidence ceiling (default: 100) */
  maxConfidence?: number;
  /** Threshold at or above which `observable.high_confidence` event fires (default: 80) */
  highConfidenceThreshold?: number;
  /** Supabase table name (default: 'osint_observables') */
  collectionName?: string;
}

export interface UpsertContext {
  tenantId: string;
  jobId?: string;
}

export interface DeduplicationResult {
  action: 'created' | 'updated';
  record: StoredObservableRecord;
  previousConfidence?: number;
  confidenceDelta: number;
  events: WebhookEventType[];
}

export interface BatchDeduplicationSummary {
  total: number;
  created: number;
  updated: number;
  results: DeduplicationResult[];
}

/**
 * Deduplication and confidence-corroboration layer backed by Supabase's `osint_observables` table.
 * Prevents duplicate rows by matching on canonical `(tenant_id, type, indicator)` and increments
 * confidence scores and sighting counts in place.
 */
export class ObservableDeduplicator {
  private readonly newSourceBoost: number;
  private readonly sameSourceBoost: number;
  private readonly maxConfidence: number;
  private readonly highConfidenceThreshold: number;
  private readonly collectionName: string;

  constructor(
    private readonly client: DataRepositoryClient,
    options: DeduplicationOptions = {}
  ) {
    this.newSourceBoost = options.newSourceConfidenceBoost ?? 10;
    this.sameSourceBoost = options.sameSourceConfidenceBoost ?? 3;
    this.maxConfidence = options.maxConfidence ?? 100;
    this.highConfidenceThreshold = options.highConfidenceThreshold ?? 80;
    this.collectionName = options.collectionName ?? 'osint_observables';
  }

  /**
   * Hardens, deduplicates, and persists a single normalized observable into Supabase.
   */
  async upsert(
    rawInput: NormalizedObservable,
    context: UpsertContext
  ): Promise<DeduplicationResult> {
    const tenantId = context.tenantId.trim();
    if (!tenantId) {
      throw new Error('[ObservableDeduplicator] tenantId is required.');
    }

    // Defense-in-depth: re-apply credential scrubbing, URL defanging, and schema validation
    const safeIndicator = canonicalizeIndicator(rawInput.indicator, rawInput.type);
    const observable = validateNormalizedObservable({
      ...rawInput,
      indicator: safeIndicator,
      metadata: defangDeep(scrubCredentials(rawInput.metadata ?? {})),
      raw_data: defangDeep(scrubCredentials(rawInput.raw_data ?? {})),
    });

    const indicatorKey = buildIndicatorKey(tenantId, observable.type, observable.indicator);
    const actor =
      typeof observable.metadata.actor === 'string' && observable.metadata.actor.trim().length > 0
        ? observable.metadata.actor.trim()
        : undefined;

    // Look up existing observable in Supabase `osint_observables`
    const existingMatches = await this.client.list<StoredObservableRecord>(
      this.collectionName,
      { indicator_key: indicatorKey }
    );
    const existing = existingMatches[0];

    if (!existing) {
      const created = await this.client.create<StoredObservableRecord>(
        this.collectionName,
        {
          ...observable,
          tenant_id: tenantId,
          indicator_key: indicatorKey,
          sources: [observable.source],
          actor,
          sighting_count: 1,
          first_seen: observable.timestamp,
          last_seen: observable.timestamp,
          job_id: context.jobId,
        }
      );

      const events: WebhookEventType[] = ['observable.created'];
      if (created.confidence >= this.highConfidenceThreshold) {
        events.push('observable.high_confidence');
      }

      return {
        action: 'created',
        record: created,
        confidenceDelta: 0,
        events,
      };
    }

    // Duplicate detected: increment confidence & sighting count instead of creating a duplicate row
    const existingSources = Array.isArray(existing.sources) && existing.sources.length > 0
      ? existing.sources
      : [existing.source];
    const isNewSource = !existingSources.includes(observable.source);
    const boost = isNewSource ? this.newSourceBoost : this.sameSourceBoost;

    const baseConfidence = Math.max(existing.confidence, observable.confidence);
    const updatedConfidence = Math.min(this.maxConfidence, Math.round(baseConfidence + boost));
    const confidenceDelta = updatedConfidence - existing.confidence;

    const mergedTags = Array.from(new Set([...(existing.tags || []), ...observable.tags]));
    const mergedSources = isNewSource
      ? [...existingSources, observable.source]
      : existingSources;

    const mergedMetadata = this.mergeMetadata(existing.metadata || {}, observable.metadata || {});
    const latestTimestamp = this.maxIsoTimestamp(
      existing.last_seen || existing.timestamp,
      observable.timestamp
    );

    const updated = await this.client.update<StoredObservableRecord>(
      this.collectionName,
      existing.id,
      {
        confidence: updatedConfidence,
        tags: mergedTags,
        sources: mergedSources,
        source: observable.source,
        actor: actor || existing.actor,
        metadata: mergedMetadata,
        raw_data: observable.raw_data,
        sighting_count: (existing.sighting_count || 1) + 1,
        last_seen: latestTimestamp,
        timestamp: latestTimestamp,
        job_id: context.jobId || existing.job_id,
      }
    );

    const events: WebhookEventType[] = [];
    if (confidenceDelta > 0) {
      events.push('observable.confidence_increased');
    }
    if (
      updated.confidence >= this.highConfidenceThreshold &&
      (existing.confidence < this.highConfidenceThreshold || confidenceDelta > 0)
    ) {
      events.push('observable.high_confidence');
    }

    return {
      action: 'updated',
      record: updated,
      previousConfidence: existing.confidence,
      confidenceDelta,
      events,
    };
  }

  /**
   * Batch deduplication & upsert helper.
   */
  async upsertBatch(
    observables: NormalizedObservable[],
    context: UpsertContext
  ): Promise<BatchDeduplicationSummary> {
    const results: DeduplicationResult[] = [];
    let created = 0;
    let updated = 0;

    for (const obs of observables) {
      const result = await this.upsert(obs, context);
      results.push(result);
      if (result.action === 'created') created += 1;
      else updated += 1;
    }

    return {
      total: results.length,
      created,
      updated,
      results,
    };
  }

  /**
   * Query observables with multi-facet filtering, sorting, pagination, and default URL defanging.
   */
  async query(
    filter: ObservableFilter = {}
  ): Promise<{ items: StoredObservableRecord[]; total: number }> {
    const allRecords = await this.client.list<StoredObservableRecord>(
      this.collectionName
    );

    const filtered = allRecords.filter((rec) => {
      if (filter.tenantId) {
        const allowGlobal = filter.includeGlobal !== false;
        if (rec.tenant_id !== filter.tenantId && !(allowGlobal && rec.tenant_id === 'global')) {
          return false;
        }
      }
      if (filter.type && rec.type !== filter.type) return false;
      if (filter.source) {
        const srcLower = filter.source.toLowerCase();
        const sources = Array.isArray(rec.sources) ? rec.sources : [rec.source];
        if (!sources.some((s) => s.toLowerCase() === srcLower)) return false;
      }
      if (filter.actor) {
        const actorNeedle = filter.actor.trim().toLowerCase();
        const recActor = String(rec.actor || rec.metadata?.actor || '').toLowerCase();
        if (!recActor.includes(actorNeedle)) return false;
      }
      if (filter.tags && filter.tags.length > 0) {
        const recTags = new Set((rec.tags || []).map((t) => t.toLowerCase()));
        const matchesAll = filter.tags.every((t) => recTags.has(t.trim().toLowerCase()));
        if (!matchesAll) return false;
      }
      if (filter.minConfidence !== undefined && rec.confidence < filter.minConfidence) {
        return false;
      }
      if (filter.maxConfidence !== undefined && rec.confidence > filter.maxConfidence) {
        return false;
      }
      if (filter.since) {
        const sinceMs = Date.parse(filter.since);
        if (!Number.isNaN(sinceMs) && Date.parse(rec.timestamp) < sinceMs) return false;
      }
      if (filter.until) {
        const untilMs = Date.parse(filter.until);
        if (!Number.isNaN(untilMs) && Date.parse(rec.timestamp) > untilMs) return false;
      }
      if (filter.q) {
        const q = filter.q.trim().toLowerCase();
        const searchable = [
          rec.indicator,
          rec.source,
          rec.actor,
          ...(rec.tags || []),
          JSON.stringify(rec.metadata || {}),
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();
        if (!searchable.includes(q)) return false;
      }
      return true;
    });

    const sortField = filter.sort ?? 'timestamp';
    const orderMul = filter.order === 'asc' ? 1 : -1;
    filtered.sort((a, b) => {
      if (sortField === 'confidence') return (a.confidence - b.confidence) * orderMul;
      if (sortField === 'sighting_count') {
        return ((a.sighting_count || 1) - (b.sighting_count || 1)) * orderMul;
      }
      return (Date.parse(a.timestamp) - Date.parse(b.timestamp)) * orderMul;
    });

    const total = filtered.length;
    const offset = filter.offset ?? 0;
    const limit = filter.limit ?? 50;
    const page = filtered.slice(offset, offset + limit).map((rec) => defangDeep(rec));

    return { items: page, total };
  }

  private mergeMetadata(
    existing: Record<string, unknown>,
    incoming: Record<string, unknown>
  ): Record<string, unknown> {
    const merged: Record<string, unknown> = { ...existing };
    for (const [key, value] of Object.entries(incoming)) {
      if (value === undefined || value === null) continue;
      if (Array.isArray(value) && Array.isArray(merged[key])) {
        merged[key] = Array.from(new Set([...(merged[key] as unknown[]), ...value]));
      } else {
        merged[key] = value;
      }
    }
    return merged;
  }

  private maxIsoTimestamp(a: string, b: string): string {
    const aMs = Date.parse(a);
    const bMs = Date.parse(b);
    if (Number.isNaN(aMs)) return b;
    if (Number.isNaN(bMs)) return a;
    return aMs >= bMs ? a : b;
  }
}
