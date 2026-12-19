import { BaseOSINTAdapter, AdapterConfig, FeedPollOptions } from '../baseAdapter';
import { NormalizedObservable, ObservableType } from '../types/observable';
import { TargetType } from '../types/target';

export interface ThreatFeedItem {
  indicator?: string;
  value?: string;
  type?: ObservableType;
  confidence?: number;
  tags?: string[];
  actor?: string;
  sector?: string;
  country?: string;
  timestamp?: string;
  [key: string]: unknown;
}

const DEFAULT_THREAT_FEED_URL =
  'https://threatfox-api.abuse.ch/api/v1/';

/**
 * Modular feed adapter for external JSON threat indicator feeds.
 * Uses BaseOSINTAdapter.createObservable() for canonicalization, URL defanging,
 * credential scrubbing, and Zod schema validation.
 */
export class ThreatFeedAdapter extends BaseOSINTAdapter {
  readonly name = 'threatfeed';
  readonly supportedTypes: TargetType[] = ['DOMAIN', 'URL', 'IP', 'HASH'];

  constructor(config: AdapterConfig = {}) {
    super(config);
    this.feedUrl = config.feedUrl || DEFAULT_THREAT_FEED_URL;
  }

  async run(target: string, targetType: TargetType): Promise<NormalizedObservable[]> {
    if (!this.supportedTypes.includes(targetType)) {
      throw new Error(`[ThreatFeedAdapter] Unsupported target type: ${targetType}`);
    }

    const items = await this.fetchFeedItems();
    const needle = target.trim().toLowerCase();
    const matched = items.filter((item) => {
      const ind = String(item.indicator || item.value || '').toLowerCase();
      const actor = String(item.actor || '').toLowerCase();
      return ind.includes(needle) || actor.includes(needle);
    });

    return this.normalizeItems(matched);
  }

  async pollFeed(options: FeedPollOptions = {}): Promise<NormalizedObservable[]> {
    const items = await this.fetchFeedItems();
    const sinceMs = options.since ? Date.parse(options.since) : undefined;

    let filtered = items;
    if (sinceMs && !Number.isNaN(sinceMs)) {
      filtered = items.filter((item) => {
        const rawTs = item.timestamp || '';
        const ts = Date.parse(String(rawTs));
        return !Number.isNaN(ts) && ts >= sinceMs;
      });
    }

    if (options.limit && options.limit > 0) {
      filtered = filtered.slice(0, options.limit);
    }

    return this.normalizeItems(filtered);
  }

  normalizeItems(items: ThreatFeedItem[]): NormalizedObservable[] {
    const observables: NormalizedObservable[] = [];

    for (const item of items) {
      if (!item || typeof item !== 'object') continue;
      const rawIndicator = typeof item.indicator === 'string' && item.indicator.trim()
        ? item.indicator.trim()
        : typeof item.value === 'string' && item.value.trim()
          ? item.value.trim()
          : '';
      if (!rawIndicator) continue;

      const obsType: ObservableType = item.type || this.inferObservableType(rawIndicator);
      const baseTags = Array.isArray(item.tags)
        ? item.tags.filter((t): t is string => typeof t === 'string' && t.trim().length > 0)
        : [];
      const tags = ['threat-feed', this.name, ...baseTags];

      if (typeof item.sector === 'string' && item.sector.trim()) {
        tags.push(`sector:${item.sector.trim().toLowerCase().replace(/\s+/g, '-')}`);
      }
      if (typeof item.country === 'string' && item.country.trim()) {
        tags.push(`country:${item.country.trim().toLowerCase()}`);
      }
      if (typeof item.actor === 'string' && item.actor.trim()) {
        tags.push(item.actor.trim().toLowerCase());
      }

      const confidence =
        typeof item.confidence === 'number' && !Number.isNaN(item.confidence)
          ? Math.min(100, Math.max(0, item.confidence))
          : 75;

      const resolvedTs =
        typeof item.timestamp === 'string' && !Number.isNaN(Date.parse(item.timestamp))
          ? new Date(item.timestamp).toISOString()
          : new Date().toISOString();

      observables.push(
        this.createObservable({
          indicator: rawIndicator,
          type: obsType,
          confidence,
          tags,
          metadata: {
            actor: typeof item.actor === 'string' ? item.actor : null,
            sector: typeof item.sector === 'string' ? item.sector : null,
            country: typeof item.country === 'string' ? item.country : null,
          },
          raw_data: item as Record<string, unknown>,
          timestamp: resolvedTs,
        })
      );
    }

    return observables;
  }

  private async fetchFeedItems(): Promise<ThreatFeedItem[]> {
    const response = await this.fetchWithTimeout(this.feedUrl!, {
      headers: {
        'user-agent': 'AOSINT-Collector/1.0',
        accept: 'application/json',
      },
    });

    if (!response.ok) {
      throw new Error(
        `[ThreatFeedAdapter] Feed fetch failed (${response.status}): ${await response.text()}`
      );
    }

    const payload = await response.json();
    if (Array.isArray(payload)) {
      return payload as ThreatFeedItem[];
    }
    if (payload && typeof payload === 'object') {
      const obj = payload as Record<string, unknown>;
      if (Array.isArray(obj.items)) return obj.items as ThreatFeedItem[];
      if (Array.isArray(obj.data)) return obj.data as ThreatFeedItem[];
      if (Array.isArray(obj.results)) return obj.results as ThreatFeedItem[];
    }

    return [];
  }

  private inferObservableType(value: string): ObservableType {
    if (/^https?:\/\//i.test(value) || value.includes('://')) return 'url';
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) return 'ipv4-addr';
    if (/^[a-f0-9]{32}$/i.test(value) || /^[a-f0-9]{64}$/i.test(value)) return 'file-hash';
    return 'domain-name';
  }
}
