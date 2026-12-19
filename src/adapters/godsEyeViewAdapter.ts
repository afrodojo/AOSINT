import { BaseOSINTAdapter, AdapterConfig, FeedPollOptions } from '../baseAdapter';
import { NormalizedObservable, ObservableType } from '../types/observable';
import { TargetType } from '../types/target';

export interface GodsEyeViewEvent {
  id?: string;
  indicator?: string;
  value?: string;
  callsign?: string;
  vesselName?: string;
  mmsi?: string;
  icao24?: string;
  domain?: string;
  ip?: string;
  url?: string;
  category?: string;
  layer?: string;
  latitude?: number;
  lat?: number;
  longitude?: number;
  lon?: number;
  lng?: number;
  altitude?: number;
  heading?: number;
  speed?: number;
  confidence?: number;
  tags?: string[];
  timestamp?: string;
  [key: string]: unknown;
}

export class GodsEyeViewAdapter extends BaseOSINTAdapter {
  readonly name = 'gods-eye-view';
  readonly supportedTypes: TargetType[] = ['DOMAIN', 'URL', 'IP', 'HASH'];

  constructor(config: AdapterConfig = {}) {
    super(config);
    this.feedUrl = config.feedUrl;
  }

  async run(target: string, targetType: TargetType): Promise<NormalizedObservable[]> {
    if (!this.supportedTypes.includes(targetType)) {
      throw new Error(`[GodsEyeViewAdapter] Unsupported target type: ${targetType}`);
    }
    const items = await this.fetchEvents();
    const needle = target.trim().toLowerCase();
    const matched = items.filter((item) => JSON.stringify(item).toLowerCase().includes(needle));
    return this.normalizeEvents(matched);
  }

  async pollFeed(options: FeedPollOptions = {}): Promise<NormalizedObservable[]> {
    if (!this.feedUrl) {
      return [];
    }
    const items = await this.fetchEvents();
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

    return this.normalizeEvents(filtered);
  }

  normalizeEvents(events: GodsEyeViewEvent[]): NormalizedObservable[] {
    const observables: NormalizedObservable[] = [];

    for (const ev of events) {
      if (!ev || typeof ev !== 'object') continue;

      const candidate =
        this.firstNonEmptyString([
          ev.indicator,
          ev.value,
          ev.url,
          ev.ip,
          ev.domain,
          ev.callsign,
          ev.vesselName,
          ev.mmsi,
          ev.icao24,
          ev.id,
        ]) || '';

      if (!candidate) continue;

      const obsType = this.inferObservableType(candidate);
      const lat = this.firstNumber([ev.latitude, ev.lat]);
      const lon = this.firstNumber([ev.longitude, ev.lon, ev.lng]);
      const layer = this.firstNonEmptyString([ev.layer, ev.category]) || 'spatial';

      const customTags = Array.isArray(ev.tags)
        ? ev.tags.filter((t): t is string => typeof t === 'string' && t.trim().length > 0)
        : [];

      const tags = [
        'gods-eye-view',
        'spatial-intel',
        `layer:${layer.toLowerCase().replace(/[^a-z0-9_-]+/g, '-')}`,
        ...customTags,
      ];

      const confidence =
        typeof ev.confidence === 'number' && !Number.isNaN(ev.confidence)
          ? Math.min(100, Math.max(0, ev.confidence))
          : 70;

      const timestamp =
        typeof ev.timestamp === 'string' && !Number.isNaN(Date.parse(ev.timestamp))
          ? new Date(ev.timestamp).toISOString()
          : new Date().toISOString();

      observables.push(
        this.createObservable({
          indicator: candidate,
          type: obsType,
          confidence,
          tags,
          metadata: {
            layer,
            event_id: ev.id ?? null,
            callsign: ev.callsign ?? null,
            vessel_name: ev.vesselName ?? null,
            mmsi: ev.mmsi ?? null,
            icao24: ev.icao24 ?? null,
            coordinates: lat !== null && lon !== null ? { lat, lon } : null,
            altitude: this.firstNumber([ev.altitude]),
            heading: this.firstNumber([ev.heading]),
            speed: this.firstNumber([ev.speed]),
          },
          raw_data: ev as Record<string, unknown>,
          timestamp,
        })
      );
    }

    return observables;
  }

  private async fetchEvents(): Promise<GodsEyeViewEvent[]> {
    if (!this.feedUrl) return [];
    const response = await this.fetchWithTimeout(this.feedUrl, {
      headers: {
        'user-agent': 'AOSINT-GodsEyeView/1.0',
        accept: 'application/json',
      },
    });

    if (!response.ok) {
      throw new Error(
        `[GodsEyeViewAdapter] Feed fetch failed (${response.status}): ${await response.text()}`
      );
    }

    const payload = await response.json();
    if (Array.isArray(payload)) return payload as GodsEyeViewEvent[];
    if (payload && typeof payload === 'object') {
      const obj = payload as Record<string, unknown>;
      if (Array.isArray(obj.events)) return obj.events as GodsEyeViewEvent[];
      if (Array.isArray(obj.items)) return obj.items as GodsEyeViewEvent[];
      if (Array.isArray(obj.data)) return obj.data as GodsEyeViewEvent[];
      if (Array.isArray(obj.features)) return obj.features as GodsEyeViewEvent[];
    }

    return [];
  }

  private inferObservableType(value: string): ObservableType {
    if (/^https?:\/\//i.test(value) || value.includes('://')) return 'url';
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) return 'ipv4-addr';
    if (/^[a-f0-9]{32}$/i.test(value) || /^[a-f0-9]{64}$/i.test(value)) return 'file-hash';
    return 'domain-name';
  }

  private firstNonEmptyString(values: Array<unknown>): string | null {
    for (const v of values) {
      if (typeof v === 'string' && v.trim().length > 0) return v.trim();
    }
    return null;
  }

  private firstNumber(values: Array<unknown>): number | null {
    for (const v of values) {
      if (typeof v === 'number' && !Number.isNaN(v)) return v;
    }
    return null;
  }
}
