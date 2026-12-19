import { BaseOSINTAdapter, AdapterConfig, FeedPollOptions } from '../baseAdapter';
import { NormalizedObservable } from '../types/observable';
import { TargetType } from '../types/target';
import { defangDomainOrUrl, defangUrl } from '../utils/opsec';

/**
 * Ransomwatch / Ransomware.live compatible leak-post schema.
 */
export interface RansomwatchPost {
  post_title?: string;
  victim?: string;
  group_name: string;
  discovered?: string;
  published?: string;
  description?: string;
  website?: string;
  post_url?: string;
  claim_url?: string;
  country?: string;
  activity?: string;
  [key: string]: unknown;
}

const DEFAULT_RANSOMWATCH_FEED_URL =
  'https://raw.githubusercontent.com/joshhighet/ransomwatch/main/posts.json';

/**
 * Modular adapter for ransomware leak site aggregators (Ransomwatch / Ransomware.live JSON).
 * Automatically defangs all `.onion` and clearnet leak URLs (Rule 4).
 */
export class RansomwareLeakAdapter extends BaseOSINTAdapter {
  readonly name = 'ransomwatch';
  readonly supportedTypes: TargetType[] = ['DOMAIN', 'URL', 'USER'];

  constructor(config: AdapterConfig = {}) {
    super(config);
    this.feedUrl = config.feedUrl || DEFAULT_RANSOMWATCH_FEED_URL;
  }

  /**
   * Fetches and filters the ransomware leak feed for a specific victim domain, URL, or actor/org name.
   */
  async run(target: string, targetType: TargetType): Promise<NormalizedObservable[]> {
    if (!this.supportedTypes.includes(targetType)) {
      throw new Error(`[RansomwareLeakAdapter] Unsupported target type: ${targetType}`);
    }

    const posts = await this.fetchFeedPosts();
    const needle = target.trim().toLowerCase();

    const matched = posts.filter((post) => {
      const haystack = [
        post.post_title,
        post.victim,
        post.website,
        post.group_name,
        post.post_url,
        post.claim_url,
      ]
        .filter((v): v is string => typeof v === 'string')
        .join(' ')
        .toLowerCase();

      return haystack.includes(needle);
    });

    return this.normalizePosts(matched);
  }

  /**
   * Polls the full ransomware aggregator feed for continuous ingestion.
   */
  async pollFeed(options: FeedPollOptions = {}): Promise<NormalizedObservable[]> {
    const posts = await this.fetchFeedPosts();
    const sinceMs = options.since ? Date.parse(options.since) : undefined;

    let filtered = posts;
    if (sinceMs && !Number.isNaN(sinceMs)) {
      filtered = posts.filter((post) => {
        const ts = Date.parse(post.discovered || post.published || '');
        return !Number.isNaN(ts) && ts >= sinceMs;
      });
    }

    if (options.limit && options.limit > 0) {
      filtered = filtered.slice(0, options.limit);
    }

    return this.normalizePosts(filtered);
  }

  /**
   * Pure normalization helper for Ransomwatch / Ransomware.live JSON payloads.
   * Exposed for both scheduled polling, B2B push ingestion, and deterministic unit testing.
   */
  normalizePosts(posts: RansomwatchPost[]): NormalizedObservable[] {
    const observables: NormalizedObservable[] = [];

    for (const post of posts) {
      if (!post || typeof post.group_name !== 'string' || !post.group_name.trim()) {
        continue;
      }

      const actor = post.group_name.trim();
      const victimName = (post.post_title || post.victim || 'unknown-victim').trim();
      const rawLeakUrl = post.post_url || post.claim_url;
      const defangedLeakUrl = rawLeakUrl ? defangDomainOrUrl(rawLeakUrl) : undefined;
      const defangedWebsite = post.website ? defangDomainOrUrl(post.website) : undefined;

      // Prefer leak URL, then victim website, then deterministic actor:victim identifier
      const indicator =
        defangedLeakUrl ||
        defangedWebsite ||
        `ransomware:${actor.toLowerCase()}:${victimName.toLowerCase().replace(/\s+/g, '-')}`;

      const timestamp = this.resolveTimestamp(post.discovered, post.published);
      const confidence = this.calculateConfidence(post, Boolean(rawLeakUrl));

      const tags = ['ransomware', 'extortion', 'leak-site', actor.toLowerCase()];
      if (post.activity && typeof post.activity === 'string') {
        tags.push(`sector:${post.activity.trim().toLowerCase().replace(/\s+/g, '-')}`);
      }
      if (post.country && typeof post.country === 'string') {
        tags.push(`country:${post.country.trim().toLowerCase()}`);
      }

      observables.push(
        this.createObservable({
          indicator,
          type: 'ransomware-leak',
          confidence,
          tags,
          metadata: {
            actor,
            victim_name: victimName,
            victim_website: defangedWebsite,
            leak_url: defangedLeakUrl,
            discovered_at: post.discovered || null,
            published_at: post.published || null,
            country: post.country || null,
            sector: post.activity || null,
            description:
              typeof post.description === 'string' ? defangUrl(post.description) : null,
          },
          raw_data: post as Record<string, unknown>,
          timestamp,
        })
      );
    }

    return observables;
  }

  private async fetchFeedPosts(): Promise<RansomwatchPost[]> {
    const response = await this.fetchWithTimeout(this.feedUrl!, {
      headers: {
        'user-agent': 'AOSINT-Collector/1.0',
        accept: 'application/json',
      },
    });

    if (!response.ok) {
      throw new Error(
        `[RansomwareLeakAdapter] Feed fetch failed (${response.status}): ${await response.text()}`
      );
    }

    const payload = await response.json();
    if (Array.isArray(payload)) {
      return payload as RansomwatchPost[];
    }
    if (payload && Array.isArray((payload as { posts?: unknown[] }).posts)) {
      return (payload as { posts: RansomwatchPost[] }).posts;
    }

    return [];
  }

  private resolveTimestamp(discovered?: string, published?: string): string {
    for (const candidate of [discovered, published]) {
      if (candidate && !Number.isNaN(Date.parse(candidate))) {
        return new Date(candidate).toISOString();
      }
    }
    return new Date().toISOString();
  }

  private calculateConfidence(post: RansomwatchPost, hasLeakUrl: boolean): number {
    let score = 75;
    if (hasLeakUrl) score += 10;
    if (post.website) score += 5;
    if (post.discovered || post.published) score += 5;
    return Math.min(95, score);
  }
}
