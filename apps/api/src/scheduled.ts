import { pollTenantCustomFeeds } from './routes/feeds';
import {
  DataRepositoryClient,
  NormalizedObservable,
  ObservableDeduplicator,
  dispatchMatchingWebhooks,
} from '@aosint/core';
import {
  CredentialBreachAdapter,
  RansomwareLeakAdapter,
  GodsEyeViewAdapter,
  ThreatFeedAdapter,
} from '@aosint/adapters';
import { WorkerEnv, getRepositoryClient } from './env';

export interface ScheduledIngestionSummary {
  triggered_at: string;
  cron?: string;
  tenant_id: string;
  ransomwatch_collected: number;
  threat_feed_collected: number;
  gods_eye_view_collected: number;
  breach_collected: number;
  watchlist_matched: number;
  created: number;
  updated: number;
  webhooks_dispatched: number;
  errors: string[];
}

interface WatchlistConfig {
  domains: string[];
  emails: string[];
  sectors: string[];
  actors: string[];
  tags: string[];
  strictFilter: boolean;
}

function parseCsvList(raw?: string): string[] {
  if (!raw) return [];
  return raw
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

function isConfiguredSecret(val?: string): boolean {
  return Boolean(val && val.trim().length > 0 && !val.includes('your_'));
}

function applyWatchlistFiltering(
  observables: NormalizedObservable[],
  watchlist: WatchlistConfig
): { observables: NormalizedObservable[]; matchedCount: number } {
  const hasAnyWatchlist =
    watchlist.domains.length > 0 ||
    watchlist.emails.length > 0 ||
    watchlist.sectors.length > 0 ||
    watchlist.actors.length > 0 ||
    watchlist.tags.length > 0;

  if (!hasAnyWatchlist) {
    return { observables, matchedCount: 0 };
  }

  let matchedCount = 0;
  const enriched: NormalizedObservable[] = [];

  for (const obs of observables) {
    const reasons: string[] = [];
    const indicator = (obs.indicator || '').toLowerCase();
    const actor = String(obs.metadata?.actor || '').toLowerCase();
    const sector = String(obs.metadata?.sector || '').toLowerCase();
    const victimName = String(obs.metadata?.victim_name || '').toLowerCase();
    const existingTags = Array.isArray(obs.tags) ? obs.tags : [];
    const lowerTags = existingTags.map((t) => t.toLowerCase());

    for (const d of watchlist.domains) {
      const needle = d.toLowerCase();
      if (indicator.includes(needle) || victimName.includes(needle)) {
        reasons.push(`domain:${needle}`);
      }
    }
    for (const e of watchlist.emails) {
      const needle = e.toLowerCase();
      if (indicator.includes(needle)) {
        reasons.push(`email:${needle}`);
      }
    }
    for (const s of watchlist.sectors) {
      const needle = s.toLowerCase().replace(/\s+/g, '-');
      if (sector === needle || lowerTags.includes(`sector:${needle}`) || lowerTags.includes(needle)) {
        reasons.push(`sector:${needle}`);
      }
    }
    for (const a of watchlist.actors) {
      const needle = a.toLowerCase();
      if (actor === needle || lowerTags.includes(needle)) {
        reasons.push(`actor:${needle}`);
      }
    }
    for (const t of watchlist.tags) {
      const needle = t.toLowerCase();
      if (lowerTags.includes(needle)) {
        reasons.push(`tag:${needle}`);
      }
    }

    if (reasons.length > 0) {
      matchedCount += 1;
      const addedTags = ['watchlist-match', ...reasons.map((r) => `watchlist:${r}`)];
      enriched.push({
        ...obs,
        tags: Array.from(new Set([...existingTags, ...addedTags])),
      });
    } else if (!watchlist.strictFilter) {
      enriched.push(obs);
    }
  }

  return { observables: enriched, matchedCount };
}

/**
 * Edge-native scheduled ingestion job executed by Cloudflare Workers Cron Triggers
 * (`scheduled(controller, env, ctx)`) and on-demand `POST /api/v1/ingestion/sync`.
 */
export async function runScheduledIngestion(
  env: WorkerEnv,
  options: {
    cron?: string;
    tenantId?: string;
    client?: DataRepositoryClient;
    fetchImpl?: typeof fetch;
  } = {}
): Promise<ScheduledIngestionSummary> {
  const client = getRepositoryClient(env, options.client);
  const deduplicator = new ObservableDeduplicator(client);
  const tenantId = options.tenantId || 'global';
  const errors: string[] = [];

  let ransomwatchObservables: NormalizedObservable[] = [];
  let threatFeedObservables: NormalizedObservable[] = [];
  let breachObservables: NormalizedObservable[] = [];
  let godsEyeViewObservables: NormalizedObservable[] = [];

  // 1. Poll Ransomware Leak Aggregator (Ransomwatch JSON)
  try {
    const pollLimit = Math.min(500, Math.max(1, Number(env.RANSOMWATCH_POLL_LIMIT) || 100));
    const ransomAdapter = new RansomwareLeakAdapter({
      feedUrl: env.RANSOMWATCH_FEED_URL || undefined,
    });
    ransomwatchObservables = await ransomAdapter.pollFeed({ limit: pollLimit });
  } catch (err) {
    errors.push(`ransomwatch: ${err instanceof Error ? err.message : String(err)}`);
  }

  // 2. Poll Additional Threat Feed (when THREAT_FEED_URL is configured)
  if (isConfiguredSecret(env.THREAT_FEED_URL)) {
    try {
      const feedLimit = Math.min(500, Math.max(1, Number(env.THREAT_FEED_POLL_LIMIT) || 100));
      const feedAdapter = new ThreatFeedAdapter({
        feedUrl: env.THREAT_FEED_URL,
      });
      threatFeedObservables = await feedAdapter.pollFeed({ limit: feedLimit });
    } catch (err) {
      errors.push(`threatfeed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  // 2b. Poll God's Eye View Spatial Feed (when GODS_EYE_VIEW_FEED_URL is configured)
  if (isConfiguredSecret(env.GODS_EYE_VIEW_FEED_URL)) {
    try {
      const gevLimit = Math.min(500, Math.max(1, Number(env.GODS_EYE_VIEW_POLL_LIMIT) || 100));
      const gevAdapter = new GodsEyeViewAdapter({
        feedUrl: env.GODS_EYE_VIEW_FEED_URL,
      });
      godsEyeViewObservables = await gevAdapter.pollFeed({ limit: gevLimit });
    } catch (err) {
      errors.push(`gods-eye-view: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  // 3. Poll Credential Breach Metadata for configured watchlists (HIBP and/or DeHashed)
  const watchlist: WatchlistConfig = {
    domains: parseCsvList(env.WATCHLIST_DOMAINS),
    emails: parseCsvList(env.WATCHLIST_EMAILS),
    sectors: parseCsvList(env.WATCHLIST_SECTORS),
    actors: parseCsvList(env.WATCHLIST_ACTORS),
    tags: parseCsvList(env.WATCHLIST_TAGS),
    strictFilter: env.WATCHLIST_STRICT_FILTER === 'true',
  };

  const breachAdapters: CredentialBreachAdapter[] = [];
  if (isConfiguredSecret(env.HIBP_API_KEY)) {
    breachAdapters.push(new CredentialBreachAdapter({ provider: 'hibp', apiKey: env.HIBP_API_KEY }));
  }
  if (isConfiguredSecret(env.DEHASHED_API_KEY)) {
    breachAdapters.push(
      new CredentialBreachAdapter({
        provider: 'dehashed',
        apiKey: env.DEHASHED_API_KEY,
        apiEmail: env.DEHASHED_EMAIL,
      })
    );
  }

  for (const adapter of breachAdapters) {
    for (const domain of watchlist.domains) {
      try {
        const res = await adapter.run(domain, 'DOMAIN');
        breachObservables.push(...res);
      } catch (err) {
        errors.push(`${adapter.name}(domain:${domain}): ${err instanceof Error ? err.message : String(err)}`);
      }
    }

    for (const email of watchlist.emails) {
      try {
        const res = await adapter.run(email, 'EMAIL');
        breachObservables.push(...res);
      } catch (err) {
        errors.push(`${adapter.name}(email:${email}): ${err instanceof Error ? err.message : String(err)}`);
      }
    }
  }

  // 4. Apply watchlist tagging/filtering & deduplicate into Supabase `osint_observables`
  const customFeedRes = await pollTenantCustomFeeds(env as never, tenantId, 10);
  errors.push(...customFeedRes.errors);
  const combined = [...ransomwatchObservables, ...threatFeedObservables, ...breachObservables, ...godsEyeViewObservables, ...customFeedRes.observables];
  const { observables: allObservables, matchedCount } = applyWatchlistFiltering(combined, watchlist);
  const batch = await deduplicator.upsertBatch(allObservables, { tenantId });

  // 5. Dispatch outbound webhooks for newly created or high-confidence observables
  let webhooksDispatched = 0;
  for (const item of batch.results) {
    if (item.events.length === 0) continue;
    try {
      const deliveries = await dispatchMatchingWebhooks(
        client,
        item.events,
        item.record,
        options.fetchImpl
      );
      webhooksDispatched += deliveries.length;
    } catch (err) {
      errors.push(`webhook(${item.record.id}): ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  return {
    triggered_at: new Date().toISOString(),
    cron: options.cron,
    tenant_id: tenantId,
    ransomwatch_collected: ransomwatchObservables.length,
    threat_feed_collected: threatFeedObservables.length,
    breach_collected: breachObservables.length,
    gods_eye_view_collected: godsEyeViewObservables.length,
    watchlist_matched: matchedCount,
    created: batch.created,
    updated: batch.updated,
    webhooks_dispatched: webhooksDispatched,
    errors,
  };
}



