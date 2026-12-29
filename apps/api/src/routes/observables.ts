import { Hono } from 'hono';
import { z } from 'zod';
import {
  NormalizedObservable,
  ObservableDeduplicator,
  StoredObservableRecord,
  defangDeep,
  dispatchMatchingWebhooks,
} from '@aosint/core';
import {
  CredentialBreachAdapter,
  DeHashedEntryPayload,
  HibpBreachPayload,
  RansomwareLeakAdapter,
  RansomwatchPost,
} from '@aosint/adapters';
import { AppEnv, requireScope } from '../middleware/apiKeyAuth';
import { runScheduledIngestion } from '../scheduled';

const ingestBodySchema = z.discriminatedUnion('format', [
  z.object({
    format: z.literal('normalized'),
    observables: z.array(z.record(z.unknown())).min(1).max(250),
  }),
  z.object({
    format: z.literal('ransomwatch'),
    posts: z.array(z.record(z.unknown())).min(1).max(250),
  }),
  z.object({
    format: z.literal('dehashed'),
    target: z.string().trim().min(1),
    entries: z.array(z.record(z.unknown())).min(1).max(500),
  }),
  z.object({
    format: z.literal('hibp'),
    target: z.string().trim().min(1),
    breaches: z.array(z.record(z.unknown())).min(1).max(250),
  }),
]);

const ObservableFilterSchema = z.object({
  type: z.string().optional(),
  tags: z.array(z.string()).optional(),
  actor: z.string().optional(),
  source: z.string().optional(),
  minConfidence: z.coerce.number().optional(),
  maxConfidence: z.coerce.number().optional(),
  q: z.string().optional(),
  since: z.string().optional(),
  until: z.string().optional(),
  limit: z.coerce.number().int().min(1).max(500).default(100),
  offset: z.coerce.number().int().min(0).default(0),
  sort: z.string().optional(),
});

export function parseObservableFilterFromQuery(query: Record<string, string | undefined>) {
  const tagsRaw = query.tag || query.tags;
  const tags = tagsRaw
    ? tagsRaw
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean)
    : undefined;

  return ObservableFilterSchema.safeParse({
    type: query.type || undefined,
    tags,
    actor: query.actor || undefined,
    source: query.source || undefined,
    minConfidence: query.minConfidence ?? query.min_confidence,
    maxConfidence: query.maxConfidence ?? query.max_confidence,
    q: query.q || undefined,
    since: query.since || undefined,
    until: query.until || undefined,
    limit: query.limit,
    offset: query.offset,
    sort: query.sort,
    order: query.order,
    includeGlobal: query.includeGlobal === 'false' ? false : true,
  });
}

export function createObservableRoutes(options: { fetchImpl?: typeof fetch } = {}) {
  const router = new Hono<AppEnv>();

  /**
   * GET /api/v1/observables
   * Query normalized, defanged observables by type, tag, actor, source, confidence, or search term.
   */
  router.get('/observables', requireScope('observables:read'), async (c) => {
    const parsed = parseObservableFilterFromQuery(c.req.query());
    if (!parsed.success) {
      return c.json({ error: 'VALIDATION_ERROR', details: parsed.error.flatten() }, 400);
    }

    const db = c.get('db');
    const tenant = c.get('tenant');
    const deduplicator = new ObservableDeduplicator(db);

    const { items, total } = await deduplicator.query({
      ...parsed.data,
      tenantId: tenant.id,
    });

    return c.json({
      items,
      total,
      limit: parsed.data.limit,
      offset: parsed.data.offset,
      tenant_id: tenant.id,
    });
  });

  /**
   * GET /api/v1/observables/:id
   * Fetch a single observable by ID (tenant-scoped, defanged).
   */
  router.get('/observables/:id', requireScope('observables:read'), async (c) => {
    const db = c.get('db');
    const tenant = c.get('tenant');
    const id = c.req.param('id');

    const record = await db.getById<StoredObservableRecord>('osint_observables', id);
    if (!record || (record.tenant_id !== tenant.id && record.tenant_id !== 'global')) {
      return c.json({ error: 'NOT_FOUND', message: 'Observable not found.' }, 404);
    }

    return c.json({ item: defangDeep(record) });
  });

  /**
   * POST /api/v1/observables/ingest
   * Headless B2B ingestion endpoint accepting normalized STIX-inspired observables,
   * Ransomwatch JSON posts, or HIBP/DeHashed breach payloads (plaintext passwords stripped).
   */
  router.post('/observables/ingest', requireScope('observables:write'), async (c) => {
    const body = await c.req.json().catch(() => null);
    const parsed = ingestBodySchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'VALIDATION_ERROR', details: parsed.error.flatten() }, 400);
    }

    const db = c.get('db');
    const tenant = c.get('tenant');
    const deduplicator = new ObservableDeduplicator(db);

    let normalized: NormalizedObservable[] = [];

    if (parsed.data.format === 'normalized') {
      normalized = parsed.data.observables as unknown as NormalizedObservable[];
    } else if (parsed.data.format === 'ransomwatch') {
      const adapter = new RansomwareLeakAdapter();
      normalized = adapter.normalizePosts(parsed.data.posts as unknown as RansomwatchPost[]);
    } else if (parsed.data.format === 'dehashed') {
      const adapter = new CredentialBreachAdapter({ provider: 'dehashed' });
      normalized = adapter.normalizeDeHashedEntries(
        parsed.data.target,
        parsed.data.entries as unknown as DeHashedEntryPayload[]
      );
    } else if (parsed.data.format === 'hibp') {
      const adapter = new CredentialBreachAdapter({ provider: 'hibp' });
      normalized = adapter.normalizeHibpBreaches(
        parsed.data.target,
        parsed.data.breaches as unknown as HibpBreachPayload[]
      );
    }

    const summary = await deduplicator.upsertBatch(normalized, { tenantId: tenant.id });

    // Fan out outbound webhooks asynchronously on Workers (or directly if executionCtx absent)
    const dispatchWork = async () => {
      for (const res of summary.results) {
        if (res.events.length > 0) {
          await dispatchMatchingWebhooks(db, res.events, res.record, options.fetchImpl);
        }
      }
    };

    try {
      c.executionCtx.waitUntil(dispatchWork());
    } catch {
      await dispatchWork();
    }

    return c.json(
      {
        ingested: summary.total,
        created: summary.created,
        updated: summary.updated,
        items: summary.results.map((r) => ({
          action: r.action,
          confidence_delta: r.confidenceDelta,
          events: r.events,
          observable: r.record,
        })),
      },
      201
    );
  });

  /**
   * POST /api/v1/ingestion/sync
   * Manually triggers the edge feed ingestion pipeline (Ransomwatch + configured watchlists).
   */
  router.post('/ingestion/sync', requireScope('observables:write'), async (c) => {
    const db = c.get('db');
    const tenant = c.get('tenant');
    const summary = await runScheduledIngestion(c.env, {
      tenantId: tenant.id,
      client: db,
      fetchImpl: options.fetchImpl,
    });

    return c.json(summary);
  });

  return router;
}
