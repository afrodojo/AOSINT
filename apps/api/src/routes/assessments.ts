import { Hono } from 'hono';
import { z } from 'zod';
import {
  NormalizedObservable,
  ObservableDeduplicator,
  TargetType,
  dispatchMatchingWebhooks,
  randomUUID,
} from '@aosint/core';
import { AdapterRegistry } from '@aosint/adapters';
import { AppEnv, requireScope } from '../middleware/apiKeyAuth';

const createAssessmentSchema = z.object({
  target: z.string().trim().min(1),
  targetType: z.enum(['DOMAIN', 'IP', 'USER', 'EMAIL', 'URL', 'HASH']),
  options: z
    .object({
      adapters: z.array(z.string()).optional(),
    })
    .optional(),
});

/**
 * Edge-native on-demand OSINT assessment execution (`POST /api/v1/assessments`).
 * Runs matching adapters directly via Web Standard fetch, deduplicates into Supabase,
 * and dispatches any triggered outbound webhooks.
 */
export function createAssessmentRoutes(options: { fetchImpl?: typeof fetch } = {}) {
  const router = new Hono<AppEnv>();

  router.post('/assessments', requireScope('observables:write'), async (c) => {
    const body = await c.req.json().catch(() => null);
    const parsed = createAssessmentSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'VALIDATION_ERROR', details: parsed.error.flatten() }, 400);
    }

    const { target, targetType, options: jobOpts } = parsed.data;
    const db = c.get('db');
    const tenant = c.get('tenant');
    const jobId = `job_${randomUUID()}`;

    const registry = AdapterRegistry.createWithDefaults({
      shodanApiKey: c.env.SHODAN_API_KEY,
      hibpApiKey: c.env.HIBP_API_KEY,
      dehashedApiKey: c.env.DEHASHED_API_KEY,
      dehashedEmail: c.env.DEHASHED_EMAIL,
      ransomwatchFeedUrl: c.env.RANSOMWATCH_FEED_URL,
    });

    let activeAdapters = registry.getAdaptersForType(targetType as TargetType);
    if (jobOpts?.adapters && jobOpts.adapters.length > 0) {
      activeAdapters = activeAdapters.filter((a) => jobOpts.adapters!.includes(a.name));
    }

    const errors: string[] = [];
    const results = await Promise.all(
      activeAdapters.map(async (adapter) => {
        try {
          return await adapter.run(target, targetType as TargetType);
        } catch (err) {
          errors.push(`${adapter.name}: ${err instanceof Error ? err.message : String(err)}`);
          return [] as NormalizedObservable[];
        }
      })
    );

    const deduplicator = new ObservableDeduplicator(db);
    const summary = await deduplicator.upsertBatch(results.flat(), {
      tenantId: tenant.id,
      jobId,
    });

    const fanOut = async () => {
      for (const r of summary.results) {
        if (r.events.length > 0) {
          await dispatchMatchingWebhooks(db, r.events, r.record, options.fetchImpl);
        }
      }
    };

    try {
      c.executionCtx.waitUntil(fanOut());
    } catch {
      await fanOut();
    }

    return c.json(
      {
        jobId,
        status: 'COMPLETED',
        target,
        targetType,
        adapters_executed: activeAdapters.map((a) => a.name),
        count: summary.total,
        created: summary.created,
        updated: summary.updated,
        errors,
        observables: summary.results.map((r) => r.record),
      },
      200
    );
  });

  return router;
}
