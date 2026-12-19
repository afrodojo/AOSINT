import { Hono } from 'hono';
import { ObservableDeduplicator, buildStix21Bundle } from '@aosint/core';
import { AppEnv, requireScope } from '../middleware/apiKeyAuth';
import { parseObservableFilterFromQuery } from './observables';

export function createExportRoutes() {
  const router = new Hono<AppEnv>();

  /**
   * GET /api/v1/exports/observables?format=json|stix21&...filters
   * Exports filtered observables (or specific comma-separated `ids`) in JSON or STIX 2.1 bundle format.
   */
  router.get('/exports/observables', requireScope('exports:read'), async (c) => {
    const query = c.req.query();
    const format = (query.format || 'json').toLowerCase();
    if (format !== 'json' && format !== 'stix21') {
      return c.json(
        { error: 'VALIDATION_ERROR', message: 'format must be either "json" or "stix21".' },
        400
      );
    }

    const parsed = parseObservableFilterFromQuery({
      ...query,
      limit: query.limit || '500',
    });
    if (!parsed.success) {
      return c.json({ error: 'VALIDATION_ERROR', details: parsed.error.flatten() }, 400);
    }

    const db = c.get('db');
    const tenant = c.get('tenant');
    const deduplicator = new ObservableDeduplicator(db);

    let { items } = await deduplicator.query({
      ...parsed.data,
      tenantId: tenant.id,
    });

    if (query.ids) {
      const idSet = new Set(
        query.ids
          .split(',')
          .map((id) => id.trim())
          .filter(Boolean)
      );
      items = items.filter((item) => idSet.has(item.id));
    }

    if (format === 'stix21') {
      const bundle = buildStix21Bundle(items, {
        producerName: `AOSINT (${tenant.name})`,
        tenantId: tenant.id,
      });

      return new Response(JSON.stringify(bundle, null, 2), {
        status: 200,
        headers: {
          'Content-Type': 'application/stix+json; version=2.1',
          'Content-Disposition': `attachment; filename="aosint-observables-${tenant.slug}.stix.json"`,
        },
      });
    }

    const payload = {
      exported_at: new Date().toISOString(),
      tenant_id: tenant.id,
      format: 'json',
      count: items.length,
      filters: parsed.data,
      observables: items,
    };

    return new Response(JSON.stringify(payload, null, 2), {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Disposition': `attachment; filename="aosint-observables-${tenant.slug}.json"`,
      },
    });
  });

  return router;
}
