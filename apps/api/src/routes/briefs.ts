import { Hono } from 'hono';
import { z } from 'zod';
import {
  NarrativeEnricher,
  StoredObservableRecord,
  ThreatBriefRecord,
  defangDeep,
  generateThreatBrief,
} from '@aosint/core';
import { AppEnv, requireScope } from '../middleware/apiKeyAuth';

const createBriefSchema = z.object({
  title: z.string().trim().min(3).max(160),
  observableIds: z.array(z.string().trim().min(1)).min(1).max(200),
  classification: z.enum(['TLP:CLEAR', 'TLP:GREEN', 'TLP:AMBER', 'TLP:RED']).default('TLP:AMBER'),
  analystNotes: z.string().max(4000).optional(),
});

export function createBriefRoutes(options: { narrativeEnricher?: NarrativeEnricher } = {}) {
  const router = new Hono<AppEnv>();

  /**
   * POST /api/v1/briefs
   * Synthesizes a deterministic executive threat brief from selected observables
   * (with an optional NarrativeEnricher hook for future LLM enrichment) and stores it in Supabase.
   */
  router.post('/briefs', requireScope('briefs:write'), async (c) => {
    const body = await c.req.json().catch(() => null);
    const parsed = createBriefSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'VALIDATION_ERROR', details: parsed.error.flatten() }, 400);
    }

    const db = c.get('db');
    const tenant = c.get('tenant');

    const observables: StoredObservableRecord[] = [];
    for (const id of parsed.data.observableIds) {
      const rec = await db.getById<StoredObservableRecord>('osint_observables', id);
      if (rec && (rec.tenant_id === tenant.id || rec.tenant_id === 'global')) {
        observables.push(defangDeep(rec));
      }
    }

    if (observables.length === 0) {
      return c.json(
        {
          error: 'NO_ACCESSIBLE_OBSERVABLES',
          message: 'None of the requested observable IDs were found for this tenant.',
        },
        404
      );
    }

    const generated = await generateThreatBrief(
      {
        tenantId: tenant.id,
        title: parsed.data.title,
        classification: parsed.data.classification,
        analystNotes: parsed.data.analystNotes,
        observables,
      },
      options.narrativeEnricher
    );

    const stored = await db.create<ThreatBriefRecord>('threat_briefs', generated);
    return c.json({ item: stored }, 201);
  });

  /**
   * GET /api/v1/briefs
   */
  router.get('/briefs', requireScope('observables:read'), async (c) => {
    const db = c.get('db');
    const tenant = c.get('tenant');
    const briefs = await db.list<ThreatBriefRecord>('threat_briefs', { tenant_id: tenant.id });

    return c.json({
      items: briefs.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at)),
      total: briefs.length,
    });
  });

  /**
   * GET /api/v1/briefs/:id
   */
  router.get('/briefs/:id', requireScope('observables:read'), async (c) => {
    const db = c.get('db');
    const tenant = c.get('tenant');
    const id = c.req.param('id');

    const brief = await db.getById<ThreatBriefRecord>('threat_briefs', id);
    if (!brief || brief.tenant_id !== tenant.id) {
      return c.json({ error: 'NOT_FOUND', message: 'Threat brief not found.' }, 404);
    }

    return c.json({ item: brief });
  });

  /**
   * GET /api/v1/briefs/:id/markdown
   */
  router.get('/briefs/:id/markdown', requireScope('exports:read'), async (c) => {
    const db = c.get('db');
    const tenant = c.get('tenant');
    const id = c.req.param('id');

    const brief = await db.getById<ThreatBriefRecord>('threat_briefs', id);
    if (!brief || brief.tenant_id !== tenant.id) {
      return c.json({ error: 'NOT_FOUND', message: 'Threat brief not found.' }, 404);
    }

    const safeFileName = brief.title.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 60);
    return new Response(brief.markdown, {
      status: 200,
      headers: {
        'Content-Type': 'text/markdown; charset=utf-8',
        'Content-Disposition': `attachment; filename="${safeFileName || 'threat-brief'}.md"`,
      },
    });
  });

  return router;
}
