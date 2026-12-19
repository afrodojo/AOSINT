import { Hono } from 'hono';
import { z } from 'zod';
import {
  WebhookDeliveryRecord,
  WebhookRecord,
  deliverWebhookPayload,
  generateWebhookSecret,
  validateWebhookUrl,
} from '@aosint/core';
import { AppEnv, requireScope } from '../middleware/apiKeyAuth';

const webhookEventEnum = z.enum([
  'observable.created',
  'observable.confidence_increased',
  'observable.high_confidence',
]);

const createWebhookSchema = z.object({
  name: z.string().trim().min(2).max(100),
  url: z.string().trim().url(),
  events: z.array(webhookEventEnum).min(1).default(['observable.high_confidence']),
  min_confidence: z.number().min(0).max(100).default(80),
  filter_types: z.array(z.string().trim().min(1)).default([]),
  filter_tags: z.array(z.string().trim().min(1)).default([]),
  filter_actors: z.array(z.string().trim().min(1)).default([]),
  active: z.boolean().default(true),
});

const patchWebhookSchema = createWebhookSchema.partial();

function maskWebhook(wh: WebhookRecord) {
  const secretSuffix = wh.signing_secret ? wh.signing_secret.slice(-4) : '****';
  return {
    id: wh.id,
    tenant_id: wh.tenant_id,
    name: wh.name,
    url: wh.url,
    signing_secret_masked: `whsec_••••${secretSuffix}`,
    events: wh.events,
    min_confidence: wh.min_confidence,
    filter_types: wh.filter_types || [],
    filter_tags: wh.filter_tags || [],
    filter_actors: wh.filter_actors || [],
    active: wh.active,
    created_at: wh.created_at,
  };
}

export function createWebhookRoutes(options: { fetchImpl?: typeof fetch } = {}) {
  const router = new Hono<AppEnv>();

  /**
   * GET /api/v1/webhooks
   */
  router.get('/webhooks', requireScope('webhooks:manage'), async (c) => {
    const db = c.get('db');
    const tenant = c.get('tenant');
    const hooks = await db.list<WebhookRecord>('webhooks', { tenant_id: tenant.id });

    return c.json({
      items: hooks
        .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at))
        .map(maskWebhook),
      total: hooks.length,
    });
  });

  /**
   * POST /api/v1/webhooks
   * Registers an outbound webhook with SSRF URL validation and returns its HMAC signing secret ONCE.
   */
  router.post('/webhooks', requireScope('webhooks:manage'), async (c) => {
    const body = await c.req.json().catch(() => null);
    const parsed = createWebhookSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'VALIDATION_ERROR', details: parsed.error.flatten() }, 400);
    }

    const allowLocalhost = c.env.ALLOW_LOCALHOST_WEBHOOKS === 'true';
    try {
      validateWebhookUrl(parsed.data.url, allowLocalhost);
    } catch (err) {
      return c.json(
        { error: 'INVALID_WEBHOOK_URL', message: err instanceof Error ? err.message : String(err) },
        400
      );
    }

    const db = c.get('db');
    const tenant = c.get('tenant');
    const signingSecret = generateWebhookSecret();

    const created = await db.create<WebhookRecord>('webhooks', {
      tenant_id: tenant.id,
      name: parsed.data.name,
      url: parsed.data.url,
      signing_secret: signingSecret,
      events: parsed.data.events,
      min_confidence: parsed.data.min_confidence,
      filter_types: parsed.data.filter_types,
      filter_tags: parsed.data.filter_tags,
      filter_actors: parsed.data.filter_actors,
      active: parsed.data.active,
      created_at: new Date().toISOString(),
    });

    return c.json(
      {
        ...maskWebhook(created),
        signing_secret: signingSecret,
        warning: 'Store this signing secret now to verify X-AOSINT-Signature headers.',
      },
      201
    );
  });

  /**
   * PATCH /api/v1/webhooks/:id
   */
  router.patch('/webhooks/:id', requireScope('webhooks:manage'), async (c) => {
    const body = await c.req.json().catch(() => null);
    const parsed = patchWebhookSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'VALIDATION_ERROR', details: parsed.error.flatten() }, 400);
    }

    const db = c.get('db');
    const tenant = c.get('tenant');
    const id = c.req.param('id');

    const existing = await db.getById<WebhookRecord>('webhooks', id);
    if (!existing || existing.tenant_id !== tenant.id) {
      return c.json({ error: 'NOT_FOUND', message: 'Webhook not found.' }, 404);
    }

    if (parsed.data.url) {
      const allowLocalhost = c.env.ALLOW_LOCALHOST_WEBHOOKS === 'true';
      try {
        validateWebhookUrl(parsed.data.url, allowLocalhost);
      } catch (err) {
        return c.json(
          { error: 'INVALID_WEBHOOK_URL', message: err instanceof Error ? err.message : String(err) },
          400
        );
      }
    }

    const updated = await db.update<WebhookRecord>('webhooks', id, parsed.data);
    return c.json({ item: maskWebhook(updated) });
  });

  /**
   * DELETE /api/v1/webhooks/:id
   */
  router.delete('/webhooks/:id', requireScope('webhooks:manage'), async (c) => {
    const db = c.get('db');
    const tenant = c.get('tenant');
    const id = c.req.param('id');

    const existing = await db.getById<WebhookRecord>('webhooks', id);
    if (!existing || existing.tenant_id !== tenant.id) {
      return c.json({ error: 'NOT_FOUND', message: 'Webhook not found.' }, 404);
    }

    await db.delete('webhooks', id);
    return c.json({ deleted: true, id });
  });

  /**
   * POST /api/v1/webhooks/:id/test
   * Dispatches a signed synthetic high-confidence test alert (defanged sample indicator).
   */
  router.post('/webhooks/:id/test', requireScope('webhooks:manage'), async (c) => {
    const db = c.get('db');
    const tenant = c.get('tenant');
    const id = c.req.param('id');

    const webhook = await db.getById<WebhookRecord>('webhooks', id);
    if (!webhook || webhook.tenant_id !== tenant.id) {
      return c.json({ error: 'NOT_FOUND', message: 'Webhook not found.' }, 404);
    }

    const sampleObservable = {
      indicator: 'http://aosint-test-leak.onion/sample-alert',
      type: 'ransomware-leak',
      source: 'aosint-webhook-test',
      confidence: Math.max(85, webhook.min_confidence),
      tags: ['ransomware', 'test-alert'],
      metadata: {
        actor: 'synthetic-test-group',
        victim_name: 'AOSINT Webhook Verification Test',
      },
      raw_data: { synthetic: true },
      timestamp: new Date().toISOString(),
    };

    const result = await deliverWebhookPayload(
      db,
      webhook,
      'webhook.test',
      { observable: sampleObservable },
      { fetchImpl: options.fetchImpl }
    );

    return c.json({
      delivery: result.delivery,
      signature_header: result.signatureHeader,
    });
  });

  /**
   * GET /api/v1/webhooks/:id/deliveries
   */
  router.get('/webhooks/:id/deliveries', requireScope('webhooks:manage'), async (c) => {
    const db = c.get('db');
    const tenant = c.get('tenant');
    const id = c.req.param('id');

    const webhook = await db.getById<WebhookRecord>('webhooks', id);
    if (!webhook || webhook.tenant_id !== tenant.id) {
      return c.json({ error: 'NOT_FOUND', message: 'Webhook not found.' }, 404);
    }

    const logs = await db.list<WebhookDeliveryRecord>('webhook_deliveries', { webhook_id: id });
    return c.json({
      items: logs.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at)).slice(0, 50),
      total: logs.length,
    });
  });

  return router;
}
