import { Hono } from 'hono';
import { z } from 'zod';
import {
  ALL_API_KEY_SCOPES,
  ApiKeyRecord,
  generateApiKey,
  hashApiKey,
} from '@aosint/core';
import { getApiKeyPepper } from '../env';
import { AppEnv, requireScope } from '../middleware/apiKeyAuth';

const createKeySchema = z.object({
  name: z.string().trim().min(2).max(100),
  scopes: z
    .array(
      z.enum([
        'observables:read',
        'observables:write',
        'webhooks:manage',
        'exports:read',
        'briefs:write',
        'keys:manage',
      ])
    )
    .min(1)
    .default(['observables:read', 'exports:read']),
  rate_limit_rpm: z.number().int().min(10).max(5000).optional(),
  mode: z.enum(['live', 'test']).default('live'),
});

function sanitizeApiKey(record: ApiKeyRecord) {
  return {
    id: record.id,
    tenant_id: record.tenant_id,
    name: record.name,
    key_prefix: record.key_prefix,
    scopes: record.scopes,
    rate_limit_rpm: record.rate_limit_rpm,
    last_used_at: record.last_used_at ?? null,
    revoked_at: record.revoked_at ?? null,
    created_at: record.created_at,
  };
}

export function createApiKeyRoutes() {
  const router = new Hono<AppEnv>();

  /**
   * GET /api/v1/tenants/me
   * Returns authenticated tenant metadata and current key capabilities.
   */
  router.get('/tenants/me', (c) => {
    const tenant = c.get('tenant');
    const apiKey = c.get('apiKey');
    return c.json({
      tenant,
      current_key: sanitizeApiKey(apiKey),
      available_scopes: ALL_API_KEY_SCOPES,
    });
  });

  /**
   * GET /api/v1/api-keys
   * Lists tenant-scoped API keys (prefix + metadata only; hashes never returned).
   */
  router.get('/api-keys', requireScope('keys:manage'), async (c) => {
    const db = c.get('db');
    const tenant = c.get('tenant');
    const keys = await db.list<ApiKeyRecord>('api_keys', { tenant_id: tenant.id });

    return c.json({
      items: keys
        .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at))
        .map(sanitizeApiKey),
      total: keys.length,
    });
  });

  /**
   * POST /api/v1/api-keys
   * Generates a new tenant-scoped X-API-Key. Raw secret is returned ONCE.
   */
  router.post('/api-keys', requireScope('keys:manage'), async (c) => {
    const body = await c.req.json().catch(() => null);
    const parsed = createKeySchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: 'VALIDATION_ERROR', details: parsed.error.flatten() }, 400);
    }

    const db = c.get('db');
    const tenant = c.get('tenant');
    const pepper = getApiKeyPepper(c.env);

    const { rawKey, keyPrefix } = generateApiKey(parsed.data.mode);
    const keyHash = await hashApiKey(rawKey, pepper);

    const created = await db.create<ApiKeyRecord>('api_keys', {
      tenant_id: tenant.id,
      name: parsed.data.name,
      key_prefix: keyPrefix,
      key_hash: keyHash,
      scopes: parsed.data.scopes,
      rate_limit_rpm: parsed.data.rate_limit_rpm ?? tenant.rate_limit_rpm ?? 120,
      created_at: new Date().toISOString(),
    });

    return c.json(
      {
        ...sanitizeApiKey(created),
        api_key: rawKey,
        warning: 'Store this X-API-Key securely now. It cannot be retrieved again.',
      },
      201
    );
  });

  /**
   * DELETE /api/v1/api-keys/:id
   * Revokes a tenant API key immediately.
   */
  router.delete('/api-keys/:id', requireScope('keys:manage'), async (c) => {
    const db = c.get('db');
    const tenant = c.get('tenant');
    const keyId = c.req.param('id');

    const existing = await db.getById<ApiKeyRecord>('api_keys', keyId);
    if (!existing || existing.tenant_id !== tenant.id) {
      return c.json({ error: 'NOT_FOUND', message: 'API key not found.' }, 404);
    }

    const revoked = await db.update<ApiKeyRecord>('api_keys', keyId, {
      revoked_at: new Date().toISOString(),
    });

    return c.json({
      revoked: true,
      item: sanitizeApiKey(revoked),
    });
  });

  return router;
}
