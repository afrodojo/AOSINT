import { Hono } from 'hono';
import { type ApiKeyRecord, type ApiKeyScope, hashApiKey } from '@aosint/core';
import { getApiKeyPepper } from '../env';
import { AppEnv, requireScope } from '../middleware/apiKeyAuth';
import { requireMinimumPlan } from './billing';

const ALLOWED_COLLECTOR_SCOPES: ReadonlyArray<ApiKeyScope> = [
  'observables:read',
  'observables:write',
  'exports:read',
];

export function createKeyRoutes() {
  const router = new Hono<AppEnv>();

  router.get('/keys', requireScope('observables:read'), async (c) => {
    const tenant = c.get('tenant');
    const db = c.get('db') as unknown as {
      list?: <T>(table: string) => Promise<T[]>;
    };
    const allKeys = typeof db.list === 'function' ? await db.list<ApiKeyRecord>('api_keys').catch(() => []) : [];
    const items = allKeys
      .filter((k) => k && k.tenant_id === tenant.id)
      .map(({ key_hash: _omitted, ...safe }) => safe);
    return c.json({ items });
  });

  router.post('/keys', requireMinimumPlan('pro'), requireScope('observables:write'), async (c) => {
    const tenant = c.get('tenant');
    const body = await c.req.json().catch(() => ({}));
    const name = String(body.name || '').trim();
    if (!name) {
      return c.json({ error: 'VALIDATION_ERROR', message: 'name is required.' }, 400);
    }

    const rawScopes: string[] = Array.isArray(body.scopes)
      ? body.scopes.map((item: unknown) => String(item))
      : ['observables:write'];

    const requestedScopes: ApiKeyScope[] = rawScopes.filter((s: string): s is ApiKeyScope =>
      ALLOWED_COLLECTOR_SCOPES.includes(s as ApiKeyScope)
    );

    if (requestedScopes.length === 0) {
      return c.json(
        {
          error: 'VALIDATION_ERROR',
          message: 'Provide at least one valid scope: observables:read, observables:write, exports:read.',
        },
        400
      );
    }

    const rawSecret = `aosint_col_${crypto.randomUUID().replace(/-/g, '')}`;
    const pepper = getApiKeyPepper(c.env || {});
    const keyHash = await hashApiKey(rawSecret, pepper);
    const now = new Date().toISOString();

    const record: ApiKeyRecord = {
      id: `key_${crypto.randomUUID().slice(0, 8)}`,
      tenant_id: tenant.id,
      name,
      key_prefix: rawSecret.slice(0, 16),
      key_hash: keyHash,
      scopes: requestedScopes,
      rate_limit_rpm: Math.max(60, Math.min(2000, Number(body.rate_limit_rpm) || 300)),
      created_at: now,
    };

    const db = c.get('db') as unknown as {
      create?: <T>(table: string, item: T) => Promise<T>;
    };
    if (typeof db.create !== 'function') {
      return c.json({ error: 'CONFIG_ERROR', message: 'Repository create is unavailable.' }, 503);
    }

    await db.create('api_keys', record);

    return c.json(
      {
        id: record.id,
        name: record.name,
        key_prefix: record.key_prefix,
        scopes: record.scopes,
        api_key: rawSecret,
        note: 'Copy this api_key now; only its salted hash is stored.',
      },
      201
    );
  });

  router.delete('/keys/:id', requireMinimumPlan('pro'), requireScope('observables:write'), async (c) => {
    const tenant = c.get('tenant');
    const id = c.req.param('id');
    const db = c.get('db') as unknown as {
      list?: <T>(table: string) => Promise<T[]>;
      update?: <T>(table: string, id: string, patch: Partial<T>) => Promise<T>;
    };
    if (typeof db.list === 'function' && typeof db.update === 'function') {
      const keys = await db.list<ApiKeyRecord>('api_keys').catch(() => []);
      const target = keys.find((k) => k && k.id === id && k.tenant_id === tenant.id);
      if (!target) {
        return c.json({ error: 'NOT_FOUND', message: 'API key not found for tenant.' }, 404);
      }
      await db.update<ApiKeyRecord>('api_keys', id, { revoked_at: new Date().toISOString() });
    }
    return c.json({ revoked: true, id });
  });

  return router;
}
