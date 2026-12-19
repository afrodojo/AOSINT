import type { MiddlewareHandler } from 'hono';
import {
  ALL_API_KEY_SCOPES,
  type ApiKeyRecord,
  type ApiKeyScope,
  type DataRepositoryClient,
  type TenantRecord,
  hashApiKey,
} from '@aosint/core';
import { getApiKeyPepper, getRepositoryClient, type WorkerEnv } from '../env';

export interface AppEnv {
  Bindings: WorkerEnv;
  Variables: {
    db: DataRepositoryClient;
    tenant: TenantRecord;
    apiKey: ApiKeyRecord;
    rawApiKey: string;
  };
}

export interface ApiKeyAuthOptions {
  clientOverride?: DataRepositoryClient;
}

async function resolveFromRepository(
  db: DataRepositoryClient,
  rawApiKey: string,
  pepper: string
): Promise<{ tenant: TenantRecord; apiKeyRecord: ApiKeyRecord } | null> {
  const keyHash = await hashApiKey(rawApiKey, pepper);
  const repo = db as unknown as {
    list?: <T>(table: string, filter?: Record<string, unknown>) => Promise<T[]>;
    getById?: <T>(table: string, id: string) => Promise<T | null>;
  };

  if (typeof repo.list === 'function') {
    const keys = await repo.list<ApiKeyRecord>('api_keys').catch(() => []);
    const matchedKey = keys.find(
      (k) => k && k.key_hash === keyHash && !k.revoked_at
    );

    if (matchedKey) {
      let tenant: TenantRecord | null = null;
      if (typeof repo.getById === 'function') {
        tenant = await repo.getById<TenantRecord>('tenants', matchedKey.tenant_id).catch(() => null);
      }
      if (!tenant) {
        const tenants = await repo.list<TenantRecord>('tenants').catch(() => []);
        tenant = tenants.find((t) => t.id === matchedKey.tenant_id) || null;
      }
      if (!tenant && matchedKey.tenant_id) {
        tenant = {
          id: matchedKey.tenant_id,
          name: `Tenant ${matchedKey.tenant_id}`,
          plan: 'enterprise',
          status: 'active',
          created_at: matchedKey.created_at || new Date().toISOString(),
        } as TenantRecord;
      }
      if (tenant) {
        return { tenant, apiKeyRecord: matchedKey };
      }
    }
  }

  return null;
}

async function resolveFromProvisionedOrBootstrap(
  env: WorkerEnv | undefined,
  rawApiKey: string
): Promise<{ tenant: TenantRecord; apiKeyRecord: ApiKeyRecord } | null> {
  if (!env) return null;

  if (env.AOSINT_BOOTSTRAP_API_KEY && rawApiKey === env.AOSINT_BOOTSTRAP_API_KEY) {
    const tenantId = env.AOSINT_BOOTSTRAP_TENANT_ID || 'tenant-bootstrap';
    const now = new Date().toISOString();
    return {
      tenant: {
        id: tenantId,
        name: 'Bootstrap Tenant',
        plan: 'enterprise',
        status: 'active',
        created_at: now,
      } as TenantRecord,
      apiKeyRecord: {
        id: `boot_${tenantId}`,
        tenant_id: tenantId,
        name: 'Bootstrap Key',
        key_prefix: rawApiKey.slice(0, 12),
        key_hash: 'bootstrap',
        scopes: [...ALL_API_KEY_SCOPES],
        rate_limit_rpm: 1000,
        created_at: now,
        last_used_at: now,
        revoked_at: undefined,
      } as ApiKeyRecord,
    };
  }

  const serviceKey = env.SUPABASE_SECRET_KEY || env.SUPABASE_SERVICE_ROLE_KEY;
  if (!env.SUPABASE_URL || !serviceKey || env.SUPABASE_URL.includes('your_') || serviceKey.includes('your_')) {
    return null;
  }

  const baseUrl = env.SUPABASE_URL.replace(/\/+$/, '');
  const res = await fetch(
    `${baseUrl}/rest/v1/tenants?api_key=eq.${encodeURIComponent(rawApiKey)}&select=id,name,plan,subscription_status,created_at`,
    {
      headers: {
        apikey: serviceKey,
        Authorization: `Bearer ${serviceKey}`,
      },
    }
  );
  if (!res.ok) return null;

  const rows = (await res.json()) as Array<{
    id?: string;
    name?: string;
    plan?: string;
    subscription_status?: string;
    created_at?: string;
  }>;
  const row = rows[0];
  if (!row || !row.id || row.subscription_status === 'canceled') return null;

  const now = new Date().toISOString();
  return {
    tenant: {
      id: String(row.id),
      name: String(row.name || 'AOSINT Tenant'),
      plan: String(row.plan || 'starter'),
      status: 'active',
      created_at: String(row.created_at || now),
    } as TenantRecord,
    apiKeyRecord: {
      id: `prov_${String(row.id)}`,
      tenant_id: String(row.id),
      name: 'Provisioned Tenant Key',
      key_prefix: rawApiKey.slice(0, 14),
      key_hash: 'provisioned',
      scopes: [...ALL_API_KEY_SCOPES],
      rate_limit_rpm: 240,
      created_at: now,
      last_used_at: now,
      revoked_at: undefined,
    } as ApiKeyRecord,
  };
}

export function createApiKeyAuthMiddleware(options: ApiKeyAuthOptions = {}): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    const db = getRepositoryClient(c.env || {}, options.clientOverride);
    c.set('db', db);

    const rawApiKey = (c.req.header('x-api-key') || '').trim();
    if (!rawApiKey) {
      return c.json(
        {
          error: 'UNAUTHORIZED',
          message: 'Missing X-API-Key header.',
        },
        401
      );
    }

    const pepper = getApiKeyPepper(c.env || {});
    const repoMatch = await resolveFromRepository(db, rawApiKey, pepper);
    if (repoMatch) {
      c.set('tenant', repoMatch.tenant);
      c.set('apiKey', repoMatch.apiKeyRecord);
      c.set('rawApiKey', rawApiKey);
      await next();
      return;
    }

    const fallbackMatch = await resolveFromProvisionedOrBootstrap(c.env, rawApiKey);
    if (!fallbackMatch) {
      return c.json(
        {
          error: 'UNAUTHORIZED',
          message: 'Invalid or inactive X-API-Key.',
        },
        401
      );
    }

    c.set('tenant', fallbackMatch.tenant);
    c.set('apiKey', fallbackMatch.apiKeyRecord);
    c.set('rawApiKey', rawApiKey);
    await next();
  };
}

export function requireScope(requiredScope: ApiKeyScope): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    const record = c.get('apiKey');
    const scopes = record?.scopes || [];
    if (!scopes.includes(requiredScope)) {
      return c.json(
        {
          error: 'FORBIDDEN',
          message: `Missing required API key scope: ${requiredScope}`,
        },
        403
      );
    }
    await next();
  };
}
