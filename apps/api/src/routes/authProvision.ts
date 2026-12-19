import { Hono } from 'hono';
import type { WorkerEnv } from '../env';

export const authProvisionRoutes = new Hono<{ Bindings: WorkerEnv }>();

function getSupabaseAdminConfig(env: WorkerEnv): { url: string; serviceKey: string; anonKey: string } | null {
  const serviceKey = env?.SUPABASE_SECRET_KEY || env?.SUPABASE_SERVICE_ROLE_KEY;
  const anonKey = env?.SUPABASE_ANON_KEY || serviceKey;
  if (!env?.SUPABASE_URL || !serviceKey || env.SUPABASE_URL.includes('your_') || serviceKey.includes('your_')) {
    return null;
  }
  return {
    url: env.SUPABASE_URL.replace(/\/+$/, ''),
    serviceKey,
    anonKey: anonKey || serviceKey,
  };
}

function generateTenantApiKey(): string {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return `aosint_live_${hex}`;
}

function buildTenantSlug(name: string, suffix: string): string {
  const base = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32) || 'tenant';
  const cleanSuffix = suffix.toLowerCase().replace(/[^a-z0-9]+/g, '').slice(0, 8) || 'soc';
  return `${base}-${cleanSuffix}`;
}

async function ensureApiKeyRow(
  url: string,
  serviceKey: string,
  tenantId: string,
  apiKey: string
): Promise<void> {
  const headers = {
    apikey: serviceKey,
    Authorization: `Bearer ${serviceKey}`,
    'Content-Type': 'application/json',
    Prefer: 'resolution=ignore-duplicates,return=minimal',
  };
  await fetch(`${url}/rest/v1/api_keys`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      tenant_id: tenantId,
      api_key: apiKey,
      name: 'Supabase Auth Provisioned Key',
      active: true,
    }),
  }).catch(() => {});
}

authProvisionRoutes.post('/provision-tenant', async (c) => {
  try {
    const sb = getSupabaseAdminConfig(c.env);
    if (!sb) {
      return c.json(
        { error: 'SUPABASE_NOT_CONFIGURED', message: 'Supabase credentials are not configured on Worker.' },
        500
      );
    }

    const authHeader = c.req.header('authorization') || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    if (!token) {
      return c.json({ error: 'MISSING_BEARER_TOKEN', message: 'Supabase access token is required.' }, 401);
    }

    const userRes = await fetch(`${sb.url}/auth/v1/user`, {
      headers: {
        apikey: sb.anonKey,
        Authorization: `Bearer ${token}`,
      },
    });

    if (!userRes.ok) {
      const errText = await userRes.text().catch(() => '');
      return c.json(
        { error: 'INVALID_SESSION', message: 'Supabase session token is invalid or expired.', detail: errText },
        401
      );
    }

    const user = (await userRes.json()) as { id?: string; email?: string };
    if (!user.id) {
      return c.json({ error: 'INVALID_USER', message: 'Supabase user ID missing.' }, 401);
    }

    const sbHeaders = {
      apikey: sb.serviceKey,
      Authorization: `Bearer ${sb.serviceKey}`,
      'Content-Type': 'application/json',
    };

    const existingRes = await fetch(
      `${sb.url}/rest/v1/tenants?auth_user_id=eq.${encodeURIComponent(user.id)}&select=*`,
      { headers: sbHeaders }
    );
    if (!existingRes.ok) {
      return c.json({ error: 'DB_ERROR', message: await existingRes.text() }, 500);
    }

    const existingRows = (await existingRes.json()) as Array<Record<string, unknown>>;
    let tenantRow = existingRows[0];

    const body = (await c.req.json().catch(() => ({}))) as { organizationName?: unknown };
    const requestedName =
      typeof body.organizationName === 'string' && body.organizationName.trim()
        ? body.organizationName.trim()
        : user.email
          ? `${user.email.split('@')[0]} Workspace`
          : 'AOSINT Tenant Workspace';

    if (!tenantRow) {
      const shortId = crypto.randomUUID().slice(0, 8);
      const newId = `ten_${shortId}`;
      const newSlug = buildTenantSlug(requestedName, shortId);
      const newApiKey = generateTenantApiKey();
      const createRes = await fetch(`${sb.url}/rest/v1/tenants`, {
        method: 'POST',
        headers: { ...sbHeaders, Prefer: 'return=representation' },
        body: JSON.stringify({
          id: newId,
          name: requestedName,
          slug: newSlug,
          auth_user_id: user.id,
          contact_email: user.email || null,
          plan: 'free',
          subscription_status: 'active',
          api_key: newApiKey,
        }),
      });

      if (!createRes.ok) {
        return c.json({ error: 'DB_INSERT_ERROR', message: await createRes.text() }, 500);
      }

      const createdRows = (await createRes.json()) as Array<Record<string, unknown>>;
      tenantRow = createdRows[0];
      if (tenantRow?.id && tenantRow?.api_key) {
        await ensureApiKeyRow(sb.url, sb.serviceKey, String(tenantRow.id), String(tenantRow.api_key));
      }
    } else if (!tenantRow.api_key || !tenantRow.slug) {
      const patchPayload: Record<string, unknown> = {};
      if (!tenantRow.api_key) {
        patchPayload.api_key = generateTenantApiKey();
      }
      if (!tenantRow.slug) {
        const suffix = String(tenantRow.id || crypto.randomUUID().slice(0, 8)).replace(/^ten_/, '');
        patchPayload.slug = buildTenantSlug(String(tenantRow.name || requestedName), suffix);
      }
      const patchRes = await fetch(
        `${sb.url}/rest/v1/tenants?id=eq.${encodeURIComponent(String(tenantRow.id))}`,
        {
          method: 'PATCH',
          headers: { ...sbHeaders, Prefer: 'return=representation' },
          body: JSON.stringify(patchPayload),
        }
      );
      if (patchRes.ok) {
        const patchedRows = (await patchRes.json()) as Array<Record<string, unknown>>;
        if (patchedRows[0]) tenantRow = patchedRows[0];
      }
      if (tenantRow?.id && tenantRow?.api_key) {
        await ensureApiKeyRow(sb.url, sb.serviceKey, String(tenantRow.id), String(tenantRow.api_key));
      }
    }

    return c.json({
      owner: 'Emerging Defense Solutions',
      apiKey: tenantRow?.api_key,
      tenant: {
        id: tenantRow?.id,
        name: tenantRow?.name,
        slug: tenantRow?.slug,
        plan: tenantRow?.plan || 'free',
        subscription_status: tenantRow?.subscription_status || 'active',
      },
    });
  } catch (err) {
    return c.json(
      {
        error: 'PROVISION_EXCEPTION',
        message: err instanceof Error ? err.message : String(err),
      },
      500
    );
  }
});

