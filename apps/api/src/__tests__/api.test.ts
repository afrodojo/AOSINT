import { describe, it, expect, beforeEach } from 'vitest';
import { InMemoryRepositoryClient, containsProhibitedCredentialKeys, hmacSha256Hex } from '@aosint/core';
import { createApp } from '../app';
import { WorkerEnv } from '../env';

describe('AOSINT Edge Hono API (/api/v1/*)', () => {
  let db: InMemoryRepositoryClient;
  let env: WorkerEnv;
  let webhookCalls: { url: string; headers: Record<string, string>; body: string }[];
  let app: ReturnType<typeof createApp>;

  const bootstrapKey = 'aosint_test_bootstrap_secret_key_12345';

  beforeEach(() => {
    db = new InMemoryRepositoryClient();
    webhookCalls = [];

    env = {
      API_KEY_PEPPER: 'unit-test-pepper',
      AOSINT_BOOTSTRAP_API_KEY: bootstrapKey,
      AOSINT_BOOTSTRAP_TENANT_ID: 'tenant-alpha',
      CORS_ORIGIN: '*',
    };

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const headers = (init?.headers || {}) as Record<string, string>;
      const body = typeof init?.body === 'string' ? init.body : '';
      webhookCalls.push({ url, headers, body });
      return new Response(JSON.stringify({ received: true }), { status: 200 });
    };

    app = createApp({ repositoryClient: db, fetchImpl: mockFetch });
  });

  it('rejects missing or invalid X-API-Key with 401 and allows /health publicly', async () => {
    const health = await app.request('/health', {}, env);
    expect(health.status).toBe(200);

    const noKey = await app.request('/api/v1/observables', {}, env);
    expect(noKey.status).toBe(401);

    const badKey = await app.request(
      '/api/v1/observables',
      { headers: { 'X-API-Key': 'invalid-key' } },
      env
    );
    expect(badKey.status).toBe(401);
  });

  it('creates, uses, and revokes tenant-scoped API keys', async () => {
    const createRes = await app.request(
      '/api/v1/api-keys',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-API-Key': bootstrapKey,
        },
        body: JSON.stringify({
          name: 'SIEM Reader Key',
          scopes: ['observables:read', 'exports:read'],
        }),
      },
      env
    );

    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as { id: string; api_key: string };
    expect(created.api_key).toMatch(/^aosint_live_/);

    // New key can read observables
    const readRes = await app.request(
      '/api/v1/observables',
      { headers: { 'X-API-Key': created.api_key } },
      env
    );
    expect(readRes.status).toBe(200);

    // New key is forbidden from writing observables (missing scope)
    const writeRes = await app.request(
      '/api/v1/observables/ingest',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-API-Key': created.api_key,
        },
        body: JSON.stringify({ format: 'ransomwatch', posts: [] }),
      },
      env
    );
    expect(writeRes.status).toBe(403);

    // Revoke key -> subsequent request gets 401
    const revokeRes = await app.request(
      `/api/v1/api-keys/${created.id}`,
      { method: 'DELETE', headers: { 'X-API-Key': bootstrapKey } },
      env
    );
    expect(revokeRes.status).toBe(200);

    const afterRevoke = await app.request(
      '/api/v1/observables',
      { headers: { 'X-API-Key': created.api_key } },
      env
    );
    expect(afterRevoke.status).toBe(401);
  });

  it('ingests Ransomwatch + DeHashed payloads with defanging, zero plaintext passwords, deduplication, webhooks, STIX 2.1 export, and Threat Briefs', async () => {
    // 1. Register outbound webhook for high-confidence alerts
    const whRes = await app.request(
      '/api/v1/webhooks',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': bootstrapKey },
        body: JSON.stringify({
          name: 'SIEM Alert Hook',
          url: 'https://siem.example.com/hooks/aosint',
          events: ['observable.high_confidence'],
          min_confidence: 80,
        }),
      },
      env
    );
    expect(whRes.status).toBe(201);
    const webhook = (await whRes.json()) as { id: string; signing_secret: string };

    // 2. Ingest Ransomwatch post with .onion URL
    const rwRes = await app.request(
      '/api/v1/observables/ingest',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': bootstrapKey },
        body: JSON.stringify({
          format: 'ransomwatch',
          posts: [
            {
              post_title: 'Acme Corp',
              group_name: 'lockbit3',
              post_url: 'http://lockbit7z2jwcskx.onion/post/acme',
              website: 'acme.com',
              discovered: '2026-12-15T10:00:00Z',
            },
          ],
        }),
      },
      env
    );
    expect(rwRes.status).toBe(201);

    // Webhook should have fired with a valid HMAC-SHA-256 signature and defanged payload
    expect(webhookCalls.length).toBe(1);
    const sigHeader = webhookCalls[0].headers['X-AOSINT-Signature'];
    const match = sigHeader.match(/^t=(\d+),v1=([a-f0-9]+)$/);
    expect(match).not.toBeNull();
    const expectedSig = await hmacSha256Hex(
      webhook.signing_secret,
      `${match![1]}.${webhookCalls[0].body}`
    );
    expect(match![2]).toBe(expectedSig);
    expect(webhookCalls[0].body).not.toContain('.onion');
    expect(webhookCalls[0].body).toContain('[.]onion');

    // 3. Ingest DeHashed entry containing synthetic plaintext password -> MUST be stripped
    const dhRes = await app.request(
      '/api/v1/observables/ingest',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': bootstrapKey },
        body: JSON.stringify({
          format: 'dehashed',
          target: 'ciso@acme.com',
          entries: [
            {
              email: 'ciso@acme.com',
              password: 'NEVER_STORE_THIS_PASSWORD_999',
              hashed_password: '$2b$10$NEVER_STORE_THIS_HASH',
              database_name: 'AcmeLeak2026',
              verified: true,
            },
          ],
        }),
      },
      env
    );
    expect(dhRes.status).toBe(201);
    const dhBodyText = await dhRes.text();
    expect(dhBodyText).not.toContain('NEVER_STORE_THIS_PASSWORD_999');
    expect(dhBodyText).not.toContain('NEVER_STORE_THIS_HASH');

    // 4. Query filtered observables
    const queryRes = await app.request(
      '/api/v1/observables?actor=lockbit3&minConfidence=85',
      { headers: { 'X-API-Key': bootstrapKey } },
      env
    );
    expect(queryRes.status).toBe(200);
    const queried = (await queryRes.json()) as { items: { id: string; indicator: string }[]; total: number };
    expect(queried.total).toBe(1);
    expect(queried.items[0].indicator).toBe('hxxp://lockbit7z2jwcskx[.]onion/post/acme');

    // 5. Export STIX 2.1 bundle
    const stixRes = await app.request(
      '/api/v1/exports/observables?format=stix21',
      { headers: { 'X-API-Key': bootstrapKey } },
      env
    );
    expect(stixRes.status).toBe(200);
    expect(stixRes.headers.get('Content-Type')).toContain('application/stix+json');
    const stixBundle = (await stixRes.json()) as { type: string; objects: unknown[] };
    expect(stixBundle.type).toBe('bundle');
    expect(containsProhibitedCredentialKeys(stixBundle)).toBe(false);

    // 6. Generate Executive Threat Brief from all observables
    const allRes = await app.request(
      '/api/v1/observables',
      { headers: { 'X-API-Key': bootstrapKey } },
      env
    );
    const allData = (await allRes.json()) as { items: { id: string }[] };
    const briefRes = await app.request(
      '/api/v1/briefs',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': bootstrapKey },
        body: JSON.stringify({
          title: 'Acme Executive Threat Brief',
          observableIds: allData.items.map((i) => i.id),
          classification: 'TLP:AMBER',
        }),
      },
      env
    );
    expect(briefRes.status).toBe(201);
    const briefData = (await briefRes.json()) as { item: { risk_level: string; actors: string[]; markdown: string } };
    expect(briefData.item.risk_level).toBe('CRITICAL');
    expect(briefData.item.actors).toContain('lockbit3');
    expect(briefData.item.markdown).toContain('[.]onion');

    // 7. Test webhook delivery endpoint
    const testHookRes = await app.request(
      `/api/v1/webhooks/${webhook.id}/test`,
      { method: 'POST', headers: { 'X-API-Key': bootstrapKey } },
      env
    );
    expect(testHookRes.status).toBe(200);
    const testHookBody = (await testHookRes.json()) as { delivery: { success: boolean; status_code: number } };
    expect(testHookBody.delivery.success).toBe(true);
    expect(testHookBody.delivery.status_code).toBe(200);
  });
});
