import { describe, it, expect } from 'vitest';
import {
  InMemoryRepositoryClient,
  SupabaseRepositoryClient,
  createSupabaseClientFromEnv,
} from '../storage/supabaseClient';

describe('Supabase Repository Client & Offline Fallback', () => {
  it('falls back cleanly to InMemoryRepositoryClient when SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY are unset or placeholders', () => {
    const emptyClient = createSupabaseClientFromEnv({});
    expect(emptyClient.mode).toBe('in-memory');
    expect(emptyClient).toBeInstanceOf(InMemoryRepositoryClient);

    const placeholderClient = createSupabaseClientFromEnv({
      SUPABASE_URL: 'https://your_project.supabase.co',
      SUPABASE_SERVICE_ROLE_KEY: 'your_supabase_service_role_key_here',
    });
    expect(placeholderClient.mode).toBe('in-memory');
  });

  it('instantiates SupabaseRepositoryClient with SUPABASE_SECRET_KEY or legacy SUPABASE_SERVICE_ROLE_KEY', () => {
    const withSecretKey = createSupabaseClientFromEnv({
      SUPABASE_URL: 'https://oykfkefdhvvbhynzppfv.supabase.co',
      SUPABASE_SECRET_KEY: 'sb_secret_test_valid_key_123456',
    });
    expect(withSecretKey.mode).toBe('supabase');
    expect(withSecretKey).toBeInstanceOf(SupabaseRepositoryClient);

    const withLegacyKey = createSupabaseClientFromEnv({
      SUPABASE_URL: 'https://oykfkefdhvvbhynzppfv.supabase.co',
      SUPABASE_SERVICE_ROLE_KEY: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.test.signature',
    });
    expect(withLegacyKey.mode).toBe('supabase');
    expect(withLegacyKey).toBeInstanceOf(SupabaseRepositoryClient);
  });

  it('supports full create/list/getById/update/delete lifecycle on InMemoryRepositoryClient', async () => {
    const db = new InMemoryRepositoryClient();
    const created = await db.create<{ id: string; tenant_id: string; name: string }>('tenants', {
      tenant_id: 't1',
      name: 'Acme Sec',
    });

    expect(created.id).toBeTruthy();
    const fetched = await db.getById<{ id: string; name: string }>('tenants', created.id);
    expect(fetched?.name).toBe('Acme Sec');

    const updated = await db.update<{ id: string; name: string }>('tenants', created.id, {
      name: 'Acme Security Ops',
    });
    expect(updated.name).toBe('Acme Security Ops');

    const listed = await db.list<{ id: string; tenant_id: string }>('tenants', { tenant_id: 't1' });
    expect(listed).toHaveLength(1);

    const deleted = await db.delete('tenants', created.id);
    expect(deleted).toBe(true);
    expect(await db.getById('tenants', created.id)).toBeNull();
  });
});
