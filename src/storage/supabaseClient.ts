import { createClient, SupabaseClient } from '@supabase/supabase-js';
import { randomUUID } from '../utils/webCrypto';

/**
 * Edge-native repository interface shared across production Supabase Postgres
 * and the offline in-memory fallback store (for `pnpm test` and local `wrangler dev`).
 */
export interface DataRepositoryClient {
  readonly mode: 'supabase' | 'in-memory';
  list<T extends object>(
    tableName: string,
    filter?: Record<string, unknown>
  ): Promise<T[]>;
  getById<T extends object>(
    tableName: string,
    id: string
  ): Promise<T | null>;
  create<T extends object>(
    tableName: string,
    data: Omit<T, 'id'> & { id?: string }
  ): Promise<T>;
  update<T extends object>(
    tableName: string,
    id: string,
    patch: Partial<T>
  ): Promise<T>;
  delete(tableName: string, id: string): Promise<boolean>;
}

export interface SupabaseClientConfig {
  url: string;
  secretKey?: string;
  serviceRoleKey?: string;
  fetchImpl?: typeof fetch;
}

function stripUndefined(record: Record<string, unknown>): Record<string, unknown> {
  const cleaned: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(record)) {
    if (value !== undefined) {
      cleaned[key] = value;
    }
  }
  return cleaned;
}

/**
 * Production Supabase Postgres repository client designed for Cloudflare Workers.
 * Disables browser session persistence/refresh timers and uses Web Standard fetch.
 */
export class SupabaseRepositoryClient implements DataRepositoryClient {
  readonly mode = 'supabase' as const;
  private readonly supabase: SupabaseClient;

  constructor(config: SupabaseClientConfig) {
    const resolvedKey = config.secretKey || config.serviceRoleKey;
    if (!config.url || !resolvedKey) {
      throw new Error(
        '[SupabaseRepositoryClient] Both url and secretKey (or serviceRoleKey) are required.'
      );
    }

    this.supabase = createClient(config.url, resolvedKey, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
        detectSessionInUrl: false,
      },
      global: config.fetchImpl ? { fetch: config.fetchImpl } : undefined,
    });
  }

  async list<T extends object>(
    tableName: string,
    filter?: Record<string, unknown>
  ): Promise<T[]> {
    let query = this.supabase.from(tableName).select('*');

    if (filter) {
      for (const [key, value] of Object.entries(filter)) {
        if (value !== undefined && value !== null) {
          query = query.eq(key, value);
        }
      }
    }

    const { data, error } = await query;
    if (error) {
      throw new Error(`[SupabaseRepositoryClient] list(${tableName}) failed: ${error.message}`);
    }

    return (data ?? []) as unknown as T[];
  }

  async getById<T extends object>(
    tableName: string,
    id: string
  ): Promise<T | null> {
    const { data, error } = await this.supabase
      .from(tableName)
      .select('*')
      .eq('id', id)
      .maybeSingle();

    if (error) {
      throw new Error(`[SupabaseRepositoryClient] getById(${tableName}, ${id}) failed: ${error.message}`);
    }

    return (data ?? null) as unknown as T | null;
  }

  async create<T extends object>(
    tableName: string,
    data: Omit<T, 'id'> & { id?: string }
  ): Promise<T> {
    const payload = stripUndefined({
      ...(data as Record<string, unknown>),
      id: data.id || randomUUID(),
    });

    const { data: inserted, error } = await this.supabase
      .from(tableName)
      .insert(payload)
      .select('*')
      .single();

    if (error) {
      throw new Error(`[SupabaseRepositoryClient] create(${tableName}) failed: ${error.message}`);
    }

    return inserted as unknown as T;
  }

  async update<T extends object>(
    tableName: string,
    id: string,
    patch: Partial<T>
  ): Promise<T> {
    const cleanedPatch = stripUndefined(patch as Record<string, unknown>);
    delete cleanedPatch.id;

    const { data: updated, error } = await this.supabase
      .from(tableName)
      .update(cleanedPatch)
      .eq('id', id)
      .select('*')
      .single();

    if (error) {
      throw new Error(`[SupabaseRepositoryClient] update(${tableName}, ${id}) failed: ${error.message}`);
    }

    return updated as unknown as T;
  }

  async delete(tableName: string, id: string): Promise<boolean> {
    const { error } = await this.supabase.from(tableName).delete().eq('id', id);
    if (error) {
      throw new Error(`[SupabaseRepositoryClient] delete(${tableName}, ${id}) failed: ${error.message}`);
    }
    return true;
  }
}

/**
 * Local in-memory fallback repository for offline `pnpm test` and `wrangler dev`
 * when SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY are unset.
 */
export class InMemoryRepositoryClient implements DataRepositoryClient {
  readonly mode = 'in-memory' as const;
  private readonly tables = new Map<string, Map<string, Record<string, unknown>>>();

  private getTable(tableName: string): Map<string, Record<string, unknown>> {
    let table = this.tables.get(tableName);
    if (!table) {
      table = new Map();
      this.tables.set(tableName, table);
    }
    return table;
  }

  async list<T extends object>(
    tableName: string,
    filter?: Record<string, unknown>
  ): Promise<T[]> {
    const items = Array.from(this.getTable(tableName).values());
    if (!filter || Object.keys(filter).length === 0) {
      return items.map((item) => structuredClone(item) as unknown as T);
    }

    return items
      .filter((item) =>
        Object.entries(filter).every(([key, expected]) => {
          if (expected === undefined) return true;
          return item[key] === expected;
        })
      )
      .map((item) => structuredClone(item) as unknown as T);
  }

  async getById<T extends object>(
    tableName: string,
    id: string
  ): Promise<T | null> {
    const item = this.getTable(tableName).get(id);
    return item ? (structuredClone(item) as unknown as T) : null;
  }

  async create<T extends object>(
    tableName: string,
    data: Omit<T, 'id'> & { id?: string }
  ): Promise<T> {
    const id = data.id || randomUUID();
    const record = structuredClone({ ...data, id }) as Record<string, unknown>;
    this.getTable(tableName).set(id, record);
    return structuredClone(record) as unknown as T;
  }

  async update<T extends object>(
    tableName: string,
    id: string,
    patch: Partial<T>
  ): Promise<T> {
    const table = this.getTable(tableName);
    const existing = table.get(id);
    if (!existing) {
      throw new Error(`[InMemoryRepositoryClient] Table "${tableName}" row "${id}" not found.`);
    }
    const merged = structuredClone({ ...existing, ...patch, id }) as Record<string, unknown>;
    table.set(id, merged);
    return structuredClone(merged) as unknown as T;
  }

  async delete(tableName: string, id: string): Promise<boolean> {
    return this.getTable(tableName).delete(id);
  }

  /** Helper for resetting state in test suites */
  clear(tableName?: string): void {
    if (tableName) {
      this.tables.delete(tableName);
    } else {
      this.tables.clear();
    }
  }
}

/**
 * Factory that creates a SupabaseRepositoryClient when live Supabase credentials are present,
 * or falls back cleanly to InMemoryRepositoryClient for offline development and automated tests.
 */
export function createSupabaseClientFromEnv(
  env?: Record<string, string | undefined>,
  fetchImpl?: typeof fetch
): DataRepositoryClient {
  const resolvedEnv: Record<string, string | undefined> =
    env ?? (typeof process !== 'undefined' && process.env ? process.env : {});
  const url = resolvedEnv.SUPABASE_URL?.trim();
  const secretKey =
    resolvedEnv.SUPABASE_SECRET_KEY?.trim() || resolvedEnv.SUPABASE_SERVICE_ROLE_KEY?.trim();

  if (url && secretKey && !url.includes('your_') && !secretKey.includes('your_')) {
    return new SupabaseRepositoryClient({ url, secretKey, fetchImpl });
  }

  return new InMemoryRepositoryClient();
}
