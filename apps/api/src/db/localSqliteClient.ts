import { DatabaseSync } from 'node:sqlite';
import type { DataRepositoryClient } from '@aosint/core';

export class LocalSqliteRepositoryClient implements DataRepositoryClient {
  readonly mode = 'in-memory' as const;
  private db: DatabaseSync;

  constructor(dbPath = './data/aosint-onsite.db') {
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;

      CREATE TABLE IF NOT EXISTS kv_records (
        table_name TEXT NOT NULL,
        id TEXT NOT NULL,
        tenant_id TEXT,
        payload TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (table_name, id)
      );

      CREATE INDEX IF NOT EXISTS idx_kv_records_table_tenant
        ON kv_records (table_name, tenant_id);
    `);
  }

  async list<T>(tableName: string, filter?: Record<string, unknown>): Promise<T[]> {
    const stmt = this.db.prepare(
      'SELECT payload FROM kv_records WHERE table_name = ? ORDER BY updated_at DESC'
    );
    const rows = stmt.all(tableName) as Array<{ payload: string }>;
    const parsed = rows.map((r) => JSON.parse(r.payload) as Record<string, unknown>);

    if (!filter || Object.keys(filter).length === 0) {
      return parsed as T[];
    }

    return parsed.filter((item) =>
      Object.entries(filter).every(([k, v]) => v === undefined || item[k] === v)
    ) as T[];
  }

  async getById<T>(tableName: string, id: string): Promise<T | null> {
    const stmt = this.db.prepare(
      'SELECT payload FROM kv_records WHERE table_name = ? AND id = ? LIMIT 1'
    );
    const row = stmt.get(tableName, id) as { payload: string } | undefined;
    return row ? (JSON.parse(row.payload) as T) : null;
  }

  async create<T extends object>(
    tableName: string,
    data: Omit<T, 'id'> & { id?: string }
  ): Promise<T> {
    const record = data as Record<string, unknown>;
    const id = String(record.id || crypto.randomUUID());
    const tenantId = record.tenant_id ? String(record.tenant_id) : null;
    const now = new Date().toISOString();
    const stored = { ...record, id } as T;

    const stmt = this.db.prepare(`
      INSERT INTO kv_records (table_name, id, tenant_id, payload, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(table_name, id) DO UPDATE SET
        tenant_id = excluded.tenant_id,
        payload = excluded.payload,
        updated_at = excluded.updated_at
    `);
    stmt.run(tableName, id, tenantId, JSON.stringify(stored), now, now);
    return stored;
  }

  async update<T>(tableName: string, id: string, patch: Partial<T>): Promise<T> {
    const existing = await this.getById<Record<string, unknown>>(tableName, id);
    const merged = { ...(existing || {}), ...(patch as Record<string, unknown>), id } as T;
    return this.create<T & object>(tableName, merged as Omit<T & object, 'id'> & { id?: string });
  }

  async delete(tableName: string, id: string): Promise<boolean> {
    const stmt = this.db.prepare('DELETE FROM kv_records WHERE table_name = ? AND id = ?');
    const res = stmt.run(tableName, id);
    return Number(res.changes) > 0;
  }

  async upsert<T extends object>(
    tableName: string,
    data: Omit<T, 'id'> & { id?: string }
  ): Promise<T> {
    return this.create<T>(tableName, data);
  }
}
