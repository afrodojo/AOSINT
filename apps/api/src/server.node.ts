import fs from 'node:fs';
import path from 'node:path';
import { serve } from '@hono/node-server';
import { serveStatic } from '@hono/node-server/serve-static';
import { ALL_API_KEY_SCOPES, type ApiKeyRecord, type TenantRecord, hashApiKey } from '@aosint/core';
import { createApp } from './app';
import { getApiKeyPepper } from './env';
import { LocalSqliteRepositoryClient } from './db/localSqliteClient';
import { runScheduledIngestion } from './scheduled';

const PORT = Number(process.env.PORT || 8787);
const DATA_DIR = path.resolve(process.env.AOSINT_DATA_DIR || './data');
const DB_PATH = path.join(DATA_DIR, 'aosint-onsite.db');
const WEB_DIST = process.env.AOSINT_WEB_DIST ? path.resolve(process.env.AOSINT_WEB_DIST) : path.resolve(import.meta.dirname, '../../web/dist');
const AIRGAP_MODE = String(process.env.AIRGAP_MODE || 'true').toLowerCase() === 'true';
const BOOTSTRAP_KEY = process.env.AOSINT_BOOTSTRAP_API_KEY || 'aosint_onsite_admin_local_key';
const BOOTSTRAP_TENANT_ID = process.env.AOSINT_BOOTSTRAP_TENANT_ID || 'ten_onsite_local';
const PEPPER = getApiKeyPepper(process.env as never);

fs.mkdirSync(DATA_DIR, { recursive: true });
const sqliteRepo = new LocalSqliteRepositoryClient(DB_PATH);

async function seedOnsiteTenant() {
  const now = new Date().toISOString();
  await sqliteRepo.upsert<TenantRecord>('tenants', {
    id: BOOTSTRAP_TENANT_ID,
    name: process.env.AOSINT_TENANT_NAME || 'Onsite Enclave SOC',
    slug: 'onsite-enclave',
    rate_limit_rpm: 2000,
    plan: 'enterprise',
    status: 'active',
    created_at: now,
  });

  const keyHash = await hashApiKey(BOOTSTRAP_KEY, PEPPER);
  await sqliteRepo.upsert<ApiKeyRecord>('api_keys', {
    id: 'key_onsite_bootstrap',
    tenant_id: BOOTSTRAP_TENANT_ID,
    name: 'Onsite Enclave Admin Key',
    key_prefix: BOOTSTRAP_KEY.slice(0, 14),
    key_hash: keyHash,
    scopes: [...ALL_API_KEY_SCOPES],
    rate_limit_rpm: 2000,
    created_at: now,
  });
}

async function main() {
  await seedOnsiteTenant();

  const app = createApp({ clientOverride: sqliteRepo });

  // Serve offline web UI assets from local disk
  if (fs.existsSync(WEB_DIST)) {
    app.use('/*', serveStatic({ root: path.relative(process.cwd(), WEB_DIST) || '.' }));
    app.get('*', (c) => {
      const indexPath = path.join(WEB_DIST, 'index.html');
      if (fs.existsSync(indexPath)) {
        return c.html(fs.readFileSync(indexPath, 'utf8'));
      }
      return c.text('AOSINT Onsite API Running (Web dist not found)', 200);
    });
  }

  // Periodic local/LAN feed scheduler (skips internet feeds when AIRGAP_MODE=true)
  const pollMinutes = Number(process.env.AOSINT_POLL_INTERVAL_MINUTES || 360);
  if (pollMinutes > 0) {
    setInterval(() => {
      const envShim = {
        AIRGAP_MODE: String(AIRGAP_MODE),
        RANSOMWATCH_FEED_URL: AIRGAP_MODE ? '' : process.env.RANSOMWATCH_FEED_URL || '',
        THREAT_FEED_URL: AIRGAP_MODE ? '' : process.env.THREAT_FEED_URL || '',
        GODS_EYE_VIEW_URL: process.env.GODS_EYE_VIEW_URL || '',
        AOSINT_BOOTSTRAP_TENANT_ID: BOOTSTRAP_TENANT_ID,
      };
      void runScheduledIngestion(envShim as never, { client: sqliteRepo, tenantId: BOOTSTRAP_TENANT_ID }).catch((err) => {
        console.error('[aosint-onsite] Scheduled ingestion error:', err);
      });
    }, pollMinutes * 60 * 1000);
  }

  serve({ fetch: app.fetch, port: PORT }, () => {
    console.log(`[aosint-onsite] Listening on http://0.0.0.0:${PORT}`);
    console.log(`[aosint-onsite] Air-gap mode : ${AIRGAP_MODE}`);
    console.log(`[aosint-onsite] SQLite store : ${DB_PATH}`);
    console.log(`[aosint-onsite] Tenant ID    : ${BOOTSTRAP_TENANT_ID}`);
  });
}

void main();








