import { DataRepositoryClient, createSupabaseClientFromEnv } from '@aosint/core';

/**
 * Cloudflare Workers `env` bindings for AOSINT (vars, secrets, and static assets).
 */
export interface WorkerEnv {
  ASSETS?: Fetcher;
  SUPABASE_URL?: string;
  SUPABASE_SECRET_KEY?: string;
  SUPABASE_SERVICE_ROLE_KEY?: string;
  SUPABASE_ANON_KEY?: string;
  API_KEY_PEPPER?: string;
  AOSINT_BOOTSTRAP_API_KEY?: string;
  AOSINT_BOOTSTRAP_TENANT_ID?: string;
  STRIPE_SECRET_KEY?: string;
  STRIPE_WEBHOOK_SECRET?: string;
  HIBP_API_KEY?: string;
  DEHASHED_API_KEY?: string;
  DEHASHED_EMAIL?: string;
  SHODAN_API_KEY?: string;
  RANSOMWATCH_FEED_URL?: string;
  RANSOMWATCH_POLL_LIMIT?: string;
  THREAT_FEED_URL?: string;
  THREAT_FEED_POLL_LIMIT?: string;
  GODS_EYE_VIEW_FEED_URL?: string;
  GODS_EYE_VIEW_POLL_LIMIT?: string;
  WATCHLIST_DOMAINS?: string;
  WATCHLIST_EMAILS?: string;
  WATCHLIST_SECTORS?: string;
  WATCHLIST_ACTORS?: string;
  WATCHLIST_TAGS?: string;
  WATCHLIST_STRICT_FILTER?: string;
  CORS_ORIGIN?: string;
  ALLOW_LOCALHOST_WEBHOOKS?: string;
}

/**
 * Shared singleton in-memory fallback per Worker isolate when SUPABASE_URL /
 * SUPABASE_SERVICE_ROLE_KEY are unset (so offline `wrangler dev` preserves state).
 */
let fallbackClient: DataRepositoryClient | null = null;

export function getRepositoryClient(
  env: WorkerEnv,
  overrideClient?: DataRepositoryClient
): DataRepositoryClient {
  if (overrideClient) return overrideClient;

  const supabaseKey = env.SUPABASE_SECRET_KEY || env.SUPABASE_SERVICE_ROLE_KEY;
  const hasLiveCredentials = Boolean(
    env.SUPABASE_URL &&
      supabaseKey &&
      !env.SUPABASE_URL.includes('your_') &&
      !supabaseKey.includes('your_')
  );

  if (hasLiveCredentials) {
    return createSupabaseClientFromEnv(env as Record<string, string | undefined>);
  }

  if (!fallbackClient) {
    fallbackClient = createSupabaseClientFromEnv(env as Record<string, string | undefined>);
  }
  return fallbackClient;
}

export function getApiKeyPepper(env: WorkerEnv): string {
  const procPepper = typeof process !== 'undefined' ? process.env?.AOSINT_API_KEY_PEPPER : undefined;
  return env.API_KEY_PEPPER || 'aosint-dev-pepper-configure-secret';
}


