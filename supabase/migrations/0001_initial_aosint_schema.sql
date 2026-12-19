-- AOSINT Dual-Mode All-Source Threat Intelligence Platform
-- Initial Supabase Postgres Schema, Performance Indexes, and Tenant-Scoped RLS Policies
-- Enforces AOSINT Architecture & OPSEC Rules:
--   * Strict STIX-inspired observable columns (indicator, type, source, confidence, tags, metadata, raw_data, timestamp)
--   * Deduplication uniqueness constraint on indicator_key
--   * Multi-tenant Row Level Security (RLS) using app_metadata.tenant_id (never user_metadata)

create extension if not exists pgcrypto;

-- =============================================================================
-- 1. TENANTS (Organizations)
-- =============================================================================
create table if not exists public.tenants (
  id text primary key default gen_random_uuid()::text,
  name text not null,
  slug text not null unique,
  plan text not null default 'pro' check (plan in ('free', 'pro', 'enterprise')),
  status text not null default 'active' check (status in ('active', 'suspended')),
  rate_limit_rpm integer not null default 120 check (rate_limit_rpm >= 1),
  contact_email text,
  created_at timestamptz not null default now()
);

-- Seed system tenant for shared global intelligence feeds (e.g. Ransomwatch cron ingestion)
insert into public.tenants (id, name, slug, plan, status, rate_limit_rpm)
values ('global', 'AOSINT Global Threat Feeds', 'global', 'enterprise', 'active', 10000)
on conflict (id) do nothing;

-- =============================================================================
-- 2. OSINT OBSERVABLES (Unified STIX-Inspired Intelligence Store)
-- =============================================================================
create table if not exists public.osint_observables (
  id text primary key default gen_random_uuid()::text,
  tenant_id text not null references public.tenants(id) on delete cascade,
  indicator text not null,
  indicator_key text not null unique,
  type text not null check (
    type in (
      'ipv4-addr',
      'domain-name',
      'url',
      'email-addr',
      'file-hash',
      'ransomware-leak',
      'credential-breach',
      'vulnerability',
      'threat-actor'
    )
  ),
  source text not null,
  sources text[] not null default '{}',
  confidence smallint not null check (confidence between 0 and 100),
  tags text[] not null default '{}',
  actor text,
  metadata jsonb not null default '{}'::jsonb,
  raw_data jsonb not null default '{}'::jsonb,
  sighting_count integer not null default 1 check (sighting_count >= 1),
  first_seen timestamptz not null default now(),
  last_seen timestamptz not null default now(),
  timestamp timestamptz not null default now(),
  job_id text
);

-- Fast querying indexes (indicator, type, actor, confidence, tenant_id, GIN on tags)
create index if not exists idx_osint_observables_tenant_id
  on public.osint_observables (tenant_id);

create index if not exists idx_osint_observables_indicator
  on public.osint_observables (indicator);

create index if not exists idx_osint_observables_type
  on public.osint_observables (type);

create index if not exists idx_osint_observables_actor
  on public.osint_observables (actor)
  where actor is not null;

create index if not exists idx_osint_observables_confidence
  on public.osint_observables (confidence desc);

create index if not exists idx_osint_observables_tags_gin
  on public.osint_observables using gin (tags);

create index if not exists idx_osint_observables_tenant_type_conf_ts
  on public.osint_observables (tenant_id, type, confidence desc, timestamp desc);

-- =============================================================================
-- 3. API KEYS (Hashed Tenant-Scoped X-API-Key Credentials)
-- =============================================================================
create table if not exists public.api_keys (
  id text primary key default gen_random_uuid()::text,
  tenant_id text not null references public.tenants(id) on delete cascade,
  name text not null,
  key_prefix text not null,
  key_hash text not null unique,
  scopes text[] not null default array['observables:read', 'exports:read'],
  rate_limit_rpm integer not null default 120 check (rate_limit_rpm >= 1),
  last_used_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists idx_api_keys_tenant_id
  on public.api_keys (tenant_id);

-- =============================================================================
-- 4. WEBHOOKS & DELIVERY AUDIT LOGS
-- =============================================================================
create table if not exists public.webhooks (
  id text primary key default gen_random_uuid()::text,
  tenant_id text not null references public.tenants(id) on delete cascade,
  name text not null,
  url text not null,
  signing_secret text not null,
  events text[] not null default array['observable.high_confidence'],
  min_confidence smallint not null default 80 check (min_confidence between 0 and 100),
  filter_types text[] not null default '{}',
  filter_tags text[] not null default '{}',
  filter_actors text[] not null default '{}',
  active boolean not null default true,
  created_at timestamptz not null default now()
);

create index if not exists idx_webhooks_tenant_id
  on public.webhooks (tenant_id);

create index if not exists idx_webhooks_active
  on public.webhooks (tenant_id)
  where active = true;

create table if not exists public.webhook_deliveries (
  id text primary key default gen_random_uuid()::text,
  webhook_id text not null references public.webhooks(id) on delete cascade,
  tenant_id text not null references public.tenants(id) on delete cascade,
  event text not null,
  observable_id text,
  status_code integer,
  latency_ms integer,
  attempt integer not null default 1 check (attempt >= 1),
  success boolean not null,
  error text,
  created_at timestamptz not null default now()
);

create index if not exists idx_webhook_deliveries_webhook_id
  on public.webhook_deliveries (webhook_id, created_at desc);

create index if not exists idx_webhook_deliveries_tenant_id
  on public.webhook_deliveries (tenant_id);

-- =============================================================================
-- 5. THREAT BRIEFS (Executive Assessments & Reports)
-- =============================================================================
create table if not exists public.threat_briefs (
  id text primary key default gen_random_uuid()::text,
  tenant_id text not null references public.tenants(id) on delete cascade,
  title text not null,
  classification text not null default 'TLP:AMBER' check (
    classification in ('TLP:CLEAR', 'TLP:GREEN', 'TLP:AMBER', 'TLP:RED')
  ),
  risk_level text not null check (risk_level in ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  observable_ids text[] not null default '{}',
  executive_summary text not null,
  metrics jsonb not null default '{}'::jsonb,
  actors text[] not null default '{}',
  exposed_data_classes text[] not null default '{}',
  findings jsonb not null default '[]'::jsonb,
  recommendations text[] not null default '{}',
  analyst_notes text,
  markdown text not null,
  created_at timestamptz not null default now()
);

create index if not exists idx_threat_briefs_tenant_created
  on public.threat_briefs (tenant_id, created_at desc);

-- =============================================================================
-- 6. ROW LEVEL SECURITY (RLS) — Tenant-Scoped Policies
-- Uses `auth.jwt() -> 'app_metadata' ->> 'tenant_id'` (never user_metadata)
-- wrapped in `(select ...)` for Postgres initPlan caching.
-- Cloudflare Workers B2B API uses service_role (bypasses RLS) after validating X-API-Key.
-- =============================================================================

alter table public.tenants enable row level security;
alter table public.osint_observables enable row level security;
alter table public.api_keys enable row level security;
alter table public.webhooks enable row level security;
alter table public.webhook_deliveries enable row level security;
alter table public.threat_briefs enable row level security;

-- Tenants: authenticated users can only read their own organization record
create policy "tenants_select_own"
  on public.tenants
  for select
  to authenticated
  using (id = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id'));

-- Observables: authenticated users can read own tenant + shared 'global' feeds,
-- and insert/update/delete strictly within their own tenant
create policy "observables_select_tenant_or_global"
  on public.osint_observables
  for select
  to authenticated
  using (
    tenant_id = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id')
    or tenant_id = 'global'
  );

create policy "observables_insert_own_tenant"
  on public.osint_observables
  for insert
  to authenticated
  with check (tenant_id = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id'));

create policy "observables_update_own_tenant"
  on public.osint_observables
  for update
  to authenticated
  using (tenant_id = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id'))
  with check (tenant_id = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id'));

create policy "observables_delete_own_tenant"
  on public.osint_observables
  for delete
  to authenticated
  using (tenant_id = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id'));

-- API Keys: strictly isolated per tenant (never readable by anon)
create policy "api_keys_select_own_tenant"
  on public.api_keys
  for select
  to authenticated
  using (tenant_id = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id'));

create policy "api_keys_insert_own_tenant"
  on public.api_keys
  for insert
  to authenticated
  with check (tenant_id = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id'));

create policy "api_keys_update_own_tenant"
  on public.api_keys
  for update
  to authenticated
  using (tenant_id = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id'))
  with check (tenant_id = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id'));

create policy "api_keys_delete_own_tenant"
  on public.api_keys
  for delete
  to authenticated
  using (tenant_id = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id'));

-- Webhooks: strictly isolated per tenant
create policy "webhooks_select_own_tenant"
  on public.webhooks
  for select
  to authenticated
  using (tenant_id = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id'));

create policy "webhooks_insert_own_tenant"
  on public.webhooks
  for insert
  to authenticated
  with check (tenant_id = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id'));

create policy "webhooks_update_own_tenant"
  on public.webhooks
  for update
  to authenticated
  using (tenant_id = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id'))
  with check (tenant_id = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id'));

create policy "webhooks_delete_own_tenant"
  on public.webhooks
  for delete
  to authenticated
  using (tenant_id = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id'));

-- Webhook Deliveries: read-only for authenticated tenant members
create policy "webhook_deliveries_select_own_tenant"
  on public.webhook_deliveries
  for select
  to authenticated
  using (tenant_id = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id'));

-- Threat Briefs: full tenant-scoped CRUD
create policy "threat_briefs_select_own_tenant"
  on public.threat_briefs
  for select
  to authenticated
  using (tenant_id = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id'));

create policy "threat_briefs_insert_own_tenant"
  on public.threat_briefs
  for insert
  to authenticated
  with check (tenant_id = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id'));

create policy "threat_briefs_update_own_tenant"
  on public.threat_briefs
  for update
  to authenticated
  using (tenant_id = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id'))
  with check (tenant_id = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id'));

create policy "threat_briefs_delete_own_tenant"
  on public.threat_briefs
  for delete
  to authenticated
  using (tenant_id = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id'));
