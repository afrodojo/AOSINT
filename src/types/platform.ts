/**
 * Platform entity types for Multi-Tenancy, API Keys, Webhooks, and Executive Threat Briefs.
 */

export type ApiKeyScope =
  | 'observables:read'
  | 'observables:write'
  | 'webhooks:manage'
  | 'exports:read'
  | 'briefs:write'
  | 'keys:manage';

export const ALL_API_KEY_SCOPES: ApiKeyScope[] = [
  'observables:read',
  'observables:write',
  'webhooks:manage',
  'exports:read',
  'briefs:write',
  'keys:manage',
];

export interface TenantRecord {
  id: string;
  name: string;
  slug: string;
  plan: 'free' | 'pro' | 'enterprise';
  status: 'active' | 'suspended';
  rate_limit_rpm: number;
  contact_email?: string;
  created_at: string;
}

export interface ApiKeyRecord {
  id: string;
  tenant_id: string;
  name: string;
  key_prefix: string;
  key_hash: string;
  scopes: ApiKeyScope[];
  rate_limit_rpm: number;
  last_used_at?: string;
  revoked_at?: string;
  created_at: string;
}

export type WebhookEventType =
  | 'observable.created'
  | 'observable.confidence_increased'
  | 'observable.high_confidence';

export interface WebhookRecord {
  id: string;
  tenant_id: string;
  name: string;
  url: string;
  signing_secret: string;
  events: WebhookEventType[];
  min_confidence: number;
  filter_types: string[];
  filter_tags: string[];
  filter_actors: string[];
  active: boolean;
  created_at: string;
}

export interface WebhookDeliveryRecord {
  id: string;
  webhook_id: string;
  tenant_id: string;
  event: string;
  observable_id?: string;
  status_code?: number;
  latency_ms?: number;
  attempt: number;
  success: boolean;
  error?: string;
  created_at: string;
}

export type TlpClassification = 'TLP:CLEAR' | 'TLP:GREEN' | 'TLP:AMBER' | 'TLP:RED';
export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface ThreatBriefRecord {
  id: string;
  tenant_id: string;
  title: string;
  classification: TlpClassification;
  risk_level: RiskLevel;
  observable_ids: string[];
  executive_summary: string;
  metrics: Record<string, unknown>;
  actors: string[];
  exposed_data_classes: string[];
  findings: Record<string, unknown>[];
  recommendations: string[];
  analyst_notes?: string;
  markdown: string;
  created_at: string;
}
