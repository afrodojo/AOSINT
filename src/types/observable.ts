/**
 * Unified STIX-inspired observable types for the AOSINT platform.
 * Enforces Rule 2 (Strict Data Normalization) across all feed adapters, APIs, and UI views.
 */

export const OBSERVABLE_TYPES = [
  'ipv4-addr',
  'domain-name',
  'url',
  'email-addr',
  'file-hash',
  'ransomware-leak',
  'credential-breach',
  'vulnerability',
  'threat-actor',
] as const;

export type ObservableType = (typeof OBSERVABLE_TYPES)[number];

/**
 * Core unified STIX-inspired JSON schema emitted by every feed adapter.
 */
export interface NormalizedObservable {
  /** Canonical indicator value (defanged when URL or .onion) */
  indicator: string;
  /** Unified STIX-inspired observable type */
  type: ObservableType;
  /** Feed or adapter identifier (e.g., 'ransomwatch', 'hibp', 'dehashed', 'shodan') */
  source: string;
  /** Confidence rating from 0 to 100 */
  confidence: number;
  /** Normalized lowercase classification tags */
  tags: string[];
  /** Structured queryable metadata (zero plaintext credentials) */
  metadata: Record<string, unknown>;
  /** Scrubbed and defanged raw upstream payload */
  raw_data: Record<string, unknown>;
  /** ISO-8601 UTC timestamp */
  timestamp: string;
}

/**
 * Persisted row shape in Supabase's `osint_observables` table.
 */
export interface StoredObservableRecord extends NormalizedObservable {
  id: string;
  tenant_id: string;
  indicator_key: string;
  sources: string[];
  actor?: string;
  sighting_count: number;
  first_seen: string;
  last_seen: string;
  job_id?: string;
}

export interface ObservableFilter {
  tenantId?: string;
  includeGlobal?: boolean;
  type?: ObservableType;
  tags?: string[];
  actor?: string;
  source?: string;
  minConfidence?: number;
  maxConfidence?: number;
  q?: string;
  since?: string;
  until?: string;
  limit?: number;
  offset?: number;
  sort?: 'timestamp' | 'confidence' | 'sighting_count';
  order?: 'asc' | 'desc';
}
