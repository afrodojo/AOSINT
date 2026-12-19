import { Hono } from 'hono';
import {
  type DataRepositoryClient,
  type NormalizedObservable,
  ObservableDeduplicator,
} from '@aosint/core';
import { getApiKeyPepper } from '../env';
import { AppEnv, requireScope } from '../middleware/apiKeyAuth';

interface PersistedObservable extends NormalizedObservable {
  id?: string;
  tenant_id?: string;
  sources?: string[];
  first_seen?: string;
  last_seen?: string;
  actor?: string | null;
}

export interface SignedIndicatorBundle {
  bundle_version: '1.0';
  bundle_id: string;
  exported_at: string;
  origin_tenant_id: string;
  origin_tenant_name: string;
  classification_label: string;
  filters: {
    min_confidence: number;
    source?: string;
    tag?: string;
    since?: string;
  };
  observable_count: number;
  observables: Array<{
    indicator: string;
    type: NormalizedObservable['type'];
    confidence: number;
    source: string;
    sources?: string[];
    tags: string[];
    actor?: string | null;
    first_seen?: string;
    last_seen?: string;
    timestamp: string;
    metadata?: Record<string, unknown>;
  }>;
  payload_sha256: string;
  signature_alg: 'HMAC-SHA256';
  bundle_signature: string;
}

function getSigningSecret(env: AppEnv['Bindings']): string {
  const procSecret =
    typeof process !== 'undefined' ? process.env?.AOSINT_BUNDLE_SIGNING_SECRET : undefined;
  const envSecret = (env as { AOSINT_BUNDLE_SIGNING_SECRET?: string })?.AOSINT_BUNDLE_SIGNING_SECRET;
  return envSecret || procSecret || getApiKeyPepper(env || {});
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function canonicalPayloadForSigning(
  bundle: Omit<SignedIndicatorBundle, 'payload_sha256' | 'bundle_signature'>
): string {
  return JSON.stringify({
    bundle_version: bundle.bundle_version,
    bundle_id: bundle.bundle_id,
    exported_at: bundle.exported_at,
    origin_tenant_id: bundle.origin_tenant_id,
    origin_tenant_name: bundle.origin_tenant_name,
    classification_label: bundle.classification_label,
    filters: bundle.filters,
    observable_count: bundle.observable_count,
    observables: bundle.observables,
    signature_alg: bundle.signature_alg,
  });
}

function escapeStixValue(val: string): string {
  return val.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

function toStixPattern(type: NormalizedObservable['type'], indicator: string): string {
  const escaped = escapeStixValue(indicator.trim());
  switch (type) {
    case 'ipv4-addr':
      return `[ipv4-addr:value = '${escaped}']`;
    case 'domain-name':
      return `[domain-name:value = '${escaped}']`;
    case 'url':
      return `[url:value = '${escaped}']`;
    case 'email-addr':
      return `[email-addr:value = '${escaped}']`;
    case 'file-hash': {
      const len = indicator.trim().length;
      const hashAlg = len === 32 ? 'MD5' : len === 40 ? 'SHA-1' : 'SHA-256';
      return `[file:hashes.'${hashAlg}' = '${escaped}']`;
    }
    case 'vulnerability':
      return `[vulnerability:name = '${escaped}']`;
    case 'threat-actor':
      return `[threat-actor:name = '${escaped}']`;
    default:
      return `[x-aosint-observable:value = '${escaped}']`;
  }
}

export function createBundleRoutes() {
  const router = new Hono<AppEnv>();

  router.post(
    '/observables/export-bundle',
    requireScope('observables:read'),
    requireScope('exports:read'),
    async (c) => {
      const tenant = c.get('tenant');
      const db = c.get('db');
      const body = await c.req.json().catch(() => ({}));

      const format = String(body.format || 'aosint').trim().toLowerCase();
      const minConfidence = Math.max(0, Math.min(100, Number(body.min_confidence ?? 0)));
      const sourceFilter = body.source ? String(body.source).trim() : undefined;
      const tagFilter = body.tag ? String(body.tag).trim() : undefined;
      const sinceFilter = body.since ? String(body.since).trim() : undefined;
      const classificationLabel = String(body.classification_label || 'ENCLAVE-INTERNAL').trim();
      const limit = Math.max(1, Math.min(5000, Number(body.limit ?? 1000)));

      const allTenantObs = await db.list<PersistedObservable>('observables', {
        tenant_id: tenant.id,
      });

      const filtered = allTenantObs
        .filter((o) => {
          if ((o.confidence ?? 0) < minConfidence) return false;
          if (
            sourceFilter &&
            o.source !== sourceFilter &&
            !(o.sources || []).includes(sourceFilter)
          ) {
            return false;
          }
          if (tagFilter && !(o.tags || []).includes(tagFilter)) return false;
          if (sinceFilter && (o.last_seen || o.first_seen || o.timestamp || '') < sinceFilter) {
            return false;
          }
          return true;
        })
        .slice(0, limit);

      const exportedObservables = filtered.map((o) => ({
        indicator: o.indicator,
        type: o.type,
        confidence: o.confidence,
        source: o.source,
        sources: o.sources,
        tags: o.tags || [],
        actor: o.actor ?? (typeof o.metadata?.actor === 'string' ? o.metadata.actor : null),
        first_seen: o.first_seen,
        last_seen: o.last_seen,
        timestamp: o.last_seen || o.first_seen || o.timestamp || new Date().toISOString(),
        metadata: o.metadata || {},
      }));

      const unsignedBundle: Omit<SignedIndicatorBundle, 'payload_sha256' | 'bundle_signature'> = {
        bundle_version: '1.0',
        bundle_id: `bndl_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`,
        exported_at: new Date().toISOString(),
        origin_tenant_id: tenant.id,
        origin_tenant_name: tenant.name,
        classification_label: classificationLabel,
        filters: {
          min_confidence: minConfidence,
          ...(sourceFilter ? { source: sourceFilter } : {}),
          ...(tagFilter ? { tag: tagFilter } : {}),
          ...(sinceFilter ? { since: sinceFilter } : {}),
        },
        observable_count: exportedObservables.length,
        observables: exportedObservables,
        signature_alg: 'HMAC-SHA256',
      };

      const canonical = canonicalPayloadForSigning(unsignedBundle);
      const payloadSha256 = await sha256Hex(canonical);
      const secret = getSigningSecret(c.env || {});
      const signature = await hmacSha256Hex(secret, payloadSha256);

      if (format === 'stix21' || format === 'stix') {
        const identityId = `identity--${crypto.randomUUID()}`;
        const markingId = `marking-definition--${crypto.randomUUID()}`;
        const nowIso = unsignedBundle.exported_at;

        const stixObjects: Array<Record<string, unknown>> = [
          {
            type: 'identity',
            spec_version: '2.1',
            id: identityId,
            created: nowIso,
            modified: nowIso,
            name: tenant.name,
            identity_class: 'organization',
          },
          {
            type: 'marking-definition',
            spec_version: '2.1',
            id: markingId,
            created: nowIso,
            name: classificationLabel,
            definition_type: 'statement',
            definition: { statement: classificationLabel },
          },
          ...exportedObservables.map((obs) => ({
            type: 'indicator',
            spec_version: '2.1',
            id: `indicator--${crypto.randomUUID()}`,
            created_by_ref: identityId,
            created: obs.first_seen || obs.timestamp || nowIso,
            modified: obs.last_seen || obs.timestamp || nowIso,
            name: `${obs.type}: ${obs.indicator}`,
            description: `Source: ${obs.source}${obs.actor ? ` | Actor: ${obs.actor}` : ''}`,
            indicator_types: ['malicious-activity'],
            pattern: toStixPattern(obs.type, obs.indicator),
            pattern_type: 'stix',
            pattern_version: '2.1',
            valid_from: obs.first_seen || obs.timestamp || nowIso,
            confidence: obs.confidence,
            labels: Array.from(new Set([...(obs.tags || []), obs.source])),
            object_marking_refs: [markingId],
          })),
        ];

        return c.json(
          {
            type: 'bundle',
            id: `bundle--${crypto.randomUUID()}`,
            spec_version: '2.1',
            objects: stixObjects,
            x_aosint_provenance: {
              bundle_id: unsignedBundle.bundle_id,
              origin_tenant_id: tenant.id,
              classification_label: classificationLabel,
              observable_count: exportedObservables.length,
              payload_sha256: payloadSha256,
              signature_alg: 'HMAC-SHA256',
              bundle_signature: signature,
            },
          },
          200
        );
      }

      const signedBundle: SignedIndicatorBundle = {
        ...unsignedBundle,
        payload_sha256: payloadSha256,
        bundle_signature: signature,
      };

      return c.json(signedBundle, 200);
    }
  );

  router.post(
    '/observables/import-bundle',
    requireScope('observables:write'),
    async (c) => {
      const tenant = c.get('tenant');
      const db = c.get('db') as DataRepositoryClient;
      const body = await c.req.json().catch(() => null);

      if (!body || typeof body !== 'object' || !Array.isArray(body.observables)) {
        return c.json(
          {
            error: 'VALIDATION_ERROR',
            message: 'Request body must be a signed AOSINT indicator bundle object.',
          },
          400
        );
      }

      const bundle = body as SignedIndicatorBundle;
      const allowUnsigned = Boolean((body as { allow_unsigned?: boolean }).allow_unsigned);

      const canonical = canonicalPayloadForSigning({
        bundle_version: bundle.bundle_version || '1.0',
        bundle_id: String(bundle.bundle_id || ''),
        exported_at: String(bundle.exported_at || ''),
        origin_tenant_id: String(bundle.origin_tenant_id || ''),
        origin_tenant_name: String(bundle.origin_tenant_name || ''),
        classification_label: String(bundle.classification_label || 'ENCLAVE-INTERNAL'),
        filters: bundle.filters || { min_confidence: 0 },
        observable_count: Number(bundle.observable_count ?? bundle.observables.length),
        observables: bundle.observables,
        signature_alg: 'HMAC-SHA256',
      });

      const computedSha256 = await sha256Hex(canonical);
      if (
        bundle.payload_sha256 &&
        !timingSafeEqualHex(computedSha256, String(bundle.payload_sha256))
      ) {
        return c.json(
          {
            error: 'INTEGRITY_ERROR',
            message:
              'Bundle payload_sha256 mismatch; bundle file may be corrupted or altered in transit.',
          },
          422
        );
      }

      const secret = getSigningSecret(c.env || {});
      const expectedSig = await hmacSha256Hex(secret, computedSha256);
      const providedSig = String(bundle.bundle_signature || '');
      const signatureValid =
        providedSig.length > 0 && timingSafeEqualHex(expectedSig, providedSig);

      if (!signatureValid && !allowUnsigned) {
        return c.json(
          {
            error: 'SIGNATURE_INVALID',
            message:
              'HMAC-SHA256 bundle_signature verification failed. Ensure matching AOSINT_BUNDLE_SIGNING_SECRET across enclaves.',
          },
          401
        );
      }

      const deduplicator = new ObservableDeduplicator(db);
      const normalizedInputs: NormalizedObservable[] = bundle.observables.map((item) => {
        const importMeta: Record<string, unknown> = {
          ...(item.metadata || {}),
          ...(item.actor ? { actor: item.actor } : {}),
          imported_from_bundle_id: bundle.bundle_id,
          origin_tenant_id: bundle.origin_tenant_id,
          classification_label: bundle.classification_label,
          bundle_sha256: computedSha256,
        };
        return {
          indicator: item.indicator,
          type: item.type,
          confidence: item.confidence,
          source: item.source || `bundle:${bundle.origin_tenant_id || 'external'}`,
          timestamp: item.timestamp || bundle.exported_at || new Date().toISOString(),
          tags: Array.from(
            new Set([
              ...(item.tags || []),
              'cross-domain-import',
              `bundle:${bundle.bundle_id || 'unknown'}`,
              ...(bundle.origin_tenant_id ? [`origin:${bundle.origin_tenant_id}`] : []),
            ])
          ),
          metadata: importMeta,
          raw_data: importMeta,
        };
      });

      const batchResult = await deduplicator.upsertBatch(normalizedInputs, {
        tenantId: tenant.id,
      });

      return c.json(
        {
          ok: true,
          bundle_id: bundle.bundle_id,
          origin_tenant_id: bundle.origin_tenant_id,
          signature_verified: signatureValid,
          payload_sha256: computedSha256,
          ingested: batchResult.created + batchResult.updated,
          created: batchResult.created,
          updated: batchResult.updated,
        },
        200
      );
    }
  );

  return router;
}
