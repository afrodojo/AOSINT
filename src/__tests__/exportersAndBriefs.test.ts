import { describe, it, expect } from 'vitest';
import {
  buildStix21Bundle,
  generateThreatBrief,
  validateWebhookUrl,
  StoredObservableRecord,
  containsProhibitedCredentialKeys,
} from '../index';

const sampleObservables: StoredObservableRecord[] = [
  {
    id: 'obs-1',
    tenant_id: 'tenant-1',
    indicator_key: 'tenant-1::ransomware-leak::hxxp://lockbit7z2jwcskx[.]onion/post/acme',
    indicator: 'hxxp://lockbit7z2jwcskx[.]onion/post/acme',
    type: 'ransomware-leak',
    source: 'ransomwatch',
    sources: ['ransomwatch', 'ransomware-live'],
    confidence: 90,
    tags: ['ransomware', 'extortion', 'lockbit3'],
    actor: 'lockbit3',
    metadata: {
      actor: 'lockbit3',
      victim_name: 'Acme Corp',
      leak_url: 'hxxp://lockbit7z2jwcskx[.]onion/post/acme',
    },
    raw_data: { post_url: 'hxxp://lockbit7z2jwcskx[.]onion/post/acme' },
    sighting_count: 2,
    first_seen: '2026-12-14T10:00:00.000Z',
    last_seen: '2026-12-15T08:00:00.000Z',
    timestamp: '2026-12-15T08:00:00.000Z',
  },
  {
    id: 'obs-2',
    tenant_id: 'tenant-1',
    indicator_key: 'tenant-1::credential-breach::admin@acme.com#breach2026',
    indicator: 'admin@acme.com#breach2026',
    type: 'credential-breach',
    source: 'dehashed',
    sources: ['dehashed'],
    confidence: 88,
    tags: ['credential-theft', 'breach', 'verified-breach'],
    metadata: {
      breach_name: 'Breach2026',
      data_classes: ['Email addresses', 'Passwords'],
      has_password_exposed: true,
      is_verified: true,
    },
    raw_data: { database_name: 'Breach2026', credential_values_redacted: true },
    sighting_count: 1,
    first_seen: '2026-12-15T09:00:00.000Z',
    last_seen: '2026-12-15T09:00:00.000Z',
    timestamp: '2026-12-15T09:00:00.000Z',
  },
];

describe('STIX 2.1 Bundle Exporter', () => {
  it('builds a spec-compliant STIX 2.1 bundle with identity, indicators, threat actors, and relationships', () => {
    const bundle = buildStix21Bundle(sampleObservables, { producerName: 'AOSINT Test' });
    expect(bundle.type).toBe('bundle');
    expect(bundle.id).toMatch(/^bundle--/);

    const types = bundle.objects.map((o) => o.type);
    expect(types).toContain('identity');
    expect(types.filter((t) => t === 'indicator')).toHaveLength(2);
    expect(types.filter((t) => t === 'threat-actor')).toHaveLength(1);
    expect(types.filter((t) => t === 'relationship')).toHaveLength(1);

    const serialized = JSON.stringify(bundle);
    expect(serialized).not.toContain('http://');
    expect(serialized).not.toContain('.onion');
    expect(containsProhibitedCredentialKeys(bundle)).toBe(false);
  });
});

describe('Deterministic Executive Threat Brief Generator', () => {
  it('synthesizes risk level, actors, data classes, recommendations, and markdown', async () => {
    const brief = await generateThreatBrief({
      tenantId: 'tenant-1',
      title: 'Q4 Acme Exposure Brief',
      classification: 'TLP:AMBER',
      analystNotes: 'Escalate to CISO office.',
      observables: sampleObservables,
    });

    expect(brief.risk_level).toBe('CRITICAL');
    expect(brief.actors).toEqual(['lockbit3']);
    expect(brief.exposed_data_classes).toEqual(['Email addresses', 'Passwords']);
    expect(brief.recommendations.length).toBeGreaterThanOrEqual(2);
    expect(brief.markdown).toContain('# Q4 Acme Exposure Brief');
    expect(brief.markdown).toContain('hxxp://lockbit7z2jwcskx[.]onion/post/acme');
    expect(brief.markdown).not.toContain('http://lockbit');
  });

  it('supports optional NarrativeEnricher hook for future LLM integration', async () => {
    const brief = await generateThreatBrief(
      {
        tenantId: 'tenant-1',
        title: 'Enriched Brief',
        observables: sampleObservables,
      },
      {
        async enrich(ctx) {
          return `[AI-ENRICHED] ${ctx.deterministicSummary}`;
        },
      }
    );

    expect(brief.executive_summary.startsWith('[AI-ENRICHED]')).toBe(true);
  });
});

describe('Webhook SSRF URL Validator', () => {
  it('allows public HTTPS webhook targets and blocks private/loopback/metadata hosts', () => {
    expect(validateWebhookUrl('https://hooks.siem.example.com/aosint').hostname).toBe(
      'hooks.siem.example.com'
    );
    expect(() => validateWebhookUrl('http://hooks.siem.example.com/aosint')).toThrow();
    expect(() => validateWebhookUrl('https://127.0.0.1/hook')).toThrow();
    expect(() => validateWebhookUrl('https://169.254.169.254/latest/meta-data')).toThrow();
    expect(() => validateWebhookUrl('https://10.0.0.5/internal')).toThrow();
    expect(() => validateWebhookUrl('https://localhost:8080/hook')).toThrow();
  });
});
