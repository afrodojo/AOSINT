import { describe, it, expect, beforeEach } from 'vitest';
import { InMemoryRepositoryClient } from '../storage/supabaseClient';
import { ObservableDeduplicator } from '../ingestion/deduplicator';
import { NormalizedObservable } from '../types/observable';
import { containsProhibitedCredentialKeys } from '../utils/opsec';

describe('ObservableDeduplicator (Supabase osint_observables)', () => {
  let client: InMemoryRepositoryClient;
  let deduplicator: ObservableDeduplicator;

  beforeEach(() => {
    client = new InMemoryRepositoryClient();
    deduplicator = new ObservableDeduplicator(client);
  });

  it('creates a new record on first sighting and increments confidence & sightings on duplicate instead of creating duplicate rows', async () => {
    const firstSighting: NormalizedObservable = {
      indicator: 'http://lockbit7z2jwcskx.onion/post/acme',
      type: 'ransomware-leak',
      source: 'ransomwatch',
      confidence: 75,
      tags: ['ransomware', 'lockbit3'],
      metadata: { actor: 'lockbit3', victim_name: 'Acme Corp' },
      raw_data: { post_url: 'http://lockbit7z2jwcskx.onion/post/acme' },
      timestamp: '2026-12-14T10:00:00.000Z',
    };

    // 1. Initial insert
    const r1 = await deduplicator.upsert(firstSighting, { tenantId: 'tenant-acme' });
    expect(r1.action).toBe('created');
    expect(r1.record.sighting_count).toBe(1);
    expect(r1.record.confidence).toBe(75);
    expect(r1.record.indicator).toBe('hxxp://lockbit7z2jwcskx[.]onion/post/acme');
    expect(r1.events).toEqual(['observable.created']);

    // 2. Duplicate sighting from SAME source (already-defanged + uppercase URL variant)
    const r2 = await deduplicator.upsert(
      {
        ...firstSighting,
        indicator: 'HXXP://LOCKBIT7Z2JWCSKX[.]ONION/post/acme',
        timestamp: '2026-12-14T12:00:00.000Z',
      },
      { tenantId: 'tenant-acme' }
    );
    expect(r2.action).toBe('updated');
    expect(r2.record.id).toBe(r1.record.id);
    expect(r2.record.sighting_count).toBe(2);
    expect(r2.record.confidence).toBe(78); // +3 same source
    expect(r2.confidenceDelta).toBe(3);
    expect(r2.events).toEqual(['observable.confidence_increased']);

    // 3. Corroborating sighting from a DIFFERENT source
    const r3 = await deduplicator.upsert(
      {
        ...firstSighting,
        source: 'ransomware-live',
        tags: ['ransomware', 'verified-leak'],
        timestamp: '2026-12-14T15:00:00.000Z',
      },
      { tenantId: 'tenant-acme' }
    );
    expect(r3.action).toBe('updated');
    expect(r3.record.id).toBe(r1.record.id);
    expect(r3.record.sighting_count).toBe(3);
    expect(r3.record.confidence).toBe(88); // +10 new distinct source
    expect(r3.record.sources).toEqual(['ransomwatch', 'ransomware-live']);
    expect(r3.record.tags).toEqual(
      expect.arrayContaining(['ransomware', 'lockbit3', 'verified-leak'])
    );
    expect(r3.events).toEqual(['observable.confidence_increased', 'observable.high_confidence']);

    // Verify strictly 1 row exists in Supabase `osint_observables`
    const allRows = await client.list('osint_observables');
    expect(allRows).toHaveLength(1);
  });

  it('isolates indicators across tenants and supports multi-facet querying', async () => {
    const obsA: NormalizedObservable = {
      indicator: '198.51.100.42',
      type: 'ipv4-addr',
      source: 'shodan',
      confidence: 92,
      tags: ['c2', 'cobalt-strike'],
      metadata: { actor: 'apt29' },
      raw_data: {},
      timestamp: '2026-12-15T08:00:00.000Z',
    };

    const obsB: NormalizedObservable = {
      indicator: 'user@company.com#breach2025',
      type: 'credential-breach',
      source: 'haveibeenpwned',
      confidence: 85,
      tags: ['credential-theft', 'verified-breach'],
      metadata: { breach_name: 'Breach2025', password: 'SHOULD_BE_SCRUBBED' },
      raw_data: { hashed_password: 'ALSO_SCRUBBED' },
      timestamp: '2026-12-15T09:00:00.000Z',
    };

    await deduplicator.upsert(obsA, { tenantId: 'tenant-1' });
    const storedB = await deduplicator.upsert(obsB, { tenantId: 'tenant-2' });

    // Defense-in-depth scrubbing verified at persistence boundary
    expect(containsProhibitedCredentialKeys(storedB.record)).toBe(false);
    expect(JSON.stringify(storedB.record)).not.toContain('SHOULD_BE_SCRUBBED');
    expect(JSON.stringify(storedB.record)).not.toContain('ALSO_SCRUBBED');

    // Tenant 1 query only sees tenant-1 records
    const t1Results = await deduplicator.query({
      tenantId: 'tenant-1',
      includeGlobal: false,
      actor: 'apt29',
      minConfidence: 90,
    });
    expect(t1Results.total).toBe(1);
    expect(t1Results.items[0].indicator).toBe('198.51.100.42');

    const t1CrossCheck = await deduplicator.query({
      tenantId: 'tenant-1',
      includeGlobal: false,
      type: 'credential-breach',
    });
    expect(t1CrossCheck.total).toBe(0);
  });
});
