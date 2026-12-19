import { describe, it, expect } from 'vitest';
import { RansomwareLeakAdapter, RansomwatchPost } from '../adapters/ransomwareLeakAdapter';
import {
  CredentialBreachAdapter,
  DeHashedEntryPayload,
  HibpBreachPayload,
} from '../adapters/credentialBreachAdapter';
import { AdapterRegistry } from '../index';
import { containsProhibitedCredentialKeys } from '../utils/opsec';

describe('RansomwareLeakAdapter (Ransomwatch format)', () => {
  it('normalizes Ransomwatch JSON posts to unified STIX-inspired schema with defanged .onion URLs', () => {
    const adapter = new RansomwareLeakAdapter();
    const fixture: RansomwatchPost[] = [
      {
        post_title: 'Acme Manufacturing Corp',
        group_name: 'lockbit3',
        discovered: '2026-12-10 14:22:00.000000',
        published: '2026-12-10 14:00:00.000000',
        description: 'Files available at http://lockbit7z2jwcskx.onion/post/acme-123',
        website: 'acmemfg.com',
        post_url: 'http://lockbit7z2jwcskx.onion/post/acme-123',
        country: 'US',
        activity: 'Manufacturing',
      },
    ];

    const results = adapter.normalizePosts(fixture);
    expect(results).toHaveLength(1);

    const obs = results[0];
    expect(obs.type).toBe('ransomware-leak');
    expect(obs.source).toBe('ransomwatch');
    expect(obs.indicator).toBe('hxxp://lockbit7z2jwcskx[.]onion/post/acme-123');
    expect(obs.confidence).toBe(95);
    expect(obs.tags).toEqual(
      expect.arrayContaining([
        'ransomware',
        'extortion',
        'leak-site',
        'lockbit3',
        'sector:manufacturing',
        'country:us',
      ])
    );
    expect(obs.metadata.actor).toBe('lockbit3');
    expect(obs.metadata.victim_name).toBe('Acme Manufacturing Corp');
    expect(obs.metadata.victim_website).toBe('acmemfg[.]com');
    expect(obs.metadata.leak_url).toBe('hxxp://lockbit7z2jwcskx[.]onion/post/acme-123');

    // Ensure zero active .onion or http:// URLs remain anywhere in serialized output
    const serialized = JSON.stringify(obs);
    expect(serialized).not.toContain('http://');
    expect(serialized).not.toContain('.onion');
    expect(serialized).toContain('[.]onion');
  });
});

describe('CredentialBreachAdapter (HIBP & DeHashed metadata — Zero Plaintext Rule)', () => {
  it('normalizes HIBP breaches into unified schema with metadata, data classes, and verification flags', () => {
    const adapter = new CredentialBreachAdapter({ provider: 'hibp' });
    const fixture: HibpBreachPayload[] = [
      {
        Name: 'ExampleCorp2025',
        Title: 'Example Corp',
        Domain: 'examplecorp.com',
        BreachDate: '2025-11-01',
        AddedDate: '2025-11-15T10:00:00Z',
        PwnCount: 450000,
        DataClasses: ['Email addresses', 'Passwords', 'Usernames'],
        IsVerified: true,
        IsSensitive: false,
        IsSpamList: false,
      },
    ];

    const results = adapter.normalizeHibpBreaches('jdoe@examplecorp.com', fixture);
    expect(results).toHaveLength(1);
    const obs = results[0];

    expect(obs.type).toBe('credential-breach');
    expect(obs.source).toBe('haveibeenpwned');
    expect(obs.indicator).toBe('jdoe@examplecorp.com#examplecorp2025');
    expect(obs.confidence).toBe(95);
    expect(obs.tags).toContain('credential-theft');
    expect(obs.tags).toContain('verified-breach');
    expect(obs.metadata.is_verified).toBe(true);
    expect(obs.metadata.has_password_exposed).toBe(true);
    expect(obs.metadata.data_classes).toEqual(['Email addresses', 'Passwords', 'Usernames']);
    expect(containsProhibitedCredentialKeys(obs)).toBe(false);
  });

  it('normalizes DeHashed entries while strictly stripping plaintext passwords and password hashes', () => {
    const adapter = new CredentialBreachAdapter({ provider: 'dehashed' });
    const secretPlaintext = 'MyUltraSecretLeakedPass!99';
    const secretHash = '$2a$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW';

    const fixture: DeHashedEntryPayload[] = [
      {
        id: 'dh-1',
        email: 'admin@victim.io',
        username: 'admin_v',
        password: secretPlaintext,
        hashed_password: secretHash,
        ip_address: '203.0.113.10',
        database_name: 'MegaCombo2026',
        verified: true,
      },
      {
        id: 'dh-2',
        email: 'admin@victim.io',
        password: 'AnotherRawPassword!',
        database_name: 'MegaCombo2026',
        verified: true,
      },
    ];

    const results = adapter.normalizeDeHashedEntries('admin@victim.io', fixture);
    expect(results).toHaveLength(1);

    const obs = results[0];
    expect(obs.type).toBe('credential-breach');
    expect(obs.source).toBe('dehashed');
    expect(obs.metadata.breach_name).toBe('MegaCombo2026');
    expect(obs.metadata.matched_record_count).toBe(2);
    expect(obs.metadata.has_password_exposed).toBe(true);
    expect(obs.metadata.has_hash_exposed).toBe(true);
    expect(obs.metadata.is_verified).toBe(true);
    expect(obs.metadata.data_classes).toEqual(
      expect.arrayContaining(['Email addresses', 'Usernames', 'Passwords', 'Password hashes', 'IP addresses'])
    );

    // Critical OPSEC invariant: raw password and hash MUST NOT appear anywhere in observable
    const serialized = JSON.stringify(obs);
    expect(serialized).not.toContain(secretPlaintext);
    expect(serialized).not.toContain('AnotherRawPassword!');
    expect(serialized).not.toContain(secretHash);
    expect(containsProhibitedCredentialKeys(obs)).toBe(false);
  });
});

describe('AdapterRegistry', () => {
  it('registers ransomwatch by default and ignores placeholder API keys', () => {
    const registry = AdapterRegistry.createWithDefaults({
      shodanApiKey: 'your_shodan_api_key_here',
      hibpApiKey: 'your_hibp_api_key_here',
    });

    expect(registry.getRegisteredNames()).toEqual(['ransomwatch']);
    expect(registry.getFeedAdapters().map((a) => a.name)).toEqual(['ransomwatch']);
  });
});
