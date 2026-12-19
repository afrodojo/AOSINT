import { describe, it, expect } from 'vitest';
import {
  buildIndicatorKey,
  containsProhibitedCredentialKeys,
  defangDeep,
  defangDomainOrUrl,
  defangUrl,
  scrubCredentials,
} from '../utils/opsec';

describe('OPSEC Utilities — URL Defanging (Rule 4)', () => {
  it('defangs http, https, ftp, and .onion URLs cleanly', () => {
    expect(defangUrl('http://example.onion/leak/acme')).toBe('hxxp://example[.]onion/leak/acme');
    expect(defangUrl('https://sub.malicious.example.com:8443/c2?id=1')).toBe(
      'hxxps://sub[.]malicious[.]example[.]com:8443/c2?id=1'
    );
    expect(defangUrl('ftp://files.evil.org/dump.zip')).toBe('fxp://files[.]evil[.]org/dump.zip');
  });

  it('defangs bare .onion domains embedded in text', () => {
    const text = 'Leak mirror live at lockbit7z2jwcskx.onion and http://mirror.onion/post';
    expect(defangUrl(text)).toBe(
      'Leak mirror live at lockbit7z2jwcskx[.]onion and hxxp://mirror[.]onion/post'
    );
  });

  it('is strictly idempotent (never double-brackets dots)', () => {
    const once = defangUrl('http://example.onion/leak');
    const twice = defangUrl(once);
    expect(once).toBe('hxxp://example[.]onion/leak');
    expect(twice).toBe(once);
  });

  it('defangs nested objects and URL-keyed bare domains without corrupting ISO timestamps', () => {
    const input = {
      leak_url: 'http://blackcat.onion/victims/1',
      website: 'victim-corp.com',
      timestamp: '2026-12-15T12:00:00.000Z',
      nested: {
        notes: 'Check https://cdn.bad-actor.net/exfil',
      },
    };

    const output = defangDeep(input);
    expect(output.leak_url).toBe('hxxp://blackcat[.]onion/victims/1');
    expect(output.website).toBe('victim-corp[.]com');
    expect(output.timestamp).toBe('2026-12-15T12:00:00.000Z');
    expect(output.nested.notes).toBe('Check hxxps://cdn[.]bad-actor[.]net/exfil');
  });

  it('produces identical canonical dedup keys for live and already-defanged URLs', () => {
    const k1 = buildIndicatorKey('tenant-1', 'url', 'HTTP://Example.Onion/dump');
    const k2 = buildIndicatorKey('tenant-1', 'url', 'hxxp://example[.]onion/dump');
    expect(k1).toBe(k2);
    expect(defangDomainOrUrl('example.onion')).toBe('example[.]onion');
  });
});

describe('OPSEC Utilities — Zero Plaintext Credential Storage (Rule 3)', () => {
  it('strips plaintext passwords and password hashes at all nesting depths', () => {
    const dirty = {
      email: 'alice@corp.example',
      password: 'SuperSecretPassword123!',
      hashed_password: '$2b$10$abcdefghijklmnopqrstuv',
      has_password_exposed: true,
      has_hash_exposed: true,
      data_classes: ['Email addresses', 'Passwords'],
      nested: {
        cleartext: 'hunter2',
        ntlm_hash: 'aad3b435b51404eeaad3b435b51404ee',
        breach_name: 'CorpBreach2025',
      },
    };

    expect(containsProhibitedCredentialKeys(dirty)).toBe(true);

    const cleaned = scrubCredentials(dirty);
    expect(containsProhibitedCredentialKeys(cleaned)).toBe(false);
    expect(cleaned).not.toHaveProperty('password');
    expect(cleaned).not.toHaveProperty('hashed_password');
    expect(cleaned.nested).not.toHaveProperty('cleartext');
    expect(cleaned.nested).not.toHaveProperty('ntlm_hash');

    // Safe metadata flags and data classes must survive intact
    expect(cleaned.has_password_exposed).toBe(true);
    expect(cleaned.has_hash_exposed).toBe(true);
    expect(cleaned.data_classes).toEqual(['Email addresses', 'Passwords']);
    expect(cleaned.nested.breach_name).toBe('CorpBreach2025');
  });
});
