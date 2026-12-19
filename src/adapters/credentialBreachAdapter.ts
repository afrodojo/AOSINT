import { BaseOSINTAdapter, AdapterConfig } from '../baseAdapter';
import { NormalizedObservable } from '../types/observable';
import { TargetType } from '../types/target';
import { encodeBase64Utf8 } from '../utils/webCrypto';

export interface HibpBreachPayload {
  Name?: string;
  Title?: string;
  Domain?: string;
  BreachDate?: string;
  AddedDate?: string;
  ModifiedDate?: string;
  PwnCount?: number;
  Description?: string;
  DataClasses?: string[];
  IsVerified?: boolean;
  IsFabricated?: boolean;
  IsSensitive?: boolean;
  IsRetired?: boolean;
  IsSpamList?: boolean;
  IsMalware?: boolean;
  [key: string]: unknown;
}

export interface DeHashedEntryPayload {
  id?: string;
  email?: string;
  username?: string;
  password?: string; // NEVER stored — only converted to boolean flag
  hashed_password?: string; // NEVER stored — only converted to boolean flag
  name?: string;
  vin?: string;
  address?: string;
  phone?: string;
  ip_address?: string;
  database_name?: string;
  obtained_from?: string;
  verified?: boolean;
  [key: string]: unknown;
}

export interface CredentialBreachAdapterConfig extends AdapterConfig {
  provider?: 'hibp' | 'dehashed';
}

/**
 * Modular adapter for credential breach metadata (HIBP v3 & DeHashed-style feeds).
 * Strictly enforces Rule 3 (Zero Plaintext Credential Storage):
 * Only breach metadata, data classes, and verification flags are stored — raw passwords
 * and password hashes are discarded before normalization and scrubbed again as defense-in-depth.
 */
export class CredentialBreachAdapter extends BaseOSINTAdapter {
  readonly name: string;
  readonly supportedTypes: TargetType[] = ['EMAIL', 'DOMAIN', 'USER'];
  private readonly provider: 'hibp' | 'dehashed';

  constructor(config: CredentialBreachAdapterConfig = {}) {
    super(config);
    this.provider = config.provider ?? 'hibp';
    this.name = this.provider === 'dehashed' ? 'dehashed' : 'haveibeenpwned';
    this.baseUrl =
      config.baseUrl ||
      (this.provider === 'dehashed'
        ? 'https://api.dehashed.com'
        : 'https://haveibeenpwned.com/api/v3');
  }

  async run(target: string, targetType: TargetType): Promise<NormalizedObservable[]> {
    if (!this.supportedTypes.includes(targetType)) {
      throw new Error(`[CredentialBreachAdapter] Unsupported target type: ${targetType}`);
    }

    if (!this.apiKey) {
      throw new Error(`[CredentialBreachAdapter:${this.provider}] API key is required for live queries.`);
    }

    if (this.provider === 'dehashed') {
      return this.queryDeHashed(target, targetType);
    }

    if (targetType === 'EMAIL') {
      return this.queryHibpEmail(target);
    }
    if (targetType === 'DOMAIN') {
      return this.queryHibpDomain(target);
    }
    return [];
  }

  /**
   * Normalizes HIBP breach records into unified STIX-inspired observables.
   * Zero plaintext credentials are stored.
   */
  normalizeHibpBreaches(target: string, breaches: HibpBreachPayload[]): NormalizedObservable[] {
    const normalizedTarget = target.trim().toLowerCase();

    return breaches.map((breach) => {
      const breachName = String(breach.Name || breach.Title || 'unknown-breach');
      const dataClasses = Array.isArray(breach.DataClasses)
        ? breach.DataClasses.filter((dc): dc is string => typeof dc === 'string')
        : [];
      const isVerified = Boolean(breach.IsVerified);
      const isSensitive = Boolean(breach.IsSensitive);
      const isSpamList = Boolean(breach.IsSpamList);
      const isFabricated = Boolean(breach.IsFabricated);

      const lowerClasses = dataClasses.map((dc) => dc.toLowerCase());
      const hasPasswordExposed = lowerClasses.some((c) => c.includes('password'));

      const tags = [
        'credential-theft',
        'breach',
        isVerified ? 'verified-breach' : 'unverified-breach',
        ...lowerClasses.map((c) => `dataclass:${c.replace(/[^a-z0-9]+/g, '-')}`),
      ];
      if (isSensitive) tags.push('sensitive-breach');
      if (isSpamList) tags.push('spam-list');

      const timestamp = this.resolveDate(breach.AddedDate || breach.BreachDate);

      // Strict allowlist for raw_data so no unexpected sensitive fields leak in
      const safeRawData: Record<string, unknown> = {
        Name: breachName,
        Title: breach.Title ?? breachName,
        Domain: breach.Domain ?? null,
        BreachDate: breach.BreachDate ?? null,
        AddedDate: breach.AddedDate ?? null,
        PwnCount: typeof breach.PwnCount === 'number' ? breach.PwnCount : null,
        DataClasses: dataClasses,
        IsVerified: isVerified,
        IsFabricated: isFabricated,
        IsSensitive: isSensitive,
        IsSpamList: isSpamList,
        IsMalware: Boolean(breach.IsMalware),
      };

      return this.createObservable({
        indicator: `${normalizedTarget}#${breachName.toLowerCase()}`,
        type: 'credential-breach',
        source: 'haveibeenpwned',
        confidence: isVerified ? 95 : isFabricated ? 35 : 70,
        tags,
        metadata: {
          affected_target: normalizedTarget,
          breach_name: breachName,
          breach_title: breach.Title ?? breachName,
          breach_domain: breach.Domain ?? null,
          breach_date: breach.BreachDate ?? null,
          pwn_count: typeof breach.PwnCount === 'number' ? breach.PwnCount : null,
          data_classes: dataClasses,
          is_verified: isVerified,
          is_sensitive: isSensitive,
          is_spam_list: isSpamList,
          is_fabricated: isFabricated,
          has_password_exposed: hasPasswordExposed,
        },
        raw_data: safeRawData,
        timestamp,
      });
    });
  }

  /**
   * Normalizes DeHashed-style breach entries into unified STIX-inspired observables.
   * Aggregates by breach database name and strictly discards plaintext passwords,
   * password hashes, and raw secret strings — preserving ONLY metadata, data classes,
   * and verification/exposure flags.
   */
  normalizeDeHashedEntries(target: string, entries: DeHashedEntryPayload[]): NormalizedObservable[] {
    const normalizedTarget = target.trim().toLowerCase();
    const grouped = new Map<
      string,
      {
        databaseName: string;
        recordCount: number;
        dataClasses: Set<string>;
        hasPasswordExposed: boolean;
        hasHashExposed: boolean;
        isVerified: boolean;
      }
    >();

    for (const entry of entries) {
      if (!entry || typeof entry !== 'object') continue;
      const dbName = (entry.database_name || entry.obtained_from || 'unattributed-breach').trim();
      const key = dbName.toLowerCase();

      if (!grouped.has(key)) {
        grouped.set(key, {
          databaseName: dbName,
          recordCount: 0,
          dataClasses: new Set<string>(),
          hasPasswordExposed: false,
          hasHashExposed: false,
          isVerified: false,
        });
      }

      const bucket = grouped.get(key)!;
      bucket.recordCount += 1;

      if (entry.email) bucket.dataClasses.add('Email addresses');
      if (entry.username) bucket.dataClasses.add('Usernames');
      if (entry.name) bucket.dataClasses.add('Names');
      if (entry.phone) bucket.dataClasses.add('Phone numbers');
      if (entry.address) bucket.dataClasses.add('Physical addresses');
      if (entry.ip_address) bucket.dataClasses.add('IP addresses');
      if (entry.vin) bucket.dataClasses.add('Vehicle identification numbers');

      if (typeof entry.password === 'string' && entry.password.trim().length > 0) {
        bucket.hasPasswordExposed = true;
        bucket.dataClasses.add('Passwords');
      }
      if (typeof entry.hashed_password === 'string' && entry.hashed_password.trim().length > 0) {
        bucket.hasHashExposed = true;
        bucket.dataClasses.add('Password hashes');
      }
      if (entry.verified === true) {
        bucket.isVerified = true;
      }
    }

    const observables: NormalizedObservable[] = [];

    for (const bucket of grouped.values()) {
      const dataClasses = Array.from(bucket.dataClasses);
      const tags = [
        'credential-theft',
        'breach',
        'dehashed',
        bucket.isVerified ? 'verified-breach' : 'unverified-breach',
        ...dataClasses.map((dc) => `dataclass:${dc.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`),
      ];

      // Raw data explicitly excludes any password, hash, phone, or PII value
      const safeRawSummary: Record<string, unknown> = {
        database_name: bucket.databaseName,
        matched_record_count: bucket.recordCount,
        data_classes: dataClasses,
        has_password_exposed: bucket.hasPasswordExposed,
        has_hash_exposed: bucket.hasHashExposed,
        is_verified: bucket.isVerified,
        credential_values_redacted: true,
      };

      observables.push(
        this.createObservable({
          indicator: `${normalizedTarget}#${bucket.databaseName.toLowerCase().replace(/\s+/g, '-')}`,
          type: 'credential-breach',
          source: 'dehashed',
          confidence: bucket.isVerified ? 90 : 80,
          tags,
          metadata: {
            affected_target: normalizedTarget,
            breach_name: bucket.databaseName,
            matched_record_count: bucket.recordCount,
            data_classes: dataClasses,
            is_verified: bucket.isVerified,
            has_password_exposed: bucket.hasPasswordExposed,
            has_hash_exposed: bucket.hasHashExposed,
          },
          raw_data: safeRawSummary,
          timestamp: new Date().toISOString(),
        })
      );
    }

    return observables;
  }

  private async queryHibpEmail(email: string): Promise<NormalizedObservable[]> {
    const url = `${this.baseUrl}/breachedaccount/${encodeURIComponent(email)}?truncateResponse=false`;
    const response = await this.fetchWithTimeout(url, {
      headers: {
        'hibp-api-key': this.apiKey!,
        'user-agent': 'AOSINT-Assessment-Platform',
      },
    });

    if (response.status === 404) return [];
    if (response.status === 429) {
      throw new Error('[CredentialBreachAdapter:hibp] Rate limit exceeded. Backoff required.');
    }
    if (!response.ok) {
      throw new Error(`[CredentialBreachAdapter:hibp] HTTP ${response.status}: ${await response.text()}`);
    }

    const breaches = (await response.json()) as HibpBreachPayload[];
    return this.normalizeHibpBreaches(email, breaches);
  }

  private async queryHibpDomain(domain: string): Promise<NormalizedObservable[]> {
    const url = `${this.baseUrl}/breacheddomain/${encodeURIComponent(domain)}`;
    const response = await this.fetchWithTimeout(url, {
      headers: {
        'hibp-api-key': this.apiKey!,
        'user-agent': 'AOSINT-Assessment-Platform',
      },
    });

    if (response.status === 404) return [];
    if (!response.ok) {
      throw new Error(`[CredentialBreachAdapter:hibp] HTTP ${response.status}: ${await response.text()}`);
    }

    const domainBreaches = (await response.json()) as Record<string, string[]>;
    const uniqueBreachNames = Array.from(
      new Set(Object.values(domainBreaches).flat().filter((b) => typeof b === 'string'))
    );
    const affectedAliasCount = Object.keys(domainBreaches).length;

    return [
      this.createObservable({
        indicator: domain.trim().toLowerCase(),
        type: 'credential-breach',
        source: 'haveibeenpwned',
        confidence: 95,
        tags: ['credential-theft', 'breach', 'domain-exposure', 'verified-breach'],
        metadata: {
          affected_target: domain.trim().toLowerCase(),
          affected_account_count: affectedAliasCount,
          breach_names: uniqueBreachNames,
          data_classes: ['Email addresses'],
          is_verified: true,
        },
        raw_data: {
          domain: domain.trim().toLowerCase(),
          affected_account_count: affectedAliasCount,
          breach_names: uniqueBreachNames,
        },
      }),
    ];
  }

  private async queryDeHashed(target: string, targetType: TargetType): Promise<NormalizedObservable[]> {
    const fieldMap: Record<string, string> = {
      EMAIL: 'email',
      DOMAIN: 'domain',
      USER: 'username',
    };
    const queryField = fieldMap[targetType] || 'email';
    const url = `${this.baseUrl}/search?query=${encodeURIComponent(`${queryField}:${target}`)}`;

    const authHeader = this.apiEmail
      ? `Basic ${encodeBase64Utf8(`${this.apiEmail}:${this.apiKey}`)}`
      : `Bearer ${this.apiKey}`;

    const response = await this.fetchWithTimeout(url, {
      headers: {
        Authorization: authHeader,
        Accept: 'application/json',
        'user-agent': 'AOSINT-Assessment-Platform',
      },
    });

    if (response.status === 404) return [];
    if (response.status === 429) {
      throw new Error('[CredentialBreachAdapter:dehashed] Rate limit exceeded.');
    }
    if (!response.ok) {
      throw new Error(
        `[CredentialBreachAdapter:dehashed] HTTP ${response.status}: ${await response.text()}`
      );
    }

    const payload = (await response.json()) as { entries?: DeHashedEntryPayload[] | null };
    return this.normalizeDeHashedEntries(target, payload.entries ?? []);
  }

  private resolveDate(dateValue?: string): string {
    if (dateValue && !Number.isNaN(Date.parse(dateValue))) {
      return new Date(dateValue).toISOString();
    }
    return new Date().toISOString();
  }
}
