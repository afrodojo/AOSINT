import { TargetType } from './types/target';
import { NormalizedObservable, ObservableType } from './types/observable';
import { validateNormalizedObservable } from './schemas/observable';
import { canonicalizeIndicator, defangDeep, scrubCredentials } from './utils/opsec';

export interface AdapterConfig {
  apiKey?: string;
  apiEmail?: string;
  baseUrl?: string;
  feedUrl?: string;
  timeoutMs?: number;
  headers?: Record<string, string>;
}

export interface FeedPollOptions {
  limit?: number;
  since?: string;
}

export interface CreateObservableInput {
  indicator: string;
  type: ObservableType;
  confidence: number;
  tags?: string[];
  metadata?: Record<string, unknown>;
  raw_data?: Record<string, unknown>;
  timestamp?: string;
  source?: string;
}

export abstract class BaseOSINTAdapter {
  abstract readonly name: string;
  abstract readonly supportedTypes: TargetType[];
  protected apiKey?: string;
  protected apiEmail?: string;
  protected baseUrl?: string;
  protected feedUrl?: string;
  protected timeoutMs: number;
  protected customHeaders: Record<string, string>;

  constructor(config: AdapterConfig = {}) {
    this.apiKey = config.apiKey;
    this.apiEmail = config.apiEmail;
    this.baseUrl = config.baseUrl;
    this.feedUrl = config.feedUrl;
    this.timeoutMs = config.timeoutMs || 15000;
    this.customHeaders = config.headers || {};
  }

  /**
   * Target-driven OSINT collection execution.
   */
  abstract run(target: string, targetType: TargetType): Promise<NormalizedObservable[]>;

  /**
   * Optional continuous feed polling mode (e.g., ransomware leak site aggregators).
   */
  pollFeed?(_options?: FeedPollOptions): Promise<NormalizedObservable[]>;

  /**
   * Produces a strictly validated, OPSEC-hardened NormalizedObservable:
   * 1. Canonicalizes & defangs indicator (.onion / malicious URLs).
   * 2. Strips any prohibited plaintext/hashed credentials from metadata & raw_data.
   * 3. Recursively defangs URLs/.onion links across metadata & raw_data.
   * 4. Validates against the unified STIX-inspired Zod schema.
   */
  protected createObservable(input: CreateObservableInput): NormalizedObservable {
    const safeIndicator = canonicalizeIndicator(input.indicator, input.type);
    const scrubbedMetadata = defangDeep(scrubCredentials(input.metadata ?? {}));
    const scrubbedRawData = defangDeep(scrubCredentials(input.raw_data ?? {}));

    return validateNormalizedObservable({
      indicator: safeIndicator,
      type: input.type,
      source: input.source ?? this.name,
      confidence: input.confidence,
      tags: input.tags ?? [],
      metadata: scrubbedMetadata,
      raw_data: scrubbedRawData,
      timestamp: input.timestamp ?? new Date().toISOString(),
    });
  }

  /**
   * Safe fetch wrapper with AbortController timeout.
   */
  protected async fetchWithTimeout(url: string, options: RequestInit = {}): Promise<Response> {
    const controller = new AbortController();
    const id = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await fetch(url, {
        ...options,
        headers: {
          ...this.customHeaders,
          ...(options.headers || {}),
        },
        signal: controller.signal,
      });
      return response;
    } finally {
      clearTimeout(id);
    }
  }
}
