export * from './types';
export * from './errors';
export * from './schemas/observable';
export * from './utils/opsec';
export * from './utils/webCrypto';
export * from './baseAdapter';
export * from './shodanAdapter';
export * from './hibpAdapter';
export * from './adapters/ransomwareLeakAdapter';
export * from './adapters/credentialBreachAdapter';
export * from './storage/supabaseClient';
export * from './ingestion/deduplicator';
export * from './exporters/stix21Exporter';
export * from './reporting/threatBriefGenerator';
export * from './webhooks/dispatcher';

import { BaseOSINTAdapter } from './baseAdapter';
import { ShodanAdapter } from './shodanAdapter';
import { HIBPAdapter } from './hibpAdapter';
import { RansomwareLeakAdapter } from './adapters/ransomwareLeakAdapter';
import { CredentialBreachAdapter } from './adapters/credentialBreachAdapter';
import { TargetType } from './types/target';

export interface DefaultAdapterEnvKeys {
  shodanApiKey?: string;
  hibpApiKey?: string;
  dehashedApiKey?: string;
  dehashedEmail?: string;
  ransomwatchFeedUrl?: string;
  enableRansomwatch?: boolean;
}

/**
 * Adapter Registry Factory for dynamic worker execution and feed polling.
 */
export class AdapterRegistry {
  private adapters: Map<string, BaseOSINTAdapter> = new Map();

  register(adapter: BaseOSINTAdapter): this {
    this.adapters.set(adapter.name, adapter);
    return this;
  }

  get(name: string): BaseOSINTAdapter | undefined {
    return this.adapters.get(name);
  }

  getAdaptersForType(type: TargetType): BaseOSINTAdapter[] {
    return Array.from(this.adapters.values()).filter((adapter) =>
      adapter.supportedTypes.includes(type)
    );
  }

  getFeedAdapters(): BaseOSINTAdapter[] {
    return Array.from(this.adapters.values()).filter(
      (adapter) => typeof adapter.pollFeed === 'function'
    );
  }

  getRegisteredNames(): string[] {
    return Array.from(this.adapters.keys());
  }

  static createWithDefaults(envKeys: DefaultAdapterEnvKeys = {}): AdapterRegistry {
    const registry = new AdapterRegistry();

    const isConfigured = (val?: string) => Boolean(val && !val.includes('your_'));

    if (isConfigured(envKeys.shodanApiKey)) {
      registry.register(new ShodanAdapter({ apiKey: envKeys.shodanApiKey }));
    }

    if (isConfigured(envKeys.hibpApiKey)) {
      registry.register(new HIBPAdapter({ apiKey: envKeys.hibpApiKey }));
    }

    if (isConfigured(envKeys.dehashedApiKey)) {
      registry.register(
        new CredentialBreachAdapter({
          provider: 'dehashed',
          apiKey: envKeys.dehashedApiKey,
          apiEmail: envKeys.dehashedEmail,
        })
      );
    }

    // Ransomware leak aggregator requires no API key by default
    if (envKeys.enableRansomwatch !== false) {
      registry.register(
        new RansomwareLeakAdapter({
          feedUrl: envKeys.ransomwatchFeedUrl,
        })
      );
    }

    return registry;
  }
}
