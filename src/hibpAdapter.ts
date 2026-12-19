import { AdapterConfig } from './baseAdapter';
import { CredentialBreachAdapter } from './adapters/credentialBreachAdapter';

/**
 * Backward-compatible HIBPAdapter backed by the OPSEC-hardened CredentialBreachAdapter.
 * Outputs unified STIX-inspired NormalizedObservable records with zero plaintext credentials.
 */
export class HIBPAdapter extends CredentialBreachAdapter {
  constructor(config: AdapterConfig) {
    super({ ...config, provider: 'hibp' });
    if (!this.apiKey) {
      throw new Error('[HIBPAdapter] An hibp-api-key is required.');
    }
  }
}
