/**
 * @aosint/adapters — Re-exports canonical OSINT adapters and AdapterRegistry from root src/.
 */
export {
  BaseOSINTAdapter,
  type AdapterConfig,
  type FeedPollOptions,
  type CreateObservableInput,
} from '../../../src/baseAdapter';
export { ShodanAdapter } from '../../../src/shodanAdapter';
export { HIBPAdapter } from '../../../src/hibpAdapter';
export {
  RansomwareLeakAdapter,
  type RansomwatchPost,
} from '../../../src/adapters/ransomwareLeakAdapter';
export {
  CredentialBreachAdapter,
  type CredentialBreachAdapterConfig,
  type HibpBreachPayload,
  type DeHashedEntryPayload,
} from '../../../src/adapters/credentialBreachAdapter';
export {
  ThreatFeedAdapter,
  type ThreatFeedItem,
} from '../../../src/adapters/threatFeedAdapter';
export {
  GodsEyeViewAdapter,
  type GodsEyeViewEvent,
} from '../../../src/adapters/godsEyeViewAdapter';
export {
  AdapterRegistry,
  type DefaultAdapterEnvKeys,
} from '../../../src/index';
