import { StoredObservableRecord } from '../types/observable';
import { defangDeep, scrubCredentials } from '../utils/opsec';
import { randomUUID } from '../utils/webCrypto';

export interface StixObject {
  type: string;
  spec_version: '2.1';
  id: string;
  created: string;
  modified?: string;
  [key: string]: unknown;
}

export interface StixBundle {
  type: 'bundle';
  id: string;
  objects: StixObject[];
}

function escapeStixValue(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

function buildStixPattern(obs: StoredObservableRecord): string {
  const val = escapeStixValue(obs.indicator);
  switch (obs.type) {
    case 'ipv4-addr':
      return `[ipv4-addr:value = '${val}']`;
    case 'domain-name':
      return `[domain-name:value = '${val}']`;
    case 'url':
    case 'ransomware-leak':
      return `[url:value = '${val}']`;
    case 'email-addr':
    case 'credential-breach':
      return `[email-addr:value = '${val}']`;
    case 'file-hash':
      return `[file:hashes.'SHA-256' = '${val}']`;
    case 'vulnerability':
      return `[x-aosint-vulnerability:indicator = '${val}']`;
    case 'threat-actor':
      return `[x-aosint-threat-actor:name = '${val}']`;
    default:
      return `[x-aosint-observable:value = '${val}']`;
  }
}

/**
 * Converts normalized, OPSEC-scrubbed AOSINT observables into a spec-compliant STIX 2.1 Bundle.
 * Enforces Rule 3 (zero plaintext credentials) and Rule 4 (URL defanging).
 */
export function buildStix21Bundle(
  observables: StoredObservableRecord[],
  options: { producerName?: string; tenantId?: string } = {}
): StixBundle {
  const now = new Date().toISOString();
  const identityId = `identity--${randomUUID()}`;
  const objects: StixObject[] = [
    {
      type: 'identity',
      spec_version: '2.1',
      id: identityId,
      created: now,
      modified: now,
      name: options.producerName || 'AOSINT Threat Intelligence Platform',
      identity_class: 'system',
    },
  ];

  const actorIds = new Map<string, string>();

  for (const rawObs of observables) {
    const obs = defangDeep(scrubCredentials(rawObs));
    const indicatorId = `indicator--${randomUUID()}`;
    const created = obs.first_seen || obs.timestamp || now;
    const modified = obs.last_seen || obs.timestamp || now;

    const indicatorSdo: StixObject = {
      type: 'indicator',
      spec_version: '2.1',
      id: indicatorId,
      created_by_ref: identityId,
      created,
      modified,
      name: `${obs.type}: ${obs.indicator}`,
      description: `Observed by ${(obs.sources || [obs.source]).join(', ')} (${obs.sighting_count || 1} sightings).`,
      indicator_types: obs.tags.length > 0 ? obs.tags : [obs.type],
      pattern: buildStixPattern(obs),
      pattern_type: 'stix',
      valid_from: created,
      confidence: obs.confidence,
      labels: obs.tags,
      x_aosint_observable_id: obs.id,
      x_aosint_source: obs.source,
      x_aosint_sources: obs.sources || [obs.source],
      x_aosint_sighting_count: obs.sighting_count || 1,
      x_aosint_metadata: obs.metadata,
    };

    objects.push(indicatorSdo);

    const actorName = (obs.actor || (typeof obs.metadata?.actor === 'string' ? obs.metadata.actor : '')).trim();
    if (actorName) {
      const actorKey = actorName.toLowerCase();
      let actorId = actorIds.get(actorKey);
      if (!actorId) {
        actorId = `threat-actor--${randomUUID()}`;
        actorIds.set(actorKey, actorId);
        objects.push({
          type: 'threat-actor',
          spec_version: '2.1',
          id: actorId,
          created_by_ref: identityId,
          created,
          modified,
          name: actorName,
          threat_actor_types: obs.type === 'ransomware-leak' ? ['crime-syndicate'] : ['unknown'],
          labels: ['aosint-attributed'],
        });
      }

      objects.push({
        type: 'relationship',
        spec_version: '2.1',
        id: `relationship--${randomUUID()}`,
        created_by_ref: identityId,
        created,
        modified,
        relationship_type: 'attributed-to',
        source_ref: indicatorId,
        target_ref: actorId,
        confidence: obs.confidence,
      });
    }
  }

  return {
    type: 'bundle',
    id: `bundle--${randomUUID()}`,
    objects,
  };
}
