import { StoredObservableRecord } from '../types/observable';
import { RiskLevel, ThreatBriefRecord, TlpClassification } from '../types/platform';
import { defangDeep, scrubCredentials } from '../utils/opsec';
import { randomUUID } from '../utils/webCrypto';

export interface ThreatBriefInput {
  tenantId: string;
  title: string;
  classification?: TlpClassification;
  analystNotes?: string;
  observables: StoredObservableRecord[];
}

/**
 * Extension hook for future LLM narrative enrichment.
 * The default implementation is 100% deterministic with zero external AI dependencies.
 */
export interface NarrativeEnricher {
  enrich(context: {
    title: string;
    classification: TlpClassification;
    riskLevel: RiskLevel;
    observables: StoredObservableRecord[];
    actors: string[];
    exposedDataClasses: string[];
    deterministicSummary: string;
  }): Promise<string>;
}

function computeRiskLevel(observables: StoredObservableRecord[]): RiskLevel {
  if (observables.length === 0) return 'LOW';
  const maxConf = Math.max(...observables.map((o) => o.confidence));
  const hasRansomware = observables.some((o) => o.type === 'ransomware-leak');
  const hasPasswordExposure = observables.some(
    (o) => o.type === 'credential-breach' && o.metadata?.has_password_exposed === true
  );

  if ((hasRansomware && maxConf >= 80) || (hasPasswordExposure && maxConf >= 90) || maxConf >= 95) {
    return 'CRITICAL';
  }
  if (hasRansomware || hasPasswordExposure || maxConf >= 80) {
    return 'HIGH';
  }
  if (maxConf >= 55) {
    return 'MEDIUM';
  }
  return 'LOW';
}

function buildRecommendations(
  observables: StoredObservableRecord[],
  actors: string[],
  exposedDataClasses: string[]
): string[] {
  const recs: string[] = [];
  const types = new Set(observables.map((o) => o.type));

  if (types.has('ransomware-leak')) {
    recs.push(
      `Initiate incident response triage for ransomware extortion activity${actors.length ? ` attributed to ${actors.join(', ')}` : ''}; verify backup immutability and isolate affected perimeter assets.`
    );
  }
  if (types.has('credential-breach')) {
    recs.push(
      `Force password resets and revoke active OAuth/SSO sessions for impacted accounts${exposedDataClasses.length ? ` (exposed classes: ${exposedDataClasses.slice(0, 5).join(', ')})` : ''}; enforce phishing-resistant MFA.`
    );
  }
  if (types.has('vulnerability')) {
    recs.push(
      'Prioritize emergency patching or virtual-patching rules for identified exposed CVEs across internet-facing hosts.'
    );
  }
  if (types.has('ipv4-addr') || types.has('domain-name') || types.has('url')) {
    recs.push(
      'Ingest the exported STIX 2.1 bundle into perimeter SIEM/EDR detection pipelines for retro-hunting and egress blocking.'
    );
  }
  if (recs.length === 0) {
    recs.push('Continue passive monitoring and correlate incoming sightings against internal telemetry.');
  }

  return recs;
}

/**
 * Deterministic Executive Threat Brief generator (edge-native, zero external dependencies).
 * Accepts an optional `NarrativeEnricher` hook for future LLM-powered narrative enrichment.
 */
export async function generateThreatBrief(
  input: ThreatBriefInput,
  enricher?: NarrativeEnricher
): Promise<ThreatBriefRecord> {
  const now = new Date().toISOString();
  const classification: TlpClassification = input.classification || 'TLP:AMBER';
  const safeObservables = input.observables.map((o) => defangDeep(scrubCredentials(o)));

  const riskLevel = computeRiskLevel(safeObservables);
  const totalCount = safeObservables.length;
  const avgConfidence =
    totalCount > 0
      ? Math.round(safeObservables.reduce((acc, o) => acc + o.confidence, 0) / totalCount)
      : 0;
  const maxConfidence = totalCount > 0 ? Math.max(...safeObservables.map((o) => o.confidence)) : 0;
  const totalSightings = safeObservables.reduce((acc, o) => acc + (o.sighting_count || 1), 0);

  const byType: Record<string, number> = {};
  const actorsSet = new Set<string>();
  const dataClassesSet = new Set<string>();
  const sourcesSet = new Set<string>();

  for (const obs of safeObservables) {
    byType[obs.type] = (byType[obs.type] || 0) + 1;
    for (const s of obs.sources || [obs.source]) sourcesSet.add(s);

    const actor = obs.actor || (typeof obs.metadata?.actor === 'string' ? obs.metadata.actor : '');
    if (actor.trim()) actorsSet.add(actor.trim());

    const dcs = obs.metadata?.data_classes;
    if (Array.isArray(dcs)) {
      for (const dc of dcs) {
        if (typeof dc === 'string' && dc.trim()) dataClassesSet.add(dc.trim());
      }
    }
  }

  const actors = Array.from(actorsSet);
  const exposedDataClasses = Array.from(dataClassesSet);
  const sources = Array.from(sourcesSet);

  const deterministicSummary = [
    `This ${classification} executive threat brief evaluates ${totalCount} deduplicated intelligence observable${totalCount === 1 ? '' : 's'} (${totalSightings} total sightings) collected across ${sources.length} source${sources.length === 1 ? '' : 's'} (${sources.join(', ') || 'none'}).`,
    `Overall assessed risk posture is ${riskLevel} (average confidence ${avgConfidence}%, peak confidence ${maxConfidence}%).`,
    actors.length > 0
      ? `Attributed threat actors include: ${actors.join(', ')}.`
      : 'No named threat actor was explicitly attributed in the selected dataset.',
    exposedDataClasses.length > 0
      ? `Observed breach metadata indicates exposure of the following data classes (zero plaintext credentials stored): ${exposedDataClasses.join(', ')}.`
      : '',
  ]
    .filter(Boolean)
    .join(' ');

  const executiveSummary = enricher
    ? await enricher.enrich({
        title: input.title,
        classification,
        riskLevel,
        observables: safeObservables,
        actors,
        exposedDataClasses,
        deterministicSummary,
      })
    : deterministicSummary;

  const recommendations = buildRecommendations(safeObservables, actors, exposedDataClasses);

  const findings = safeObservables.map((obs) => ({
    id: obs.id,
    indicator: obs.indicator,
    type: obs.type,
    confidence: obs.confidence,
    sighting_count: obs.sighting_count || 1,
    actor: obs.actor || obs.metadata?.actor || null,
    sources: obs.sources || [obs.source],
    tags: obs.tags,
    timestamp: obs.timestamp,
  }));

  const metrics = {
    total_observables: totalCount,
    total_sightings: totalSightings,
    avg_confidence: avgConfidence,
    max_confidence: maxConfidence,
    by_type: byType,
    source_count: sources.length,
  };

  const mdLines = [
    `# ${input.title}`,
    '',
    `**Classification:** \`${classification}\` | **Risk Posture:** \`${riskLevel}\` | **Generated:** ${now}`,
    '',
    '## Executive Summary',
    executiveSummary,
    '',
    '## Key Metrics',
    `- **Total Observables:** ${totalCount} (${totalSightings} total sightings)`,
    `- **Confidence:** Avg ${avgConfidence}% / Peak ${maxConfidence}%`,
    `- **Attributed Threat Actors:** ${actors.length > 0 ? actors.join(', ') : 'None'}`,
    `- **Exposed Breach Data Classes:** ${exposedDataClasses.length > 0 ? exposedDataClasses.join(', ') : 'None'}`,
    '',
    '## Defanged Intelligence Findings',
    '| Indicator (Defanged) | Type | Confidence | Sightings | Actor | Sources |',
    '| :--- | :--- | :---: | :---: | :--- | :--- |',
    ...findings.map(
      (f) =>
        `| \`${f.indicator}\` | ${f.type} | ${f.confidence}% | ${f.sighting_count} | ${f.actor || '—'} | ${(f.sources as string[]).join(', ')} |`
    ),
    '',
    '## Recommended Mitigations',
    ...recommendations.map((r, i) => `${i + 1}. ${r}`),
  ];

  if (input.analystNotes?.trim()) {
    mdLines.push('', '## Analyst Notes', input.analystNotes.trim());
  }

  return {
    id: randomUUID(),
    tenant_id: input.tenantId,
    title: input.title,
    classification,
    risk_level: riskLevel,
    observable_ids: safeObservables.map((o) => o.id),
    executive_summary: executiveSummary,
    metrics,
    actors,
    exposed_data_classes: exposedDataClasses,
    findings,
    recommendations,
    analyst_notes: input.analystNotes?.trim() || undefined,
    markdown: mdLines.join('\n'),
    created_at: now,
  };
}
