import { lookupShodanHost, type ShodanObservable } from './shodan';

export interface UnifiedObservable {
  indicator: string;
  type: 'ipv4' | 'domain' | 'email' | 'hash' | 'asn';
  category: 'infrastructure' | 'poi' | 'apt' | 'ai' | 'pqc' | 'leak';
  source: 'shodan' | 'shadowserver' | 'kali-sidecar' | 'maltego-transform' | 'ransomwatch';
  confidence: number;
  status: 'pending_analyst_verification';
  timestamp: string;
  metadata: Record<string, unknown>;
  limitations: string;
}

export { lookupShodanHost, type ShodanObservable };

/**
 * Parse a Shadowserver Foundation CSV/JSON report row into a normalized AOSINT observable.
 * Works identically in Cloudflare Workers and offline Linux enclaves.
 */
export function normalizeShadowserverRow(row: Record<string, string>): UnifiedObservable | null {
  const ip = row.ip || row.src_ip || row.dst_ip;
  if (!ip) return null;

  return {
    indicator: ip.trim(),
    type: 'ipv4',
    category: 'infrastructure',
    source: 'shadowserver',
    confidence: 90,
    status: 'pending_analyst_verification',
    timestamp: row.timestamp || new Date().toISOString(),
    metadata: {
      asn: row.asn || row.src_asn,
      geo: row.geo || row.src_geo,
      tag: row.tag || row.infection || row.type,
      port: row.port || row.dst_port,
      protocol: row.protocol,
    },
    limitations:
      'Automated Shadowserver feed telemetry. Verify ownership and remediation status before external client reporting.',
  };
}

/**
 * Convert AOSINT observables into a Maltego-ready CSV string
 * for immediate drag-and-drop or Import Table inside Maltego Desktop.
 */
export function toMaltegoCsv(observables: UnifiedObservable[]): string {
  const headers = ['EntityType', 'Value', 'Source', 'Category', 'Confidence', 'Status', 'Timestamp'];
  const typeMap: Record<UnifiedObservable['type'], string> = {
    ipv4: 'maltego.IPv4Address',
    domain: 'maltego.Domain',
    email: 'maltego.EmailAddress',
    hash: 'maltego.Hash',
    asn: 'maltego.AS',
  };

  const escape = (val: unknown) => `"${String(val ?? '').replace(/"/g, '""')}"`;
  const rows = observables.map((o) =>
    [
      typeMap[o.type] ?? 'maltego.Phrase',
      o.indicator,
      o.source,
      o.category,
      o.confidence,
      o.status,
      o.timestamp,
    ]
      .map(escape)
      .join(',')
  );

  return [headers.join(','), ...rows].join('\n');
}
