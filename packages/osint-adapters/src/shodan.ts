export interface ShodanObservable {
  indicator: string;
  type: 'ipv4';
  category: 'infrastructure';
  source: 'shodan';
  confidence: number;
  status: 'pending_analyst_verification';
  timestamp: string;
  metadata: {
    org?: string;
    asn?: string;
    ports: number[];
    hostnames: string[];
    vulns: string[];
    city?: string;
    country?: string;
    latitude?: number;
    longitude?: number;
  };
  limitations: string;
}

/**
 * Enrich a single authorized IPv4 address using the Shodan REST API.
 * Safe for Cloudflare Workers, Node.js, and bare-metal Linux.
 */
export async function lookupShodanHost(
  ip: string,
  apiKey: string
): Promise<ShodanObservable> {
  if (!apiKey) {
    throw new Error('SHODAN_API_KEY is not configured.');
  }

  const url = `https://api.shodan.io/shodan/host/${encodeURIComponent(ip)}?key=${encodeURIComponent(apiKey)}`;
  const res = await fetch(url, {
    headers: { Accept: 'application/json' },
  });

  if (!res.ok) {
    const body = await res.text().catch(() => '');
    throw new Error(`Shodan API error (${res.status}) for ${ip}: ${body.slice(0, 160)}`);
  }

  const data = (await res.json()) as {
    ip_str?: string;
    org?: string;
    asn?: string;
    ports?: number[];
    hostnames?: string[];
    vulns?: string[];
    city?: string;
    country_name?: string;
    latitude?: number;
    longitude?: number;
  };

  return {
    indicator: data.ip_str ?? ip,
    type: 'ipv4',
    category: 'infrastructure',
    source: 'shodan',
    confidence: 88,
    status: 'pending_analyst_verification',
    timestamp: new Date().toISOString(),
    metadata: {
      org: data.org,
      asn: data.asn,
      ports: Array.isArray(data.ports) ? data.ports : [],
      hostnames: Array.isArray(data.hostnames) ? data.hostnames : [],
      vulns: Array.isArray(data.vulns) ? data.vulns : [],
      city: data.city,
      country: data.country_name,
      latitude: data.latitude,
      longitude: data.longitude,
    },
    limitations:
      'Passive internet-wide banner telemetry from Shodan. Confirm exposure and CVE exploitability against authorized asset logs before client release.',
  };
}
