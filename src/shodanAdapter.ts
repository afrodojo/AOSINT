import { BaseOSINTAdapter, AdapterConfig } from './baseAdapter';
import { NormalizedObservable } from './types/observable';
import { TargetType } from './types/target';

export class ShodanAdapter extends BaseOSINTAdapter {
  readonly name = 'shodan';
  readonly supportedTypes: TargetType[] = ['IP', 'DOMAIN'];

  constructor(config: AdapterConfig) {
    super(config);
    this.baseUrl = config.baseUrl || 'https://api.shodan.io';
    if (!this.apiKey) {
      throw new Error('[ShodanAdapter] An API Key is required.');
    }
  }

  async run(target: string, targetType: TargetType): Promise<NormalizedObservable[]> {
    if (!this.supportedTypes.includes(targetType)) {
      throw new Error(`[ShodanAdapter] Unsupported target type: ${targetType}`);
    }

    if (targetType === 'IP') {
      return this.lookupIp(target);
    }
    return this.lookupDomain(target);
  }

  private async lookupIp(ip: string): Promise<NormalizedObservable[]> {
    const url = `${this.baseUrl}/shodan/host/${encodeURIComponent(ip)}?key=${this.apiKey}`;
    const response = await this.fetchWithTimeout(url);

    if (response.status === 404) return [];
    if (!response.ok) {
      throw new Error(`[ShodanAdapter] HTTP ${response.status}: ${await response.text()}`);
    }

    const data = (await response.json()) as Record<string, unknown>;
    const observables: NormalizedObservable[] = [];
    const ports = Array.isArray(data.ports) ? data.ports : [];
    const hostnames = Array.isArray(data.hostnames) ? data.hostnames : [];

    // 1. Host Infrastructure Observable
    observables.push(
      this.createObservable({
        indicator: ip,
        type: 'ipv4-addr',
        confidence: 95,
        tags: ['infrastructure', 'shodan', ...(data.country_code ? [`country:${String(data.country_code).toLowerCase()}`] : [])],
        metadata: {
          org: data.org ?? null,
          isp: data.isp ?? null,
          asn: data.asn ?? null,
          country: data.country_name ?? null,
          open_ports: ports,
          hostnames,
          os: data.os ?? null,
        },
        raw_data: {
          ip_str: data.ip_str ?? ip,
          org: data.org ?? null,
          isp: data.isp ?? null,
          asn: data.asn ?? null,
          ports,
          hostnames,
        },
      })
    );

    // 2. Vulnerability Observables (one per CVE or grouped summary)
    if (Array.isArray(data.vulns) && data.vulns.length > 0) {
      const cves = data.vulns.filter((v): v is string => typeof v === 'string');
      observables.push(
        this.createObservable({
          indicator: `${ip}#vulns`,
          type: 'vulnerability',
          confidence: 90,
          tags: ['vulnerability', 'shodan', ...cves.slice(0, 10).map((c) => c.toLowerCase())],
          metadata: {
            host_ip: ip,
            cves,
            cve_count: cves.length,
          },
          raw_data: { ip, vulns: cves },
        })
      );
    }

    return observables;
  }

  private async lookupDomain(domain: string): Promise<NormalizedObservable[]> {
    const url = `${this.baseUrl}/dns/domain/${encodeURIComponent(domain)}?key=${this.apiKey}`;
    const response = await this.fetchWithTimeout(url);

    if (response.status === 404) return [];
    if (!response.ok) {
      throw new Error(`[ShodanAdapter] HTTP ${response.status}: ${await response.text()}`);
    }

    const data = (await response.json()) as {
      domain?: string;
      subdomains?: string[];
      data?: unknown[];
    };

    const subdomains = Array.isArray(data.subdomains)
      ? data.subdomains.map((sub) => `${sub}.${domain}`)
      : [];

    return [
      this.createObservable({
        indicator: domain.trim().toLowerCase(),
        type: 'domain-name',
        confidence: 85,
        tags: ['infrastructure', 'dns', 'subdomains', 'shodan'],
        metadata: {
          domain: data.domain ?? domain,
          subdomains,
          subdomain_count: subdomains.length,
          dns_records_count: Array.isArray(data.data) ? data.data.length : 0,
        },
        raw_data: {
          domain: data.domain ?? domain,
          subdomains,
          dns_records: data.data ?? [],
        },
      }),
    ];
  }
}
