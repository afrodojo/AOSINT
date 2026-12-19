import React, { useEffect, useMemo, useRef, useState } from 'react';
import { geoGraticule10, geoOrthographic, geoPath } from 'd3-geo';
import { feature, mesh } from 'topojson-client';
import countries110m from 'world-atlas/countries-110m.json';

export type WatchlistCategory = 'apt' | 'poi' | 'infra' | 'ai' | 'pqc';

export interface WatchlistEntry {
  id: string;
  name: string;
  aliases: string[];
  domain: WatchlistCategory;
  teamScope: string;
  originCountry: string;
  originCoords: [number, number]; // [lat, lon]
  targetRegions: Array<{
    label: string;
    coords: [number, number];
    sector: string;
  }>;
  severity: 'critical' | 'high' | 'medium';
  color: string;
  ttps: string[];
  summary: string;
  activeIndicators: string[];
  isCustom?: boolean;
}

export interface ThreatHuntAsset {
  id: string;
  name: string;
  cidrOrIp: string;
  assetClass: 'AI / LLM Cluster' | 'PQC / KMS / HSM' | 'Enclave Perimeter' | 'ICS / SCADA';
  coords: [number, number]; // [lat, lon]
  baselineMbps: number;
  pqcReady: boolean;
}

interface LiveTelemetryArc {
  id: string;
  aptId: string;
  aptName: string;
  domain: WatchlistCategory;
  teamScope: string;
  from: [number, number];
  to: [number, number];
  fromLabel: string;
  toLabel: string;
  sector: string;
  indicator: string;
  protocol: string;
  trafficRate: string;
  confidence: number;
  severity: 'critical' | 'high' | 'medium';
  color: string;
  phaseOffset: number;
  isCustomAssetTarget?: boolean;
}

const HUNT_ASSETS_STORAGE_KEY = 'aosint_hunt_assets_v1';
const CUSTOM_WATCHLIST_STORAGE_KEY = 'aosint_team_watchlists_v1';

const DEFAULT_HUNT_ASSETS: ThreatHuntAsset[] = [
  {
    id: 'asset-ashburn-pqc',
    name: 'US-East Enclave HSM & KMS Core',
    cidrOrIp: '10.240.18.0/24',
    assetClass: 'PQC / KMS / HSM',
    coords: [39.04, -77.48],
    baselineMbps: 420,
    pqcReady: true,
  },
  {
    id: 'asset-va-ai',
    name: 'Sovereign LLM Inference & RAG Node',
    cidrOrIp: '10.240.44.12/32',
    assetClass: 'AI / LLM Cluster',
    coords: [38.9, -77.03],
    baselineMbps: 1180,
    pqcReady: true,
  },
  {
    id: 'asset-frankfurt-gw',
    name: 'EU-Central Cross-Domain Diode',
    cidrOrIp: '172.22.90.10/32',
    assetClass: 'Enclave Perimeter',
    coords: [50.11, 8.68],
    baselineMbps: 310,
    pqcReady: false,
  },
];

const ELEVATION_MASSIFS: Array<{ name: string; lat: number; lon: number; rad: number; elevM: number }> = [
  { name: 'Himalayas / Tibetan Plateau', lat: 33.5, lon: 86.0, rad: 14, elevM: 8848 },
  { name: 'Pamir / Hindu Kush / Tian Shan', lat: 40.5, lon: 74.0, rad: 9, elevM: 7495 },
  { name: 'Andes Cordillera', lat: -16.5, lon: -68.5, rad: 13, elevM: 6961 },
  { name: 'Rocky Mountains', lat: 44.0, lon: -110.5, rad: 11, elevM: 4401 },
  { name: 'Alaska Range / Denali', lat: 62.5, lon: -150.0, rad: 7, elevM: 6190 },
  { name: 'European Alps', lat: 46.5, lon: 10.2, rad: 4.5, elevM: 4808 },
  { name: 'Caucasus Range', lat: 42.7, lon: 44.5, rad: 4.5, elevM: 5642 },
  { name: 'Ural Mountains', lat: 60.0, lon: 59.5, rad: 7, elevM: 1895 },
  { name: 'Zagros / Iranian Plateau', lat: 33.0, lon: 51.5, rad: 8, elevM: 4409 },
  { name: 'East African Rift / Kilimanjaro', lat: -3.1, lon: 37.3, rad: 8, elevM: 5895 },
  { name: 'Ethiopian Highlands', lat: 9.5, lon: 39.2, rad: 6, elevM: 4550 },
  { name: 'Atlas Mountains', lat: 31.5, lon: -6.0, rad: 5, elevM: 4167 },
  { name: 'Altai / Sayan', lat: 49.5, lon: 89.0, rad: 7, elevM: 4506 },
  { name: 'Japanese Alps / Fuji', lat: 36.2, lon: 137.8, rad: 3.5, elevM: 3776 },
  { name: 'Great Dividing Range', lat: -32.0, lon: 149.5, rad: 7, elevM: 2228 },
  { name: 'Southern Alps (NZ)', lat: -43.6, lon: 170.1, rad: 3.2, elevM: 3724 },
];

const BUILTIN_WATCHLIST_PROFILES: WatchlistEntry[] = [
  {
    id: 'pqc-harvest-nexus',
    name: 'PQC Watchlist: HNDL Bulk Capture',
    aliases: ['Harvest-Now-Decrypt-Later', 'RSA/ECDH Downgrade Probe'],
    domain: 'pqc',
    teamScope: 'Crypto & Enclave Architecture',
    originCountry: 'Multi-IXP / Transit Tap',
    originCoords: [39.9, 116.4],
    targetRegions: [
      { label: 'Ashburn, VA (Non-Hybrid TLS)', coords: [39.04, -77.48], sector: 'PKI, VPN & Key Exchange' },
      { label: 'Frankfurt, DE (DE-CIX)', coords: [50.11, 8.68], sector: 'Cross-Border Sovereign Traffic' },
    ],
    severity: 'critical',
    color: '#10b981',
    ttps: ['T1040 Network Sniffing', 'T1557 MitM Key Downgrade', 'CWE-327 Weak Crypto (Non-ML-KEM)'],
    summary:
      'Monitors passive encrypted session harvesting against classical RSA-2048/ECDH endpoints and TLS ClientHello probes stripping X25519MLKEM768 hybrid key shares.',
    activeIndicators: ['203.0.113.241', 'tls-downgrade-relay[.]net', '198.51.100.190'],
  },
  {
    id: 'ai-shadow-mesh',
    name: 'AI Watchlist: Model & Agent Poisoning',
    aliases: ['Shadow-Inference Scraper', 'Malicious Checkpoint Supply'],
    domain: 'ai',
    teamScope: 'AI Security & Red Team',
    originCountry: 'Distributed Cloud / GPU Proxy',
    originCoords: [55.75, 37.61],
    targetRegions: [
      { label: 'Northern Virginia (GPU / vLLM)', coords: [38.9, -77.03], sector: 'AI Inference & Vector Stores' },
      { label: 'Singapore (Model Registry)', coords: [1.35, 103.82], sector: 'ML Supply Chain & Weights' },
    ],
    severity: 'critical',
    color: '#c084fc',
    ttps: ['T1195.002 Supply Chain (ML Weights)', 'T1530 Cloud Object Extraction', 'AML.T0043 Adversarial Prompt/RAG'],
    summary:
      'Tracks automated API extraction against LLM endpoints, deserialization payloads in model weights, and unauthorized MCP/agent tool-call exfiltration.',
    activeIndicators: ['192.0.2.188', 'hf-mirror-weights[.]io', '198.51.100.215'],
  },
  {
    id: 'salt-typhoon',
    name: 'Salt Typhoon',
    aliases: ['GhostEmperor', 'FamousSparrow'],
    domain: 'apt',
    teamScope: 'SOC / Threat Hunt Team',
    originCountry: 'China / PRC',
    originCoords: [39.9, 116.4],
    targetRegions: [
      { label: 'Ashburn, VA (US-East IXP)', coords: [39.04, -77.48], sector: 'Telecom & Carrier Backbone' },
      { label: 'Tokyo, JP', coords: [35.68, 139.69], sector: 'Subsea & Core Routing' },
    ],
    severity: 'critical',
    color: '#22d3ee',
    ttps: ['T1078 Valid Accounts', 'T1562 Impair Defenses', 'T1041 Exfiltration Over C2'],
    summary:
      'Provider-edge router intrusion, GRE tunnel establishment, and lawful-intercept metadata capture across carrier backbones.',
    activeIndicators: ['198.51.100.204', 'edge-sync-gw[.]net', '203.0.113.88'],
  },
  {
    id: 'volt-typhoon',
    name: 'Volt Typhoon',
    aliases: ['Bronze Silhouette', 'Vanguard Panda'],
    domain: 'apt',
    teamScope: 'SOC / Threat Hunt Team',
    originCountry: 'China / PRC',
    originCoords: [31.23, 121.47],
    targetRegions: [
      { label: 'Guam / Pacific Relay', coords: [13.44, 144.79], sector: 'Maritime & Defense Logistics' },
      { label: 'Houston, TX', coords: [29.76, -95.36], sector: 'Energy & Water Utilities' },
    ],
    severity: 'critical',
    color: '#38bdf8',
    ttps: ['T1059 Command & Scripting', 'T1090 Proxy / SOHO Relay', 'T1003 OS Credential Dumping'],
    summary:
      'Living-off-the-land pre-positioning inside energy, water, and transport networks via compromised SOHO edge appliances.',
    activeIndicators: ['192.0.2.141', 'kv-router-relay[.]org', '198.51.100.77'],
  },
  {
    id: 'apt28',
    name: 'APT28 / Fancy Bear',
    aliases: ['Forest Blizzard', 'Sofacy'],
    domain: 'apt',
    teamScope: 'DFIR / Incident Command',
    originCountry: 'Russia / GRU',
    originCoords: [55.75, 37.61],
    targetRegions: [
      { label: 'Warsaw, PL', coords: [52.23, 21.01], sector: 'Defense Logistics & Rail' },
      { label: 'Brussels, BE', coords: [50.85, 4.35], sector: 'Diplomatic & Ministry' },
    ],
    severity: 'high',
    color: '#f43f5e',
    ttps: ['T1110 Password Spraying', 'T1566 Spearphishing', 'T1071 Application Layer Protocol'],
    summary:
      'Credential harvesting, OAuth token abuse, and edge mail-server exploitation targeting defense logistics.',
    activeIndicators: ['198.51.100.42', 'auth-sync[.]example[.]com', 'mail-owa-verify[.]net'],
  },
  {
    id: 'lazarus',
    name: 'Lazarus / TraderTraitor',
    aliases: ['Hidden Cobra', 'Diamond Sleet'],
    domain: 'apt',
    teamScope: 'SOC / Threat Hunt Team',
    originCountry: 'North Korea / DPRK',
    originCoords: [39.03, 125.76],
    targetRegions: [
      { label: 'New York, NY', coords: [40.71, -74.0], sector: 'Fintech & Digital Custody' },
      { label: 'London, UK', coords: [51.5, -0.12], sector: 'Software Supply Chain' },
    ],
    severity: 'high',
    color: '#f59e0b',
    ttps: ['T1195 Supply Chain Compromise', 'T1204 User Execution', 'T1537 Transfer Data to Cloud'],
    summary:
      'Trojanized developer packages and social-engineered CI/CD token compromise targeting financial infrastructure.',
    activeIndicators: ['192.0.2.210', 'npm-telemetry-sync[.]io'],
  },
];

const CATEGORY_META: Record<
  WatchlistCategory,
  { badge: string; defaultColor: string; label: string }
> = {
  apt: { badge: 'APT', defaultColor: '#22d3ee', label: 'APT Cluster' },
  poi: { badge: 'POI', defaultColor: '#fb7185', label: 'Person of Interest' },
  infra: { badge: 'INFRA / C2', defaultColor: '#38bdf8', label: 'Infrastructure / ASN' },
  ai: { badge: 'AI / ML', defaultColor: '#c084fc', label: 'AI / Model Threat' },
  pqc: { badge: 'PQC / CRYPTO', defaultColor: '#10b981', label: 'Post-Quantum / Crypto' },
};

function interpolateGreatCircle(
  from: [number, number],
  to: [number, number],
  steps: number
): Array<[number, number]> {
  const lat1 = (from[0] * Math.PI) / 180;
  const lon1 = (from[1] * Math.PI) / 180;
  const lat2 = (to[0] * Math.PI) / 180;
  const lon2 = (to[1] * Math.PI) / 180;

  const d =
    2 *
    Math.asin(
      Math.sqrt(
        Math.pow(Math.sin((lat1 - lat2) / 2), 2) +
          Math.cos(lat1) * Math.cos(lat2) * Math.pow(Math.sin((lon1 - lon2) / 2), 2)
      )
    );

  if (d < 0.0001) return [from, to];

  const pts: Array<[number, number]> = [];
  for (let i = 0; i <= steps; i++) {
    const f = i / steps;
    const A = Math.sin((1 - f) * d) / Math.sin(d);
    const B = Math.sin(f * d) / Math.sin(d);
    const x = A * Math.cos(lat1) * Math.cos(lon1) + B * Math.cos(lat2) * Math.cos(lon2);
    const y = A * Math.cos(lat1) * Math.sin(lon1) + B * Math.cos(lat2) * Math.sin(lon2);
    const z = A * Math.sin(lat1) + B * Math.sin(lat2);
    const lat = (Math.atan2(z, Math.sqrt(x * x + y * y)) * 180) / Math.PI;
    const lon = (Math.atan2(y, x) * 180) / Math.PI;
    pts.push([lat, lon]);
  }
  return pts;
}

export function GodsEyeGlobePanel() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [selectedAptId, setSelectedAptId] = useState<string>('all');
  const [domainFilter, setDomainFilter] = useState<'all' | WatchlistCategory>('all');
  const [teamFilter, setTeamFilter] = useState<string>('all');
  const [autoRotate, setAutoRotate] = useState<boolean>(true);
  const [showTopoRelief, setShowTopoRelief] = useState<boolean>(true);
  const [zoomLevel, setZoomLevel] = useState<number>(1.0);
  const zoomRef = useRef<number>(1.0);

  const [liveObservables, setLiveObservables] = useState<
    Array<{ indicator: string; type: string; confidence: number; source: string; tags?: string[] }>
  >([]);

  const [customWatchlist, setCustomWatchlist] = useState<WatchlistEntry[]>(() => {
    try {
      const saved =
        typeof localStorage !== 'undefined'
          ? localStorage.getItem(CUSTOM_WATCHLIST_STORAGE_KEY)
          : null;
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed)) return parsed;
      }
    } catch {
      // Ignore storage error
    }
    return [];
  });

  // New Watchlist Entity Form State
  const [wlName, setWlName] = useState('');
  const [wlCategory, setWlCategory] = useState<WatchlistCategory>('poi');
  const [wlTeamScope, setWlTeamScope] = useState('SOC / Threat Hunt Team');
  const [wlAliases, setWlAliases] = useState('');
  const [wlOriginLabel, setWlOriginLabel] = useState('');
  const [wlOriginLat, setWlOriginLat] = useState('48.85');
  const [wlOriginLon, setWlOriginLon] = useState('2.35');
  const [wlTargetLabel, setWlTargetLabel] = useState('Ashburn, VA Enclave');
  const [wlTargetLat, setWlTargetLat] = useState('39.04');
  const [wlTargetLon, setWlTargetLon] = useState('-77.48');
  const [wlIndicators, setWlIndicators] = useState('');
  const [wlTtps, setWlTtps] = useState('T1078 Valid Accounts, OSINT-POI-TRACK');
  const [wlSeverity, setWlSeverity] = useState<'critical' | 'high' | 'medium'>('high');
  const [wlSummary, setWlSummary] = useState('');
  const [wlNotice, setWlNotice] = useState<string | null>(null);

  const [huntAssets, setHuntAssets] = useState<ThreatHuntAsset[]>(() => {
    try {
      const saved =
        typeof localStorage !== 'undefined' ? localStorage.getItem(HUNT_ASSETS_STORAGE_KEY) : null;
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed) && parsed.length > 0) return parsed;
      }
    } catch {
      // Ignore parse error
    }
    return DEFAULT_HUNT_ASSETS;
  });

  const [assetName, setAssetName] = useState('');
  const [assetCidr, setAssetCidr] = useState('');
  const [assetClass, setAssetClass] = useState<ThreatHuntAsset['assetClass']>('AI / LLM Cluster');
  const [assetLat, setAssetLat] = useState('38.90');
  const [assetLon, setAssetLon] = useState('-77.03');
  const [assetMbps, setAssetMbps] = useState('650');
  const [assetPqcReady, setAssetPqcReady] = useState(true);

  const rotLonRef = useRef<number>(45);
  const rotLatRef = useRef<number>(-22);
  const draggingRef = useRef<{ active: boolean; lastX: number; lastY: number }>({
    active: false,
    lastX: 0,
    lastY: 0,
  });

  const adjustZoom = (delta: number) => {
    setZoomLevel((prev) => {
      const next = Math.max(0.75, Math.min(3.6, Number((prev + delta).toFixed(2))));
      zoomRef.current = next;
      return next;
    });
  };

  const resetZoom = () => {
    zoomRef.current = 1.0;
    setZoomLevel(1.0);
  };

  const geoLayers = useMemo(() => {
    const topo = countries110m as unknown as Parameters<typeof feature>[0];
    const objects = (countries110m as { objects: { land: unknown; countries: unknown } }).objects;
    const landFeature = feature(topo, objects.land as Parameters<typeof feature>[1]);
    const bordersMesh = mesh(
      topo,
      objects.countries as Parameters<typeof mesh>[1],
      (a, b) => a !== b
    );
    const graticule = geoGraticule10();
    return { landFeature, bordersMesh, graticule };
  }, []);

  useEffect(() => {
    try {
      if (typeof localStorage !== 'undefined') {
        localStorage.setItem(CUSTOM_WATCHLIST_STORAGE_KEY, JSON.stringify(customWatchlist));
      }
    } catch {
      // Ignore quota error
    }
  }, [customWatchlist]);

  useEffect(() => {
    try {
      if (typeof localStorage !== 'undefined') {
        localStorage.setItem(HUNT_ASSETS_STORAGE_KEY, JSON.stringify(huntAssets));
      }
    } catch {
      // Ignore quota error
    }
  }, [huntAssets]);

  useEffect(() => {
    let active = true;
    const loadTelemetry = async () => {
      try {
        const storedKey =
          (typeof localStorage !== 'undefined' &&
            (localStorage.getItem('aosint_api_key') || localStorage.getItem('AOSINT_API_KEY'))) ||
          '';
        const res = await fetch(`${window.location.origin}/api/v1/observables?limit=50`, {
          headers: {
            Accept: 'application/json',
            ...(storedKey ? { 'X-API-Key': storedKey } : {}),
          },
        });
        if (!res.ok) return;
        const data = await res.json();
        if (!active) return;
        const items = Array.isArray(data?.items) ? data.items : Array.isArray(data) ? data : [];
        setLiveObservables(items);
      } catch {
        // Offline fallback
      }
    };
    loadTelemetry();
    return () => {
      active = false;
    };
  }, []);

  const allWatchlistProfiles = useMemo(
    () => [...customWatchlist, ...BUILTIN_WATCHLIST_PROFILES],
    [customWatchlist]
  );

  const availableTeams = useMemo(() => {
    const set = new Set<string>([
      'Personal Analyst',
      'SOC / Threat Hunt Team',
      'DFIR / Incident Command',
      'AI Security & Red Team',
      'Crypto & Enclave Architecture',
    ]);
    allWatchlistProfiles.forEach((p) => {
      if (p.teamScope) set.add(p.teamScope);
    });
    return Array.from(set);
  }, [allWatchlistProfiles]);

  const visibleProfiles = useMemo(() => {
    return allWatchlistProfiles.filter((p) => {
      if (domainFilter !== 'all' && p.domain !== domainFilter) return false;
      if (teamFilter !== 'all' && p.teamScope !== teamFilter) return false;
      return true;
    });
  }, [allWatchlistProfiles, domainFilter, teamFilter]);

  const arcs: LiveTelemetryArc[] = useMemo(() => {
    const out: LiveTelemetryArc[] = [];
    visibleProfiles.forEach((profile, pIdx) => {
      if (selectedAptId !== 'all' && profile.id !== selectedAptId) return;

      profile.targetRegions.forEach((target, tIdx) => {
        const protocol =
          profile.domain === 'pqc'
            ? 'TLS 1.3 / Non-ML-KEM Probe'
            : profile.domain === 'ai'
              ? 'HTTPS/gRPC Inference Scrape'
              : profile.domain === 'poi'
                ? 'HUMINT / SIGINT Selector Correlation'
                : profile.domain === 'infra'
                  ? 'BGP / ASN C2 Transit Flow'
                  : 'GRE / C2 Beacon';
        const rate =
          profile.domain === 'pqc'
            ? '1.42 Gbps (Bulk Capture)'
            : profile.domain === 'ai'
              ? '640 Mbps (4.8k req/m)'
              : profile.domain === 'poi'
                ? '14 selector hits / 24h'
                : '240 Mbps (Monitored)';

        out.push({
          id: `${profile.id}-base-${tIdx}`,
          aptId: profile.id,
          aptName: profile.name,
          domain: profile.domain,
          teamScope: profile.teamScope,
          from: profile.originCoords,
          to: target.coords,
          fromLabel: profile.originCountry,
          toLabel: target.label,
          sector: target.sector,
          indicator:
            profile.activeIndicators[tIdx % Math.max(1, profile.activeIndicators.length)] ||
            profile.name,
          protocol,
          trafficRate: rate,
          confidence: profile.severity === 'critical' ? 95 : profile.severity === 'high' ? 88 : 80,
          severity: profile.severity,
          color: profile.color,
          phaseOffset: (pIdx * 0.21 + tIdx * 0.33) % 1,
        });
      });

      huntAssets.forEach((asset, aIdx) => {
        const matchesDomain =
          (profile.domain === 'pqc' && asset.assetClass === 'PQC / KMS / HSM') ||
          (profile.domain === 'ai' && asset.assetClass === 'AI / LLM Cluster') ||
          ((profile.domain === 'apt' || profile.domain === 'infra' || profile.domain === 'poi') &&
            (asset.assetClass === 'Enclave Perimeter' || asset.assetClass === 'ICS / SCADA'));

        if (!matchesDomain) return;

        const liveIpMatch = liveObservables[aIdx % Math.max(1, liveObservables.length)];
        const srcIndicator =
          liveIpMatch?.indicator ||
          profile.activeIndicators[aIdx % Math.max(1, profile.activeIndicators.length)] ||
          profile.name;
        const protoLabel =
          asset.assetClass === 'PQC / KMS / HSM'
            ? asset.pqcReady
              ? 'X25519MLKEM768 (Hybrid PQC)'
              : 'RSA-2048 (PQC Upgrade Needed)'
            : asset.assetClass === 'AI / LLM Cluster'
              ? 'vLLM / MCP Telemetry Guard'
              : 'Zero-Trust Diode / NetFlow';

        out.push({
          id: `${profile.id}-asset-${asset.id}`,
          aptId: profile.id,
          aptName: profile.name,
          domain: profile.domain,
          teamScope: profile.teamScope,
          from: profile.originCoords,
          to: asset.coords,
          fromLabel: profile.originCountry,
          toLabel: `${asset.name} (${asset.cidrOrIp})`,
          sector: asset.assetClass,
          indicator: `${srcIndicator} → ${asset.cidrOrIp}`,
          protocol: protoLabel,
          trafficRate: `${asset.baselineMbps} Mbps • ${Math.round(asset.baselineMbps * 142)} pps`,
          confidence: liveIpMatch?.confidence ?? 92,
          severity: !asset.pqcReady && profile.domain === 'pqc' ? 'critical' : profile.severity,
          color: '#34d399',
          phaseOffset: (aIdx * 0.29 + pIdx * 0.17) % 1,
          isCustomAssetTarget: true,
        });
      });
    });
    return out;
  }, [visibleProfiles, selectedAptId, huntAssets, liveObservables]);

  const focusedProfile = useMemo(
    () => allWatchlistProfiles.find((a) => a.id === selectedAptId) || null,
    [allWatchlistProfiles, selectedAptId]
  );

  useEffect(() => {
    if (focusedProfile) {
      rotLonRef.current = -focusedProfile.originCoords[1] + 20;
      rotLatRef.current = Math.max(-35, Math.min(25, -focusedProfile.originCoords[0] * 0.5));
    }
  }, [focusedProfile]);

  const handleCreateWatchlistEntry = (e: React.FormEvent) => {
    e.preventDefault();
    if (!wlName.trim()) return;

    const oLat = Math.max(-85, Math.min(85, Number(wlOriginLat) || 48.85));
    const oLon = Math.max(-180, Math.min(180, Number(wlOriginLon) || 2.35));
    const tLat = Math.max(-85, Math.min(85, Number(wlTargetLat) || 39.04));
    const tLon = Math.max(-180, Math.min(180, Number(wlTargetLon) || -77.48));

    const aliases = wlAliases
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const indicators = wlIndicators
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const ttps = wlTtps
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    const newEntry: WatchlistEntry = {
      id: `wl-${Date.now()}`,
      name: wlName.trim(),
      aliases: aliases.length > 0 ? aliases : [CATEGORY_META[wlCategory].label],
      domain: wlCategory,
      teamScope: wlTeamScope.trim() || 'SOC / Threat Hunt Team',
      originCountry: wlOriginLabel.trim() || `${oLat.toFixed(2)}, ${oLon.toFixed(2)}`,
      originCoords: [oLat, oLon],
      targetRegions: [
        {
          label: wlTargetLabel.trim() || 'Monitored Enclave Sector',
          coords: [tLat, tLon],
          sector: CATEGORY_META[wlCategory].label,
        },
      ],
      severity: wlSeverity,
      color: CATEGORY_META[wlCategory].defaultColor,
      ttps: ttps.length > 0 ? ttps : ['Custom Watchlist Rule'],
      summary:
        wlSummary.trim() ||
        `Team watchlist entry tracking ${wlName.trim()} (${CATEGORY_META[wlCategory].label}) for ${wlTeamScope}.`,
      activeIndicators: indicators.length > 0 ? indicators : [wlName.trim()],
      isCustom: true,
    };

    setCustomWatchlist((prev) => [newEntry, ...prev]);
    setSelectedAptId(newEntry.id);
    setWlName('');
    setWlAliases('');
    setWlIndicators('');
    setWlSummary('');
    setWlNotice(`Added "${newEntry.name}" to ${newEntry.teamScope} watchlist.`);
  };

  const handleExportTeamWatchlist = () => {
    const payload = {
      schema: 'aosint-team-watchlist-v1',
      exported_at: new Date().toISOString(),
      entries: customWatchlist,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aosint-team-watchlist-${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setWlNotice(`Exported ${customWatchlist.length} custom team watchlist entries.`);
  };

  const handleImportTeamWatchlist = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text());
      const incoming = Array.isArray(parsed?.entries)
        ? parsed.entries
        : Array.isArray(parsed)
          ? parsed
          : [];
      if (incoming.length === 0) {
        setWlNotice('No watchlist entries found in uploaded JSON file.');
        return;
      }
      const sanitized: WatchlistEntry[] = incoming.map((item: WatchlistEntry, idx: number) => ({
        ...item,
        id: item.id || `wl-imp-${Date.now()}-${idx}`,
        isCustom: true,
      }));
      setCustomWatchlist((prev) => {
        const existingIds = new Set(prev.map((p) => p.id));
        const merged = [...sanitized.filter((s) => !existingIds.has(s.id)), ...prev];
        return merged;
      });
      setWlNotice(`Imported ${sanitized.length} team watchlist entries.`);
    } catch {
      setWlNotice('Failed to parse team watchlist JSON file.');
    }
  };

  const handleAddHuntAsset = (e: React.FormEvent) => {
    e.preventDefault();
    if (!assetName.trim() || !assetCidr.trim()) return;
    const lat = Math.max(-85, Math.min(85, Number(assetLat) || 38.9));
    const lon = Math.max(-180, Math.min(180, Number(assetLon) || -77.03));
    const mbps = Math.max(1, Number(assetMbps) || 250);

    const newAsset: ThreatHuntAsset = {
      id: `asset-${Date.now()}`,
      name: assetName.trim(),
      cidrOrIp: assetCidr.trim(),
      assetClass,
      coords: [lat, lon],
      baselineMbps: mbps,
      pqcReady: assetPqcReady,
    };

    setHuntAssets((prev) => [newAsset, ...prev]);
    rotLonRef.current = -lon;
    rotLatRef.current = Math.max(-35, Math.min(35, -lat * 0.5));
    setAssetName('');
    setAssetCidr('');
  };

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let animId = 0;

    const render = (nowMs: number) => {
      const dpr = window.devicePixelRatio || 1;
      const rect = canvas.getBoundingClientRect();
      const width = Math.max(320, rect.width);
      const height = Math.max(400, rect.height);
      if (canvas.width !== Math.floor(width * dpr) || canvas.height !== Math.floor(height * dpr)) {
        canvas.width = Math.floor(width * dpr);
        canvas.height = Math.floor(height * dpr);
      }

      ctx.save();
      ctx.scale(dpr, dpr);
      ctx.clearRect(0, 0, width, height);

      if (autoRotate && !draggingRef.current.active) {
        rotLonRef.current = (rotLonRef.current - 0.14 / Math.max(1, zoomRef.current * 0.65)) % 360;
      }

      const cx = width / 2;
      const cy = height / 2;
      const radius = Math.min(width, height) * 0.42 * zoomRef.current;

      const projection = geoOrthographic()
        .scale(radius)
        .translate([cx, cy])
        .rotate([rotLonRef.current, rotLatRef.current, 0])
        .clipAngle(90);

      const pathGen = geoPath(projection, ctx);

      // 1. Atmospheric glow & deep ocean sphere
      const halo = ctx.createRadialGradient(cx, cy, radius * 0.84, cx, cy, radius * 1.18);
      halo.addColorStop(0, 'rgba(6, 182, 212, 0.16)');
      halo.addColorStop(1, 'rgba(2, 6, 23, 0)');
      ctx.fillStyle = halo;
      ctx.beginPath();
      ctx.arc(cx, cy, radius * 1.18, 0, Math.PI * 2);
      ctx.fill();

      const oceanGrad = ctx.createRadialGradient(
        cx - radius * 0.25,
        cy - radius * 0.25,
        radius * 0.08,
        cx,
        cy,
        radius
      );
      oceanGrad.addColorStop(0, '#0c1e35');
      oceanGrad.addColorStop(0.7, '#06101f');
      oceanGrad.addColorStop(1, '#020617');

      ctx.beginPath();
      pathGen({ type: 'Sphere' });
      ctx.fillStyle = oceanGrad;
      ctx.fill();

      // 2. Latitude/longitude graticule lines
      ctx.beginPath();
      pathGen(geoLayers.graticule);
      ctx.strokeStyle = 'rgba(56, 189, 248, 0.12)';
      ctx.lineWidth = 0.6;
      ctx.stroke();

      // 3. Natural Earth 110m continental landmasses
      ctx.beginPath();
      pathGen(geoLayers.landFeature as Parameters<typeof pathGen>[0]);
      ctx.fillStyle = '#13283c';
      ctx.fill();
      ctx.strokeStyle = 'rgba(34, 211, 238, 0.45)';
      ctx.lineWidth = Math.min(1.6, 0.85 * Math.sqrt(zoomRef.current));
      ctx.stroke();

      // 4. Hypsometric mountain & plateau elevation contours
      if (showTopoRelief) {
        ctx.save();
        ctx.beginPath();
        pathGen(geoLayers.landFeature as Parameters<typeof pathGen>[0]);
        ctx.clip();

        for (const massif of ELEVATION_MASSIFS) {
          const centerProj = projection([massif.lon, massif.lat]);
          if (!centerProj) continue;
          const edgeProj = projection([massif.lon + massif.rad, massif.lat]);
          const pxRadius = edgeProj
            ? Math.max(10, Math.hypot(edgeProj[0] - centerProj[0], edgeProj[1] - centerProj[1]))
            : radius * 0.14;

          const reliefGrad = ctx.createRadialGradient(
            centerProj[0],
            centerProj[1],
            pxRadius * 0.08,
            centerProj[0],
            centerProj[1],
            pxRadius
          );
          if (massif.elevM >= 6000) {
            reliefGrad.addColorStop(0, 'rgba(248, 250, 252, 0.34)');
            reliefGrad.addColorStop(0.45, 'rgba(217, 119, 6, 0.24)');
            reliefGrad.addColorStop(1, 'rgba(19, 40, 60, 0)');
          } else {
            reliefGrad.addColorStop(0, 'rgba(245, 158, 11, 0.24)');
            reliefGrad.addColorStop(0.55, 'rgba(16, 185, 129, 0.14)');
            reliefGrad.addColorStop(1, 'rgba(19, 40, 60, 0)');
          }
          ctx.fillStyle = reliefGrad;
          ctx.beginPath();
          ctx.arc(centerProj[0], centerProj[1], pxRadius, 0, Math.PI * 2);
          ctx.fill();

          ctx.strokeStyle = 'rgba(251, 191, 36, 0.22)';
          ctx.lineWidth = 0.75;
          ctx.beginPath();
          ctx.arc(centerProj[0], centerProj[1], pxRadius * 0.52, 0, Math.PI * 2);
          ctx.stroke();
        }
        ctx.restore();
      }

      // 5. Sovereign national borders
      ctx.beginPath();
      pathGen(geoLayers.bordersMesh);
      ctx.strokeStyle = 'rgba(148, 163, 184, 0.3)';
      ctx.lineWidth = Math.min(1.2, 0.65 * Math.sqrt(zoomRef.current));
      ctx.stroke();

      // 6. Outer horizon rim
      ctx.beginPath();
      pathGen({ type: 'Sphere' });
      ctx.strokeStyle = 'rgba(34, 211, 238, 0.42)';
      ctx.lineWidth = 1.3;
      ctx.stroke();

      // 7. Animated great-circle telemetry arcs
      const tGlobal = (nowMs / 3200) % 1;
      for (const arc of arcs) {
        const gc = interpolateGreatCircle(arc.from, arc.to, 40);
        ctx.beginPath();
        let started = false;
        gc.forEach(([lat, lon], idx) => {
          const pt = projection([lon, lat]);
          if (pt) {
            const frac = idx / (gc.length - 1);
            const lift = 1 + Math.sin(frac * Math.PI) * 0.08;
            const lx = cx + (pt[0] - cx) * lift;
            const ly = cy + (pt[1] - cy) * lift;
            if (!started) {
              ctx.moveTo(lx, ly);
              started = true;
            } else {
              ctx.lineTo(lx, ly);
            }
          } else {
            started = false;
          }
        });
        ctx.strokeStyle = arc.color + (arc.isCustomAssetTarget ? '99' : '66');
        ctx.lineWidth = arc.isCustomAssetTarget ? 1.85 : 1.35;
        ctx.stroke();

        const pulseFrac = (tGlobal + arc.phaseOffset) % 1;
        const pulseIdx = Math.min(gc.length - 1, Math.floor(pulseFrac * gc.length));
        const [pLat, pLon] = gc[pulseIdx];
        const pRaw = projection([pLon, pLat]);
        if (pRaw) {
          const frac = pulseIdx / (gc.length - 1);
          const lift = 1 + Math.sin(frac * Math.PI) * 0.08;
          const px = cx + (pRaw[0] - cx) * lift;
          const py = cy + (pRaw[1] - cy) * lift;
          ctx.fillStyle = arc.color;
          ctx.beginPath();
          ctx.arc(px, py, 2.9, 0, Math.PI * 2);
          ctx.fill();
        }

        const orig = projection([arc.from[1], arc.from[0]]);
        if (orig) {
          ctx.fillStyle = arc.color;
          ctx.beginPath();
          ctx.arc(orig[0], orig[1], 3.4, 0, Math.PI * 2);
          ctx.fill();
        }
      }

      // 8. Custom threat-hunting assets with collision-staggered callout pills
      const placedLabels: Array<{ x: number; y: number }> = [];
      for (const asset of huntAssets) {
        const pt = projection([asset.coords[1], asset.coords[0]]);
        if (!pt) continue;

        const beaconColor = asset.pqcReady ? '#10b981' : '#f59e0b';
        const ringR = 4 + ((nowMs / 320) % 8);
        ctx.strokeStyle = beaconColor + '99';
        ctx.lineWidth = 1.2;
        ctx.beginPath();
        ctx.arc(pt[0], pt[1], ringR, 0, Math.PI * 2);
        ctx.stroke();

        ctx.fillStyle = beaconColor;
        ctx.beginPath();
        ctx.arc(pt[0], pt[1], 3.8, 0, Math.PI * 2);
        ctx.fill();

        let labelY = pt[1] + 3;
        for (const prev of placedLabels) {
          if (Math.abs(prev.x - pt[0]) < 135 && Math.abs(prev.y - labelY) < 15) {
            labelY = prev.y + 15;
          }
        }
        placedLabels.push({ x: pt[0], y: labelY });

        const labelText = `${asset.name} [${asset.cidrOrIp}]`;
        ctx.font = '600 10px ui-monospace, SFMono-Regular, monospace';
        const textW = ctx.measureText(labelText).width;
        const drawLeft = pt[0] + textW + 16 > width;
        const textX = drawLeft ? Math.max(8, pt[0] - textW - 8) : pt[0] + 8;

        ctx.fillStyle = 'rgba(2, 6, 23, 0.82)';
        ctx.fillRect(textX - 3, labelY - 9, textW + 6, 13);
        ctx.fillStyle = '#ecfdf5';
        ctx.fillText(labelText, textX, labelY);
      }

      ctx.restore();
      animId = requestAnimationFrame(render);
    };

    animId = requestAnimationFrame(render);
    return () => cancelAnimationFrame(animId);
  }, [arcs, autoRotate, huntAssets, geoLayers, showTopoRelief]);

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <p className="text-[11px] font-semibold uppercase tracking-wider text-cyan-400">
            NATURAL EARTH 110M TOPOGRAPHY • TEAM WATCHLISTS (POI / INFRA / APT / AI / PQC)
          </p>
          <h2 className="text-lg font-bold text-slate-100">
            God's Eye Topographic Threat Globe & Team Watchlist Command
          </h2>
          <p className="text-xs text-slate-400">
            Scroll or use zoom controls to inspect theaters, create custom team watchlists for POIs, infrastructure, and APTs, and map enclave CIDR telemetry.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-xs text-emerald-300">
            Mapped Assets: <strong>{huntAssets.length}</strong>
          </span>
          <span className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-300">
            Live IOCs: <strong className="text-cyan-300">{liveObservables.length}</strong>
          </span>

          <select
            value={domainFilter}
            onChange={(e) => {
              setDomainFilter(e.target.value as 'all' | WatchlistCategory);
              setSelectedAptId('all');
            }}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
          >
            <option value="all">All Categories ({allWatchlistProfiles.length})</option>
            <option value="poi">Persons of Interest (POI)</option>
            <option value="infra">Infrastructure & C2</option>
            <option value="apt">Nation-State APT Clusters</option>
            <option value="ai">AI Supply Chain & Inference</option>
            <option value="pqc">Post-Quantum Cryptography (PQC)</option>
          </select>

          <select
            value={teamFilter}
            onChange={(e) => {
              setTeamFilter(e.target.value);
              setSelectedAptId('all');
            }}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
          >
            <option value="all">All Teams / Scopes</option>
            {availableTeams.map((team) => (
              <option key={team} value={team}>
                {team}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={() => setShowTopoRelief((v) => !v)}
            className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium ${
              showTopoRelief
                ? 'border-amber-500/40 bg-amber-500/15 text-amber-300'
                : 'border-slate-700 bg-slate-800 text-slate-300'
            }`}
          >
            {showTopoRelief ? 'Elevation Relief: ON' : 'Elevation Relief: OFF'}
          </button>

          <button
            type="button"
            onClick={() => setAutoRotate((v) => !v)}
            className={`rounded-lg border px-3 py-1.5 text-xs font-medium ${
              autoRotate
                ? 'border-cyan-500/40 bg-cyan-500/15 text-cyan-300'
                : 'border-slate-700 bg-slate-800 text-slate-300'
            }`}
          >
            {autoRotate ? 'Auto-Orbit: ON' : 'Auto-Orbit: PAUSED'}
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-slate-950/90 p-3 flex flex-col justify-between relative">
          <div className="flex flex-wrap items-center justify-between gap-2 px-1 pb-2 text-xs text-slate-400">
            <span>
              Active Telemetry Paths: <strong className="text-slate-100">{arcs.length}</strong>
            </span>

            {/* Zoom HUD Controls */}
            <div className="flex items-center gap-1.5">
              <span className="text-[11px] font-mono text-cyan-300 mr-1">
                Zoom {zoomLevel.toFixed(2)}x
              </span>
              <button
                type="button"
                onClick={() => adjustZoom(-0.25)}
                title="Zoom Out"
                className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-xs font-bold text-slate-200 hover:border-cyan-500/50 hover:text-white"
              >
                −
              </button>
              <button
                type="button"
                onClick={resetZoom}
                title="Reset Zoom (1.0x)"
                className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-[11px] font-mono text-slate-300 hover:border-cyan-500/50 hover:text-white"
              >
                1.0x
              </button>
              <button
                type="button"
                onClick={() => adjustZoom(0.25)}
                title="Zoom In"
                className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-xs font-bold text-slate-200 hover:border-cyan-500/50 hover:text-white"
              >
                +
              </button>
            </div>
          </div>

          <canvas
            ref={canvasRef}
            onWheel={(e) => {
              e.preventDefault();
              adjustZoom(e.deltaY < 0 ? 0.2 : -0.2);
            }}
            onMouseDown={(e) => {
              draggingRef.current = { active: true, lastX: e.clientX, lastY: e.clientY };
            }}
            onMouseMove={(e) => {
              if (!draggingRef.current.active) return;
              const dx = e.clientX - draggingRef.current.lastX;
              const dy = e.clientY - draggingRef.current.lastY;
              draggingRef.current.lastX = e.clientX;
              draggingRef.current.lastY = e.clientY;
              const sensitivity = 0.45 / Math.max(1, zoomRef.current * 0.75);
              rotLonRef.current = (rotLonRef.current + dx * sensitivity) % 360;
              rotLatRef.current = Math.max(-65, Math.min(65, rotLatRef.current - dy * sensitivity));
            }}
            onMouseUp={() => {
              draggingRef.current.active = false;
            }}
            onMouseLeave={() => {
              draggingRef.current.active = false;
            }}
            className="h-[440px] w-full cursor-grab active:cursor-grabbing rounded-lg"
          />

          {focusedProfile && (
            <div className="mt-2 rounded-lg border border-cyan-500/30 bg-slate-900/90 p-3 space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-bold text-cyan-300">
                  {focusedProfile.name} ({focusedProfile.originCountry}) •{' '}
                  <span className="text-slate-300 font-normal">{focusedProfile.teamScope}</span>
                </span>
                <button
                  type="button"
                  onClick={() => setSelectedAptId('all')}
                  className="text-[11px] text-slate-400 hover:text-white underline"
                >
                  Show All Watchlist Items
                </button>
              </div>
              <p className="text-xs text-slate-300">{focusedProfile.summary}</p>
              <div className="flex flex-wrap gap-1.5 pt-1">
                {focusedProfile.ttps.map((ttp) => (
                  <span
                    key={ttp}
                    className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 text-[11px] font-mono text-cyan-200"
                  >
                    {ttp}
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="lg:col-span-5 space-y-3">
          <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-3 space-y-2">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                Active Watchlist ({visibleProfiles.length} Entities)
              </h3>
              {selectedAptId !== 'all' && (
                <button
                  type="button"
                  onClick={() => setSelectedAptId('all')}
                  className="text-[11px] text-cyan-400 hover:underline"
                >
                  Reset Filter
                </button>
              )}
            </div>

            <div className="space-y-2 max-h-[245px] overflow-y-auto pr-1">
              {visibleProfiles.map((profile) => {
                const isSelected = selectedAptId === profile.id;
                const badgeLabel = CATEGORY_META[profile.domain]?.badge || 'WATCH';
                return (
                  <div
                    key={profile.id}
                    className={`rounded-lg border p-2.5 transition flex items-start justify-between gap-2 ${
                      isSelected
                        ? 'border-cyan-400 bg-cyan-500/10'
                        : 'border-slate-800 bg-slate-950/70 hover:border-slate-700'
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => setSelectedAptId(isSelected ? 'all' : profile.id)}
                      className="flex-1 text-left min-w-0"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2 min-w-0">
                          <span
                            className="h-2.5 w-2.5 shrink-0 rounded-full"
                            style={{ backgroundColor: profile.color }}
                          />
                          <span className="text-xs font-semibold text-slate-100 truncate">
                            {profile.name}
                          </span>
                        </div>
                        <span className="shrink-0 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-mono uppercase text-cyan-300">
                          {badgeLabel}
                        </span>
                      </div>
                      <p className="mt-1 text-[11px] text-slate-400 truncate">
                        {profile.teamScope} • {profile.aliases.join(', ')}
                      </p>
                    </button>

                    {profile.isCustom && (
                      <button
                        type="button"
                        onClick={() => {
                          setCustomWatchlist((prev) => prev.filter((item) => item.id !== profile.id));
                          if (selectedAptId === profile.id) setSelectedAptId('all');
                        }}
                        className="text-[11px] text-slate-500 hover:text-rose-400 px-1"
                        title="Delete custom watchlist entry"
                      >
                        ✕
                      </button>
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-3 space-y-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              IP & Traffic Telemetry (Custom Asset Correlation)
            </h3>
            <div className="space-y-1.5 max-h-[225px] overflow-y-auto pr-1">
              {arcs.map((arc) => (
                <div
                  key={arc.id}
                  className={`rounded-lg border px-2.5 py-2 text-[11px] ${
                    arc.isCustomAssetTarget
                      ? 'border-emerald-500/35 bg-emerald-950/20'
                      : 'border-slate-800/90 bg-slate-950/80'
                  }`}
                >
                  <div className="flex items-center justify-between text-slate-200 font-medium gap-2">
                    <span className="truncate">
                      <strong style={{ color: arc.color }}>{arc.aptName}</strong> → {arc.toLabel}
                    </span>
                    <span className="shrink-0 font-mono text-[10px] text-cyan-300">
                      {arc.trafficRate}
                    </span>
                  </div>
                  <div className="mt-0.5 flex items-center justify-between text-slate-400 gap-2">
                    <span className="truncate">{arc.protocol}</span>
                    <code className="shrink-0 text-[10px] text-slate-300">{arc.indicator}</code>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* User & Team Custom Watchlist Studio (POI, Infrastructure, APTs, AI, PQC) */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              User & Team Watchlist Studio (POIs, Infrastructure, APTs & Emerging Threats)
            </h3>
            <p className="text-xs text-slate-400">
              Create custom watchlist profiles for Persons of Interest, rogue ASN/C2 infrastructure, or adversary clusters, assign them to a team scope, and export/import JSON packs across enclaves.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleExportTeamWatchlist}
              className="rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/50 hover:text-white"
            >
              Export Team Watchlist (.json)
            </button>
            <label className="cursor-pointer rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/50 hover:text-white">
              Import Watchlist (.json)
              <input
                type="file"
                accept=".json,application/json"
                onChange={handleImportTeamWatchlist}
                className="hidden"
              />
            </label>
          </div>
        </div>

        <form onSubmit={handleCreateWatchlistEntry} className="grid grid-cols-1 gap-2.5 sm:grid-cols-6">
          <input
            type="text"
            required
            value={wlName}
            onChange={(e) => setWlName(e.target.value)}
            placeholder="Entity / POI / APT name"
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          />

          <select
            value={wlCategory}
            onChange={(e) => setWlCategory(e.target.value as WatchlistCategory)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          >
            <option value="poi">Person of Interest (POI)</option>
            <option value="infra">Infrastructure / ASN / C2</option>
            <option value="apt">APT / Adversary Cluster</option>
            <option value="ai">AI / Model Threat</option>
            <option value="pqc">Post-Quantum / Crypto</option>
          </select>

          <select
            value={wlTeamScope}
            onChange={(e) => setWlTeamScope(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          >
            <option value="Personal Analyst">Personal Analyst</option>
            <option value="SOC / Threat Hunt Team">SOC / Threat Hunt Team</option>
            <option value="DFIR / Incident Command">DFIR / Incident Command</option>
            <option value="AI Security & Red Team">AI Security & Red Team</option>
            <option value="Crypto & Enclave Architecture">Crypto & Enclave Architecture</option>
          </select>

          <input
            type="text"
            value={wlAliases}
            onChange={(e) => setWlAliases(e.target.value)}
            placeholder="Aliases / Handles (comma-sep)"
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          />

          <input
            type="text"
            value={wlIndicators}
            onChange={(e) => setWlIndicators(e.target.value)}
            placeholder="Selectors / IPs / Domains"
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          />

          <select
            value={wlSeverity}
            onChange={(e) => setWlSeverity(e.target.value as 'critical' | 'high' | 'medium')}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          >
            <option value="critical">Severity: Critical</option>
            <option value="high">Severity: High</option>
            <option value="medium">Severity: Medium</option>
          </select>

          <input
            type="text"
            value={wlOriginLabel}
            onChange={(e) => setWlOriginLabel(e.target.value)}
            placeholder="Origin location / ASN label"
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          />

          <div className="flex gap-1.5">
            <input
              type="text"
              value={wlOriginLat}
              onChange={(e) => setWlOriginLat(e.target.value)}
              placeholder="Orig Lat"
              title="Origin Latitude"
              className="w-1/2 rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
            <input
              type="text"
              value={wlOriginLon}
              onChange={(e) => setWlOriginLon(e.target.value)}
              placeholder="Orig Lon"
              title="Origin Longitude"
              className="w-1/2 rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <input
            type="text"
            value={wlTargetLabel}
            onChange={(e) => setWlTargetLabel(e.target.value)}
            placeholder="Target region / asset label"
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          />

          <div className="flex gap-1.5">
            <input
              type="text"
              value={wlTargetLat}
              onChange={(e) => setWlTargetLat(e.target.value)}
              placeholder="Tgt Lat"
              title="Target Latitude"
              className="w-1/2 rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
            <input
              type="text"
              value={wlTargetLon}
              onChange={(e) => setWlTargetLon(e.target.value)}
              placeholder="Tgt Lon"
              title="Target Longitude"
              className="w-1/2 rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <input
            type="text"
            value={wlSummary}
            onChange={(e) => setWlSummary(e.target.value)}
            placeholder="Collection brief / tasking notes"
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          />

          <button
            type="submit"
            className="rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
          >
            Add to Watchlist
          </button>
        </form>

        {wlNotice && (
          <div className="rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-1.5 text-xs text-cyan-200">
            {wlNotice}
          </div>
        )}
      </div>

      {/* Custom Threat-Hunting Asset Mapper */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Custom Threat-Hunting Asset & CIDR Telemetry Map
            </h3>
            <p className="text-xs text-slate-400">
              Register enclave IP ranges, AI inference clusters, or PQC/HSM gateways to correlate live indicator traffic on the globe.
            </p>
          </div>
        </div>

        <form onSubmit={handleAddHuntAsset} className="grid grid-cols-1 gap-2.5 sm:grid-cols-6">
          <input
            type="text"
            required
            value={assetName}
            onChange={(e) => setAssetName(e.target.value)}
            placeholder="Asset name (e.g. Enclave-AI-Core)"
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          />
          <input
            type="text"
            required
            value={assetCidr}
            onChange={(e) => setAssetCidr(e.target.value)}
            placeholder="IP / CIDR (e.g. 10.240.88.0/24)"
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          />
          <select
            value={assetClass}
            onChange={(e) => setAssetClass(e.target.value as ThreatHuntAsset['assetClass'])}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          >
            <option value="AI / LLM Cluster">AI / LLM Cluster</option>
            <option value="PQC / KMS / HSM">PQC / KMS / HSM</option>
            <option value="Enclave Perimeter">Enclave Perimeter</option>
            <option value="ICS / SCADA">ICS / SCADA</option>
          </select>
          <div className="flex gap-1.5">
            <input
              type="text"
              value={assetLat}
              onChange={(e) => setAssetLat(e.target.value)}
              placeholder="Lat"
              title="Latitude"
              className="w-1/2 rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
            <input
              type="text"
              value={assetLon}
              onChange={(e) => setAssetLon(e.target.value)}
              placeholder="Lon"
              title="Longitude"
              className="w-1/2 rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <div className="flex items-center gap-2">
            <input
              type="number"
              min={1}
              value={assetMbps}
              onChange={(e) => setAssetMbps(e.target.value)}
              placeholder="Mbps"
              title="Baseline Traffic (Mbps)"
              className="w-20 rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
            <label className="flex items-center gap-1.5 text-[11px] text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={assetPqcReady}
                onChange={(e) => setAssetPqcReady(e.target.checked)}
                className="rounded border-slate-600 bg-slate-900 text-cyan-500"
              />
              ML-KEM PQC
            </label>
          </div>
          <button
            type="submit"
            className="rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
          >
            Map Hunt Asset
          </button>
        </form>

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-3 pt-1">
          {huntAssets.map((asset) => (
            <div
              key={asset.id}
              className="rounded-lg border border-slate-800 bg-slate-950/80 p-2.5 flex items-center justify-between gap-2 text-xs"
            >
              <div className="min-w-0">
                <div className="font-semibold text-slate-100 truncate">{asset.name}</div>
                <div className="text-[11px] text-slate-400 font-mono">
                  {asset.cidrOrIp} • {asset.baselineMbps} Mbps • {asset.assetClass}
                </div>
                <div className="mt-0.5 text-[10px]">
                  {asset.pqcReady ? (
                    <span className="text-emerald-400">● PQC Hybrid (ML-KEM-768) Active</span>
                  ) : (
                    <span className="text-amber-400">▲ Classical RSA/ECDH (HNDL Watch)</span>
                  )}
                </div>
              </div>
              <button
                type="button"
                onClick={() => setHuntAssets((prev) => prev.filter((a) => a.id !== asset.id))}
                className="text-[11px] text-slate-500 hover:text-rose-400 px-1.5 py-0.5"
                title="Remove asset"
              >
                ✕
              </button>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
