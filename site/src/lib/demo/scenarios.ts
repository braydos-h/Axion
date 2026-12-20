import rawData from '../../../data/scenarios.json';
import { PROFILES, evaluateProfile, profileIdForLabel, type PolicyTrace } from './profiles';
import type { Action, FixtureInfo, Flow, FlowFacts, ProfileId, Scenario, ScenarioId } from './types';

interface RawExample {
  fixture: string;
  expectedAction: Action;
  matchedRule: string | null;
  blocked: boolean;
}

interface RawScenario {
  id: ScenarioId;
  title: string;
  profile: string;
  examples: RawExample[];
}

interface RawScenariosFile {
  schemaVersion: number;
  kind: string;
  provenance: string;
  conventions: string[];
  autoBlockThreshold: number;
  monitorThreshold: number;
  fixtures: Record<string, FixtureInfo>;
  scenarios: RawScenario[];
}

const data = rawData as unknown as RawScenariosFile;

export const GUIDED_EXAMPLE_PROVENANCE = data.provenance;
export const AUTOMATIC_BLOCK_THRESHOLD = data.autoBlockThreshold;
export const MONITOR_THRESHOLD = data.monitorThreshold;

interface FlowMeta {
  id: string;
  shortLabel: string;
  label: string;
  protocols: string[];
  categories: string[];
  categoryScores: Record<string, number>;
  sni?: string;
  dnsName?: string;
  dnsQtype?: string;
  http?: { method: string; target: string; host: string; version: string };
  requestedTarget?: string;
  securityScore: number;
}

const SCENARIO_FLOW_IDS: Record<ScenarioId, string[]> = {
  'normal-https': ['tls'],
  'socks5-proxy': ['socks5'],
  'http-connect': ['connect'],
  'vless-trojan': ['vless', 'trojan'],
  'dns-http': ['dns', 'http'],
  'traffic-enforcement': ['tls', 'dns', 'http', 'socks5', 'connect'],
  'mixed-traffic': ['tls', 'dns', 'http', 'socks5', 'connect', 'vless', 'trojan', 'fragmented-dns']
};

const SCENARIO_EXTRA: Record<
  ScenarioId,
  { order: number; railLabel: string; tagline: string; description: string; whatToNotice: string }
> = {
  'normal-https': {
    order: 1,
    railLabel: 'Normal HTTPS',
    tagline: 'A TLS ClientHello is ordinary traffic, not a proxy verdict.',
    description:
      'Replays a deterministic TLS 1.3 ClientHello. Axion parses the visible handshake metadata without decrypting application data, and the default policy allows the flow.',
    whatToNotice:
      'The handshake reveals SNI www.example.com and ALPN h2 / http/1.1, while the application payload stays encrypted. A TLS recognition score is not a proxy score.'
  },
  'socks5-proxy': {
    order: 2,
    railLabel: 'SOCKS5 proxy',
    tagline: 'A complete plaintext SOCKS5 request is direct proxy evidence.',
    description:
      'Replays a complete plaintext SOCKS5 CONNECT request for example.com:443. The request names a proxy target, scores 0.97 in the proxy category and crosses the built-in 0.92 threshold.',
    whatToNotice:
      'The TCP server socket 198.51.100.108:1080 is not the destination the client asked for. The requested target example.com:443 is carried inside the SOCKS5 handshake.'
  },
  'http-connect': {
    order: 3,
    railLabel: 'HTTP CONNECT',
    tagline: 'A CONNECT request exposes a proxy tunnel handshake.',
    description:
      'Replays an HTTP CONNECT request for example.com:443. Axion parses the request line and headers, records the tunnel target and classifies the CONNECT handshake as direct proxy evidence.',
    whatToNotice:
      'The CONNECT header block is observable and scores 0.97 in the proxy category. Traffic carried inside the tunnel remains opaque.'
  },
  'vless-trojan': {
    order: 4,
    railLabel: 'VLESS and Trojan',
    tagline: 'Plaintext fallback headers are parsed field by field.',
    description:
      'Replays two plaintext proxy fixtures. Axion validates the VLESS header fields and the Trojan password-hash layout only when those bytes are visible in cleartext.',
    whatToNotice:
      'Both flows are simulated DROP decisions through builtin:auto-block-proxy. TLS-wrapped VLESS and Trojan do not expose these fields and are not decrypted.'
  },
  'dns-http': {
    order: 5,
    railLabel: 'DNS and HTTP',
    tagline: 'Real names, hosts, methods and query types from cleartext protocols.',
    description:
      'Replays a cleartext DNS query and an HTTP GET. Demo-only monitor rules surface their metadata as events without implying that the traffic is malicious or dropping it.',
    whatToNotice:
      'Neither observation supplies a proxy score, so no proxy threshold applies. The HTTP flow also supports the Inspection vs Enforcement comparison.'
  },
  'traffic-enforcement': {
    order: 6,
    railLabel: 'Traffic enforcement',
    tagline: 'Explicit ALLOW, MONITOR, LOG and DROP rules in one policy.',
    description:
      'Replays five fixtures through an explicit demo policy: TLS, DNS, HTTP, SOCKS5 and HTTP CONNECT. The real rule engine selects an allow, monitor, log or drop outcome, and every drop stays simulated in monitor mode.',
    whatToNotice:
      'allow-trusted-https runs before other rules because allow_overrides is on. drop-plaintext-proxies matches both proxy fixtures, while DNS and HTTP match their own monitor/log rules.'
  },
  'mixed-traffic': {
    order: 7,
    railLabel: 'Mixed traffic',
    tagline: 'All fixture families through one mixed policy.',
    description:
      'Replays eight labelled fixtures in a stable interleaved order, including an out-of-order IPv4-fragmented DNS exchange, through one mixed rule set with protocol and action filters.',
    whatToNotice:
      'The fragmented DNS exchange arrives with the fragment at byte offset 32 first and offset 0 second, yet reassembles into one DNS query. Proxy fixtures match mixed-drop-proxies; DNS and HTTP match their own rules; TLS falls through to the policy default.'
  }
};

function fixtureMeta(fixtureFile: string, flowId: string): FlowMeta {
  const base = {
    id: flowId,
    categoryScores: {} as Record<string, number>,
    securityScore: 0
  };
  switch (fixtureFile) {
    case 'benign_tls.pcap':
    case 'benign_tls.pcapng':
      return {
        ...base,
        shortLabel: 'TLS',
        label: 'TLS 1.3 ClientHello',
        protocols: ['tls'],
        categories: ['encrypted'],
        categoryScores: { encrypted: 0.99 },
        sni: 'www.example.com',
        securityScore: 0.28
      };
    case 'benign_dns.pcap':
      return {
        ...base,
        shortLabel: 'DNS',
        label: 'DNS question',
        protocols: ['dns'],
        categories: ['dns'],
        categoryScores: { dns: 0.97 },
        dnsName: 'www.example.com',
        dnsQtype: 'A'
      };
    case 'benign_http.pcap':
      return {
        ...base,
        shortLabel: 'HTTP',
        label: 'HTTP/1.1 request',
        protocols: ['http1'],
        categories: ['http'],
        http: { method: 'GET', target: '/', host: 'example.com', version: 'HTTP/1.1' }
      };
    case 'proxy_socks5.pcap':
      return {
        ...base,
        shortLabel: 'SOCKS5',
        label: 'SOCKS5 CONNECT request',
        protocols: ['socks5'],
        categories: ['proxy'],
        categoryScores: { proxy: 0.97 },
        requestedTarget: 'example.com:443'
      };
    case 'proxy_http_connect.pcap':
      return {
        ...base,
        shortLabel: 'CONNECT',
        label: 'HTTP CONNECT request',
        protocols: ['http-connect'],
        categories: ['proxy'],
        categoryScores: { proxy: 0.97 },
        requestedTarget: 'example.com:443'
      };
    case 'proxy_vless_plaintext.pcap':
      return {
        ...base,
        shortLabel: 'VLESS',
        label: 'Plaintext VLESS request',
        protocols: ['xray-vless'],
        categories: ['proxy'],
        categoryScores: { proxy: 0.95 },
        requestedTarget: 'example.com:443'
      };
    case 'proxy_trojan_plaintext.pcap':
      return {
        ...base,
        shortLabel: 'Trojan',
        label: 'Plaintext Trojan request',
        protocols: ['trojan-plaintext'],
        categories: ['proxy'],
        categoryScores: { proxy: 0.97 },
        requestedTarget: 'example.com:443'
      };
    case 'ipv4_fragmented_dns.pcap':
      return {
        ...base,
        shortLabel: 'Fragmented DNS',
        label: 'Fragmented DNS query',
        protocols: ['dns'],
        categories: ['dns'],
        categoryScores: { dns: 0.97 },
        dnsName: 'www.example.com',
        dnsQtype: 'A'
      };
    default:
      throw new Error(`Unknown fixture ${fixtureFile}`);
  }
}

function portsFor(fixture: FixtureInfo): number[] {
  const parse = (endpoint: string): number | null => {
    const idx = endpoint.lastIndexOf(':');
    if (idx === -1) return null;
    const port = Number(endpoint.slice(idx + 1));
    return Number.isInteger(port) && port > 0 && port <= 65535 ? port : null;
  };
  const ports = [parse(fixture.client), parse(fixture.server)].filter((port): port is number => port !== null);
  return Array.from(new Set(ports));
}

function buildFlows(rawScenario: RawScenario, profileId: ProfileId): Flow[] {
  const ids = SCENARIO_FLOW_IDS[rawScenario.id];
  if (!ids || ids.length !== rawScenario.examples.length) {
    throw new Error(`Flow id list mismatch for scenario ${rawScenario.id}`);
  }
  const profile = PROFILES[profileId];
  return rawScenario.examples.map((example, index) => {
    const fixture = data.fixtures[example.fixture];
    if (!fixture) throw new Error(`Missing fixture ${example.fixture}`);
    const meta = fixtureMeta(example.fixture, ids[index]);
    const facts: FlowFacts = {
      proxyScore: fixture.proxyScore,
      protocols: meta.protocols,
      categories: meta.categories,
      categoryScores: meta.categoryScores,
      ports: portsFor(fixture),
      sni: meta.sni ?? null,
      securityScore: meta.securityScore
    };
    const trace: PolicyTrace = evaluateProfile(profile, facts);
    if (trace.action !== example.expectedAction || trace.matchedRule !== example.matchedRule) {
      throw new Error(
        `Demo trace mismatch for ${rawScenario.id}/${meta.id}: computed ${trace.action} (${trace.matchedRule}) vs expected ${example.expectedAction} (${example.matchedRule})`
      );
    }
    const flow: Flow = {
      id: meta.id,
      fixtureFile: example.fixture,
      fixture,
      label: meta.label,
      shortLabel: meta.shortLabel,
      observation: fixture.observation,
      protocol: fixture.protocol,
      requestedTarget: meta.requestedTarget,
      sni: meta.sni,
      dnsName: meta.dnsName,
      dnsQtype: meta.dnsQtype,
      http: meta.http,
      facts,
      expectedAction: example.expectedAction,
      expectedMatchedRule: example.matchedRule,
      blocked: false,
      action: trace.action,
      matchedRule: trace.matchedRule,
      trace
    };
    if (rawScenario.id === 'dns-http' && meta.id === 'http') {
      flow.compareTrace = evaluateProfile(PROFILES.enforcement, facts);
      if (flow.compareTrace.action !== 'LOG' || flow.compareTrace.matchedRule !== 'log-http-requests') {
        throw new Error('HTTP enforcement comparison trace mismatch.');
      }
    }
    return flow;
  });
}

export const SCENARIOS: Scenario[] = data.scenarios
  .map((rawScenario) => {
    const extra = SCENARIO_EXTRA[rawScenario.id];
    if (!extra) throw new Error(`Missing scenario extras for ${rawScenario.id}`);
    const profileId = profileIdForLabel(rawScenario.profile);
    const flows = buildFlows(rawScenario, profileId);
    const scenario: Scenario = {
      id: rawScenario.id,
      number: String(extra.order).padStart(2, '0'),
      order: extra.order,
      title: rawScenario.title,
      railLabel: extra.railLabel,
      profileId,
      profileLabel: PROFILES[profileId].label,
      tagline: extra.tagline,
      description: extra.description,
      flows,
      isMultiFlow: flows.length > 1,
      supportsCompareHttp: rawScenario.id === 'dns-http',
      supportsFilters: rawScenario.id === 'mixed-traffic',
      whatToNotice: extra.whatToNotice
    };
    return scenario;
  })
  .sort((a, b) => a.order - b.order);

export const DEFAULT_SCENARIO_ID: ScenarioId = 'socks5-proxy';
export const SCENARIO_IDS: ScenarioId[] = SCENARIOS.map((scenario) => scenario.id);

export function getScenario(id: string | null | undefined): Scenario | undefined {
  if (!id) return undefined;
  return SCENARIOS.find((scenario) => scenario.id === id);
}

export function getFlow(scenario: Scenario, flowId: string | null | undefined): Flow | undefined {
  if (!flowId) return undefined;
  return scenario.flows.find((flow) => flow.id === flowId);
}

export function getScenarioByNumber(number: string): Scenario | undefined {
  return SCENARIOS.find((scenario) => scenario.number === number);
}

export function nextScenario(scenarioId: ScenarioId): Scenario {
  const index = SCENARIOS.findIndex((scenario) => scenario.id === scenarioId);
  return SCENARIOS[(index + 1) % SCENARIOS.length];
}

export const FILTER_ACTIONS: Action[] = ['ALLOW', 'MONITOR', 'LOG', 'DROP'];

export function filterProtocolOptions(scenario: Scenario): string[] {
  const seen: string[] = [];
  for (const flow of scenario.flows) {
    if (!seen.includes(flow.protocol)) seen.push(flow.protocol);
  }
  return seen;
}

export function filterActionOptions(scenario: Scenario): Action[] {
  const present = new Set(scenario.flows.map((flow) => flow.action));
  return FILTER_ACTIONS.filter((action) => present.has(action));
}

export function flowDescription(flow: Flow): string {
  return `${flow.label} from ${flow.fixture.client} to ${flow.fixture.server} (${flow.fixture.protocol}).`;
}

export function allFixtures(): FixtureInfo[] {
  return Object.values(data.fixtures);
}

export const guidedExample = {
  kind: data.kind,
  schemaVersion: data.schemaVersion,
  provenance: data.provenance
} as const;
