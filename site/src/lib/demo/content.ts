import { href } from '#lib/config/site';
import { formatScore, formatThreshold, percentPosition } from './score';
import { PROFILES, type PolicyTrace } from './profiles';
import { SCENARIOS, getScenario } from './scenarios';
import type { Action, Flow, Scenario, ScenarioId, StepId } from './types';
import { demoPath, defaultState, selectFlow, selectScenario, selectStep } from './url-state';

export interface SummaryField {
  label: string;
  value: string;
  tone?: 'plain' | 'accent' | 'threshold' | 'allow' | 'monitor' | 'log' | 'drop';
  mono?: boolean;
}

export interface HeroTraceView {
  id: 'socks5' | 'https';
  tabLabel: string;
  scenarioId: ScenarioId;
  evidence: string;
  targetLabel: string;
  targetValue: string;
  score: number;
  threshold: number;
  decisionSource: string;
  outcome: Action;
  simulated: boolean;
  explanation: string;
  effect: string;
  trafficHref: string;
  policyHref: string;
}

function scenarioBy(id: ScenarioId): Scenario {
  const scenario = getScenario(id);
  if (!scenario) throw new Error(`Missing scenario ${id}`);
  return scenario;
}

function flowBy(scenarioId: ScenarioId, flowId: string): Flow {
  const flow = scenarioBy(scenarioId).flows.find((item) => item.id === flowId);
  if (!flow) throw new Error(`Missing flow ${scenarioId}/${flowId}`);
  return flow;
}

export function buildHeroTraces(): HeroTraceView[] {
  const socks = scenarioBy('socks5-proxy');
  const socksFlow = flowBy('socks5-proxy', 'socks5');
  const https = scenarioBy('normal-https');
  const httpsFlow = flowBy('normal-https', 'tls');

  const socksState = selectStep(selectFlow(selectScenario(defaultState(), 'socks5-proxy'), 'socks5'), 'traffic');
  const socksPolicy = selectStep(socksState, 'policy');
  const httpsState = selectStep(selectFlow(selectScenario(defaultState(), 'normal-https'), 'tls'), 'traffic');
  const httpsPolicy = selectStep(httpsState, 'policy');
  const threshold = PROFILES.default.autoBlockThreshold;

  return [
    {
      id: 'socks5',
      tabLabel: 'SOCKS5',
      scenarioId: 'socks5-proxy',
      evidence: socksFlow.observation,
      targetLabel: 'Requested target',
      targetValue: socksFlow.requestedTarget ?? 'example.com:443',
      score: socksFlow.facts.proxyScore ?? 0,
      threshold,
      decisionSource: socksFlow.trace.decisionSource,
      outcome: socksFlow.trace.action,
      simulated: true,
      explanation: 'Axion evaluated the rule in monitor mode. No packets were dropped.',
      effect: 'No packets were dropped.',
      trafficHref: demoPath(socksState),
      policyHref: demoPath(socksPolicy)
    },
    {
      id: 'https',
      tabLabel: 'Normal HTTPS',
      scenarioId: 'normal-https',
      evidence: httpsFlow.observation,
      targetLabel: 'SNI',
      targetValue: httpsFlow.sni ?? 'www.example.com',
      score: httpsFlow.facts.proxyScore ?? 0,
      threshold,
      decisionSource: httpsFlow.trace.decisionSource,
      outcome: httpsFlow.trace.action,
      simulated: false,
      explanation: 'The handshake reveals a hostname. This example contains no direct proxy evidence.',
      effect: 'No packets were dropped.',
      trafficHref: demoPath(httpsState),
      policyHref: demoPath(httpsPolicy)
    }
  ];
}

export function policyHeading(trace: PolicyTrace): string {
  return `Why did Axion choose ${trace.action}?`;
}

export function policyDescription(flow: Flow, scenario: Scenario, trace: PolicyTrace): string {
  if (scenario.id === 'socks5-proxy') {
    return 'The request names a proxy target. Its score exceeds the default threshold.';
  }
  if (scenario.id === 'http-connect') {
    return 'The CONNECT request names a tunnel target. Its proxy confidence exceeds the default auto-block threshold.';
  }
  if (scenario.id === 'vless-trojan') {
    return flow.id === 'vless'
      ? 'The plaintext VLESS header is valid proxy evidence. Its score crosses the auto-block threshold.'
      : 'The plaintext Trojan header is valid proxy evidence. Its score crosses the auto-block threshold.';
  }
  if (scenario.id === 'normal-https') {
    return 'No explicit rule matched and the proxy score stays below the auto-block threshold, so the policy default allows the flow.';
  }
  if (scenario.id === 'dns-http') {
    return flow.id === 'dns'
      ? 'The explicit rule demo-monitor-dns matches the DNS classification and records a monitor event.'
      : 'The explicit rule demo-monitor-http matches the HTTP/1 classification and records a monitor event.';
  }
  if (scenario.id === 'traffic-enforcement') {
    switch (flow.id) {
      case 'tls':
        return 'The explicit ALLOW rule allow-trusted-https matches SNI www.example.com and runs before other rules because allow_overrides is enabled.';
      case 'dns':
        return 'The explicit rule monitor-dns-queries matches the DNS category. Higher-priority rules do not match this flow.';
      case 'http':
        return 'The explicit rule log-http-requests matches HTTP/1 on port 80. Higher-priority rules do not match this flow.';
      default:
        return 'The explicit rule drop-plaintext-proxies matches the proxy-category finding. The DROP verdict is simulated in monitor mode.';
    }
  }
  if (scenario.id === 'mixed-traffic') {
    switch (flow.id) {
      case 'tls':
        return 'No explicit rule matches the TLS flow and its proxy score is 0.00, so the policy default allows it.';
      case 'dns':
      case 'fragmented-dns':
        return 'The explicit rule mixed-monitor-dns matches the DNS category. The DROP rule for proxies does not match.';
      case 'http':
        return 'The explicit rule mixed-log-http matches HTTP/1 on port 80. Higher-priority rules do not match.';
      default:
        return 'The explicit rule mixed-drop-proxies matches the proxy-category finding. The DROP verdict is simulated in monitor mode.';
    }
  }
  return trace.winner.kind === 'default'
    ? 'No explicit rule or built-in check matched, so the policy default applies.'
    : `The rule ${trace.decisionSource} matched this flow.`;
}

export function policySummaryFields(flow: Flow, trace: PolicyTrace, threshold: number): SummaryField[] {
  const score = flow.facts.proxyScore;
  const thirdField: SummaryField =
    trace.winner.kind === 'explicit'
      ? { label: 'Matched rule', value: trace.matchedRule ?? trace.decisionSource, mono: true }
      : { label: 'Auto-block threshold', value: formatThreshold(threshold), tone: 'threshold', mono: true };
  if (flow.requestedTarget && score !== null) {
    return [
      { label: 'Requested target', value: flow.requestedTarget, mono: true },
      { label: 'Proxy confidence', value: formatScore(score), tone: 'accent', mono: true },
      thirdField
    ];
  }
  if (flow.sni && score !== null) {
    return [
      { label: 'SNI', value: flow.sni, mono: true },
      { label: 'Proxy score', value: formatScore(score), tone: 'accent', mono: true },
      thirdField
    ];
  }
  if (flow.http) {
    return [
      { label: 'Observed request', value: `${flow.http.method} ${flow.http.target} · Host ${flow.http.host}`, mono: true },
      { label: 'Protocol', value: flow.protocol, mono: true },
      { label: 'Action', value: trace.action, tone: actionTone(trace.action), mono: true }
    ];
  }
  if (flow.dnsName) {
    if (flow.fixture.fragmentOffsetsBytes) {
      return [
        { label: 'Observed name', value: `${flow.dnsName} · ${flow.dnsQtype ?? 'A'} record`, mono: true },
        {
          label: 'Fragments',
          value: `${flow.fixture.frames} frames · offsets ${flow.fixture.fragmentOffsetsBytes.join(' → ')}`,
          mono: true
        },
        { label: 'Action', value: trace.action, tone: actionTone(trace.action), mono: true }
      ];
    }
    return [
      { label: 'Observed name', value: `${flow.dnsName} · ${flow.dnsQtype ?? 'A'} record`, mono: true },
      { label: 'Protocol', value: flow.protocol, mono: true },
      { label: 'Action', value: trace.action, tone: actionTone(trace.action), mono: true }
    ];
  }
  return [
    { label: 'Observed', value: flow.observation, mono: true },
    { label: 'Matched decision', value: trace.decisionSource, mono: true },
    { label: 'Action', value: trace.action, tone: actionTone(trace.action), mono: true }
  ];
}

export function actionTone(action: Action): 'allow' | 'monitor' | 'log' | 'drop' {
  switch (action) {
    case 'ALLOW':
      return 'allow';
    case 'MONITOR':
      return 'monitor';
    case 'LOG':
      return 'log';
    case 'DROP':
      return 'drop';
  }
}

export interface EvidenceContent {
  observedTitle: string;
  observedFields: string[];
  derivedRows: Array<{ label: string; value: string; tone?: SummaryField['tone']; mono?: boolean }>;
  notes: string[];
  showScore: boolean;
  score: number | null;
  threshold: number;
  scorePosition: string;
  thresholdPosition: string;
}

export function evidenceContent(flow: Flow, scenario: Scenario): EvidenceContent {
  const profile = PROFILES[scenario.profileId];
  const score = flow.facts.proxyScore;
  const observedFields = [...flow.fixture.fields];
  const derivedRows: EvidenceContent['derivedRows'] = [
    { label: 'Observation', value: flow.observation, mono: true },
    { label: 'Protocol classification', value: flow.facts.protocols.join(', '), mono: true },
    { label: 'Category', value: flow.facts.categories.join(', '), mono: true }
  ];
  const categoryScoreEntries = Object.entries(flow.facts.categoryScores ?? {});
  if (categoryScoreEntries.length > 0) {
    derivedRows.push({
      label: 'Category scores',
      value: categoryScoreEntries.map(([category, value]) => `${category} ${formatScore(value)}`).join(' · '),
      mono: true
    });
  }
  derivedRows.push({
    label: 'Proxy confidence',
    value: score === null ? 'Not supplied — no proxy-category finding' : formatScore(score),
    tone: score === null ? 'plain' : 'accent',
    mono: score !== null
  });
  if (score !== null) {
    derivedRows.push({
      label: 'Auto-block threshold',
      value: formatThreshold(profile.autoBlockThreshold),
      tone: 'threshold',
      mono: true
    });
  }
  if (scenario.supportsCompareHttp && flow.id === 'http') {
    derivedRows.push({
      label: 'Enforcement example action',
      value: `${flow.compareTrace?.action ?? 'LOG'} via ${flow.compareTrace?.matchedRule ?? 'log-http-requests'}`,
      mono: false
    });
  }
  const notes: string[] = [];
  notes.push('Observed fields are read from the committed fixture bytes. Scores are derived by the classifier, not captured fields.');
  notes.push(`Limitation: ${flow.fixture.limitation}`);
  if (flow.facts.proxyScore === null) {
    notes.push(
      'No proxy score is supplied for this observation. Missing proxy evidence is shown as “Not supplied”, never as a zero proxy score.'
    );
  }
  if (flow.id === 'tls') {
    notes.push(
      'TLS protocol recognition can reach 0.99, but that is metadata confidence and not a proxy score. The weak REALITY-style hypothesis on this benign fixture stays below the monitor threshold.'
    );
  }
  if (flow.id === 'http' || flow.id === 'dns' || flow.id === 'fragmented-dns') {
    notes.push('The monitor/log rule matches protocol or DNS metadata; it does not imply proxy use or malicious intent.');
  }
  if (flow.protocol === 'xray-vless' || flow.protocol === 'trojan-plaintext') {
    notes.push('These fields are only visible because this fixture carries the proxy header in plaintext. TLS-wrapped variants are not decrypted.');
  }
  if (flow.fixture.fragmentOffsetsBytes) {
    notes.push(
      `Fragment arrival order is ${flow.fixture.fragmentOffsetsBytes.join(' → ')} (byte offsets). The later fragment at offset 0 completes one DNS query; frame bytes are ${flow.fixture.capturedFrameBytes.join(' B and ')} B.`
    );
  }
  if (scenario.id === 'normal-https' || scenario.id === 'traffic-enforcement' && flow.id === 'tls') {
    notes.push('Application data inside TLS remains encrypted and is not inspected or represented as readable.');
  }
  if (flow.id === 'socks5') {
    notes.push('The observed server socket 198.51.100.108:1080 is separate from the target requested inside the handshake: example.com:443.');
  }
  return {
    observedTitle: 'Observed from the fixture',
    observedFields,
    derivedRows,
    notes,
    showScore: score !== null,
    score,
    threshold: profile.autoBlockThreshold,
    scorePosition: score !== null ? percentPosition(score) : '0%',
    thresholdPosition: percentPosition(profile.autoBlockThreshold)
  };
}

export interface EffectContent {
  statusTitle: string;
  lead: string;
  bullets: string[];
  guide: { href: string; label: string };
  secondaryGuide: { href: string; label: string };
  extraNote?: string;
}

export function effectContent(flow: Flow, scenario: Scenario, trace: PolicyTrace): EffectContent {
  let lead: string;
  switch (trace.action) {
    case 'DROP':
      lead = 'The policy decided DROP, and this monitor-only example did not discard any packet. The DROP verdict is simulated.';
      break;
    case 'ALLOW':
      lead = 'The policy allowed the flow. No packets were dropped and passive monitoring never modified traffic.';
      break;
    case 'MONITOR':
      lead = 'The monitor rule recorded an event and accepted the packet. No packets were dropped.';
      break;
    case 'LOG':
      lead = 'The log rule recorded an event and accepted the packet. No packets were dropped.';
      break;
  }
  const bullets = [
    `Recorded outcome: ${trace.decisionSource} → ${trace.action}${trace.action === 'DROP' ? ' (simulated)' : ''}. The demo engine runs in monitor mode with can_enforce = false.`,
    'Only configured inline NFQUEUE enforcement with dry run off can discard matching packets. Passive monitoring and offline analysis never drop traffic.',
    'Classification can occur after earlier packets have passed: NFQUEUE verdicts are per packet, so initial fragments or first payload packets may already be accepted.',
    `Limitation: ${flow.fixture.limitation}`
  ];
  if (scenario.id === 'vless-trojan') {
    bullets.push('Plaintext requirement: only visible VLESS or Trojan headers produce these fields. TLS-wrapped sessions stay opaque.');
  }
  if (scenario.id === 'socks5-proxy') {
    bullets.push('The requested target example.com:443 is carried inside the SOCKS5 handshake; the TCP server socket is 198.51.100.108:1080.');
  }
  if (flow.fixture.fragmentOffsetsBytes) {
    bullets.push('Fragment order: the fragment at byte offset 32 arrived first and offset 0 arrived second, yielding one reassembled DNS query.');
  }
  if (flow.id === 'tls') {
    bullets.push('TLS application payloads remain encrypted. Axion reports handshake metadata only.');
  }

  const guideMap: Record<string, { href: string; label: string }> = {
    tls: { href: '/docs/detection/#tls', label: 'Detection guide: TLS' },
    dns: { href: '/docs/detection/#dns', label: 'Detection guide: DNS' },
    'fragmented-dns': { href: '/docs/detection/#dns', label: 'Detection guide: DNS' },
    http: { href: '/docs/detection/#http11-connect-websocket', label: 'Detection guide: HTTP/1.1, CONNECT, WebSocket' },
    socks5: { href: '/docs/detection/#socks44a-and-socks5', label: 'Detection guide: SOCKS4/4a and SOCKS5' },
    connect: { href: '/docs/detection/#http11-connect-websocket', label: 'Detection guide: HTTP/1.1, CONNECT, WebSocket' },
    vless: { href: '/docs/detection/#plaintext-vless', label: 'Detection guide: Plaintext VLESS' },
    trojan: { href: '/docs/detection/#plaintext-trojan', label: 'Detection guide: Plaintext Trojan' }
  };
  const guide = guideMap[flow.id] ?? { href: '/docs/detection/', label: 'Detection methodology guide' };
  const secondaryGuide = {
    href: '/docs/deployment/',
    label: 'Deployment guide: capabilities and inline NFQUEUE'
  };
  return {
    statusTitle: 'No packets were dropped.',
    lead,
    bullets,
    guide: { href: href(guide.href), label: guide.label },
    secondaryGuide: { href: href(secondaryGuide.href), label: secondaryGuide.label },
    extraNote:
      scenario.id === 'mixed-traffic'
        ? 'Mixed replay is synthetic and deterministic; rates would only describe local playback, not Internet traffic.'
        : undefined
  };
}

export function trafficObservations(flow: Flow, scenario: Scenario): string[] {
  const notes: string[] = [];
  if (flow.id === 'socks5') {
    notes.push(
      'The observed TCP connection ends at the SOCKS5 server socket 198.51.100.108:1080. The client requested example.com:443 inside the handshake, not as the TCP destination.'
    );
  }
  if (flow.id === 'connect') {
    notes.push(
      'The TCP server socket is 198.51.100.50:8080. The CONNECT request names example.com:443 as the tunnel target; bytes inside the tunnel are not shown.'
    );
  }
  if (flow.fixture.fragmentOffsetsBytes) {
    notes.push(
      `Two IPv4 fragments arrive out of order: offset ${flow.fixture.fragmentOffsetsBytes[0]} first (${flow.fixture.capturedFrameBytes[0]} B), then offset ${flow.fixture.fragmentOffsetsBytes[1]} second (${flow.fixture.capturedFrameBytes[1]} B).`
    );
  }
  if (flow.protocol === 'xray-vless' || flow.protocol === 'trojan-plaintext') {
    notes.push('This fixture carries the proxy handshake in plaintext; TLS-wrapped versions would not expose these bytes.');
  }
  notes.push(`Captured frame bytes: ${flow.fixture.capturedFrameBytes.join(' B, ')} B across ${flow.fixture.frames} frame${flow.fixture.frames === 1 ? '' : 's'}. These are frame lengths, not a rate or timeline.`);
  if (scenario.id === 'mixed-traffic') {
    notes.push('Mixed Traffic interleaves the fixture families in repository order; it is a synthetic replay, not sampled Internet traffic.');
  }
  return notes;
}

export function stepAnnouncement(scenario: Scenario, flow: Flow | null, step: StepId): string {
  const stepNumber = ['traffic', 'evidence', 'policy', 'effect'].indexOf(step) + 1;
  const names: Record<StepId, string> = {
    traffic: 'Traffic',
    evidence: 'Evidence',
    policy: 'Policy',
    effect: 'Network effect'
  };
  const flowPart = flow ? ` ${flow.shortLabel} flow.` : '';
  let headline = scenario.title;
  if (step === 'policy' && flow) headline = policyHeading(flow.trace);
  if (step === 'effect') headline = 'Network effect: no packets were dropped.';
  if (step === 'evidence') headline = `Evidence for ${flow ? flow.observation : scenario.title}.`;
  if (step === 'traffic') headline = `${scenario.title}.`;
  return `Step ${stepNumber} of 4, ${names[step]}.${flowPart} ${headline}`;
}

export interface HttpComparisonModel {
  request: { client: string; server: string; method: string; target: string; version: string; host: string };
  flowId: string;
  profiles: {
    inspection: { key: 'inspection'; label: string; shortLabel: string; rule: string; action: Action; effect: string; reason: string };
    enforcement: { key: 'enforcement'; label: string; shortLabel: string; rule: string; action: Action; effect: string; reason: string };
  };
}

export function buildHttpComparisonModel(): HttpComparisonModel {
  const scenario = scenarioBy('dns-http');
  const flow = flowBy('dns-http', 'http');
  if (!flow.http) throw new Error('HTTP comparison requires the HTTP flow.');
  const inspectionRule = flow.trace.matchedRule ?? 'demo-monitor-http';
  const enforcementRule = flow.compareTrace?.matchedRule ?? 'log-http-requests';
  return {
    request: {
      client: flow.fixture.client,
      server: flow.fixture.server,
      method: flow.http.method,
      target: flow.http.target,
      version: flow.http.version,
      host: flow.http.host
    },
    flowId: flow.id,
    profiles: {
      inspection: {
        key: 'inspection',
        label: 'Inspection',
        shortLabel: 'Inspection profile',
        rule: inspectionRule,
        action: flow.trace.action,
        effect: 'No packets dropped',
        reason: `Matches protocol http1 (priority 90) in the Inspection demo policy → ${flow.trace.action}.`
      },
      enforcement: {
        key: 'enforcement',
        label: 'Enforcement example',
        shortLabel: 'Enforcement example profile',
        rule: enforcementRule,
        action: flow.compareTrace?.action ?? 'LOG',
        effect: 'No packets dropped',
        reason: `Earlier ALLOW, proxy and DNS rules miss; matches HTTP/1 on port 80 (priority 60) → ${flow.compareTrace?.action ?? 'LOG'}.`
      }
    }
  };
}

export const HTTP_COMPARISON = buildHttpComparisonModel();

export function compareDemoPath(scenarioId: ScenarioId, options: { flow?: string; step?: StepId; compare?: boolean; profile?: 'inspection' | 'enforcement' } = {}): string {
  let state = selectScenario(defaultState(), scenarioId);
  if (options.flow) state = selectFlow(state, options.flow);
  if (options.step) state = selectStep(state, options.step);
  if (options.compare) {
    state = { ...state, compare: true, compareProfile: options.profile === 'enforcement' ? 'enforcement' : 'inspection' };
  }
  return demoPath(state);
}

export function allScenarioCountLabel(): string {
  return String(SCENARIOS.length).padStart(2, '0');
}

export const GUIDE_LINKS = {
  architecture: href('/docs/architecture/'),
  console: href('/docs/console/'),
  deployment: href('/docs/deployment/'),
  detection: href('/docs/detection/'),
  rules: href('/docs/rules/'),
  demos: href('/docs/demos/'),
  testing: href('/docs/testing/'),
  development: href('/docs/development/'),
  upgrading: href('/docs/upgrading/'),
  contributing: 'https://github.com/braydos-h/Axion/blob/main/CONTRIBUTING.md'
} as const;
