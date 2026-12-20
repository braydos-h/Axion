import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import rawScenarios from '../../data/scenarios.json';
import { basePath } from '#lib/config/site';
import {
  AUTOMATIC_BLOCK_THRESHOLD,
  DEFAULT_SCENARIO_ID,
  FILTER_ACTIONS,
  MONITOR_THRESHOLD,
  SCENARIOS,
  allFixtures,
  filterActionOptions,
  filterProtocolOptions,
  getFlow,
  getScenario,
  getScenarioByNumber,
  nextScenario
} from '#lib/demo/scenarios';
import { PROFILES, evaluateProfile, orderedRules, ruleMatches } from '#lib/demo/profiles';
import type { FlowFacts } from '#lib/demo/types';
import {
  canonicalSearch,
  clearFilters,
  compareTargetFor,
  compareWithScenario,
  defaultState,
  demoPath,
  filteredFlows,
  isDefaultState,
  reconcileState,
  restartScenario,
  selectFlow,
  selectScenario,
  selectStep,
  selectedFlow,
  serializeDemoState,
  setCompare,
  setCompareProfile,
  setFilters,
  stateFromSearch
} from '#lib/demo/url-state';
import {
  HTTP_COMPARISON,
  buildHeroTraces,
  compareDemoPath,
  effectContent,
  evidenceContent,
  policyDescription,
  policyHeading,
  policySummaryFields,
  stepAnnouncement,
  trafficObservations
} from '#lib/demo/content';
import {
  clamp01,
  formatFrameBytes,
  formatScore,
  formatThreshold,
  percentPosition
} from '#lib/demo/score';

const B = basePath;

describe('companion scenario data', () => {
  it('keeps the seven repository scenarios in order with full titles', () => {
    expect(SCENARIOS).toHaveLength(7);
    expect(SCENARIOS.map((s) => s.id)).toEqual(rawScenarios.scenarios.map((s) => s.id));
    expect(SCENARIOS.map((s) => s.title)).toEqual(rawScenarios.scenarios.map((s) => s.title));
    expect(SCENARIOS.map((s) => s.number)).toEqual(['01', '02', '03', '04', '05', '06', '07']);
    expect(DEFAULT_SCENARIO_ID).toBe('socks5-proxy');
    expect(AUTOMATIC_BLOCK_THRESHOLD).toBe(0.92);
    expect(MONITOR_THRESHOLD).toBe(0.5);
    expect(nextScenario('mixed-traffic').id).toBe('normal-https');
    expect(getScenarioByNumber('04')?.id).toBe('vless-trojan');
  });

  it('maps every flow to the fixture and expected decision in scenarios.json', () => {
    for (const rawScenario of rawScenarios.scenarios) {
      const scenario = getScenario(rawScenario.id)!;
      expect(scenario.flows).toHaveLength(rawScenario.examples.length);
      rawScenario.examples.forEach((example, index) => {
        const flow = scenario.flows[index];
        expect(flow.fixtureFile).toBe(example.fixture);
        expect(flow.expectedAction).toBe(example.expectedAction);
        expect(flow.expectedMatchedRule).toBe(example.matchedRule);
        expect(flow.action).toBe(example.expectedAction);
        expect(flow.matchedRule).toBe(example.matchedRule);
        expect(flow.blocked).toBe(false);
        expect(flow.trace.simulated).toBe(true);
        expect(flow.trace.blocked).toBe(false);
        const rawFixture = (rawScenarios.fixtures as Record<string, any>)[example.fixture];
        expect(flow.fixture.frames).toBe(rawFixture.frames);
        expect(flow.fixture.capturedFrameBytes).toEqual(rawFixture.capturedFrameBytes);
        expect(flow.fixture.proxyScore).toBe(rawFixture.proxyScore);
        expect(flow.fixture.fragmentOffsetsBytes).toEqual(rawFixture.fragmentOffsetsBytes);
        expect(flow.fixture.limitation).toBe(rawFixture.limitation);
      });
    }
  });

  it('references real committed fixture files and expected teaching data', () => {
    const repoFixtures = path.resolve(__dirname, '../../../tests/fixtures');
    for (const fixture of allFixtures()) {
      expect(fs.existsSync(path.join(repoFixtures, fixture.file)), fixture.file).toBe(true);
    }
    expect(allFixtures()).toHaveLength(9);

    const socks = getFlow(getScenario('socks5-proxy')!, 'socks5')!;
    expect(socks.fixture.client).toBe('192.0.2.10:50002');
    expect(socks.fixture.server).toBe('198.51.100.108:1080');
    expect(socks.requestedTarget).toBe('example.com:443');
    expect(socks.facts.proxyScore).toBe(0.97);
    expect(socks.matchedRule).toBe('builtin:auto-block-proxy');

    const https = getScenario('normal-https')!.flows[0];
    expect(https.fixtureFile).toBe('benign_tls.pcapng');
    expect(https.sni).toBe('www.example.com');
    expect(https.facts.proxyScore).toBe(0);
    expect(https.trace.matchedRule).toBeNull();
    expect(https.trace.action).toBe('ALLOW');

    const dnsHttp = getScenario('dns-http')!;
    expect(dnsHttp.flows.map((f) => f.id)).toEqual(['dns', 'http']);
    expect(dnsHttp.flows[0].facts.proxyScore).toBeNull();
    expect(dnsHttp.flows[1].facts.proxyScore).toBeNull();
    expect(dnsHttp.flows[0].dnsName).toBe('www.example.com');
    expect(dnsHttp.flows[1].http).toEqual({ method: 'GET', target: '/', host: 'example.com', version: 'HTTP/1.1' });

    const vless = getScenario('vless-trojan')!;
    expect(vless.flows[0].facts.proxyScore).toBe(0.95);
    expect(vless.flows[1].facts.proxyScore).toBe(0.97);
    expect(vless.flows.map((f) => f.facts.protocols[0])).toEqual(['xray-vless', 'trojan-plaintext']);

    const mixed = getScenario('mixed-traffic')!;
    expect(mixed.flows).toHaveLength(8);
    const fragmented = getFlow(mixed, 'fragmented-dns')!;
    expect(fragmented.fixture.fragmentOffsetsBytes).toEqual([32, 0]);
    expect(fragmented.fixture.capturedFrameBytes).toEqual([43, 66]);
    expect(fragmented.fixture.frames).toBe(2);
    expect(fragmented.action).toBe('MONITOR');
    expect(fragmented.matchedRule).toBe('mixed-monitor-dns');
  });
});

describe('policy profiles and precedence', () => {
  it('orders allow rules first only when allow_overrides is enabled', () => {
    const enforcement = orderedRules(PROFILES.enforcement).map((rule) => rule.name);
    expect(enforcement).toEqual([
      'allow-trusted-https',
      'drop-plaintext-proxies',
      'monitor-dns-queries',
      'log-http-requests'
    ]);
    const inspection = orderedRules(PROFILES.inspection).map((rule) => rule.name);
    expect(inspection).toEqual(['demo-monitor-dns', 'demo-monitor-http']);
    const mixed = orderedRules(PROFILES.mixed).map((rule) => rule.name);
    expect(mixed).toEqual(['mixed-drop-proxies', 'mixed-monitor-dns', 'mixed-log-http']);

    const custom = {
      ...PROFILES.mixed,
      id: 'mixed' as const,
      rules: [
        { name: 'late-allow', priority: 10, action: 'ALLOW' as const, log: true, description: '', match: {} },
        { name: 'high-drop', priority: 100, action: 'DROP' as const, log: true, description: '', match: {} },
        { name: 'tie-allow', priority: 10, action: 'ALLOW' as const, log: true, description: '', match: {} }
      ]
    };
    expect(orderedRules({ ...custom, allowOverrides: true }).map((r) => r.name)).toEqual([
      'late-allow',
      'tie-allow',
      'high-drop'
    ]);
    expect(orderedRules({ ...custom, allowOverrides: false }).map((r) => r.name)).toEqual([
      'high-drop',
      'late-allow',
      'tie-allow'
    ]);
  });

  it('evaluates explicit enforcement rules and stops the trace at the winner', () => {
    const scenario = getScenario('traffic-enforcement')!;
    const expectations: Record<string, [string, string]> = {
      tls: ['ALLOW', 'allow-trusted-https'],
      dns: ['MONITOR', 'monitor-dns-queries'],
      http: ['LOG', 'log-http-requests'],
      socks5: ['DROP', 'drop-plaintext-proxies'],
      connect: ['DROP', 'drop-plaintext-proxies']
    };
    for (const flow of scenario.flows) {
      expect([flow.action, flow.matchedRule]).toEqual(expectations[flow.id]);
      const last = flow.trace.steps[flow.trace.steps.length - 1];
      expect(last.winner).toBe(true);
      expect(flow.trace.steps.filter((step) => step.winner)).toHaveLength(1);
      expect(last.title).toBe(flow.matchedRule);
      expect(flow.trace.blocked).toBe(false);
      expect(flow.trace.simulated).toBe(true);
    }
    const tls = getFlow(scenario, 'tls')!;
    expect(tls.trace.steps.map((step) => step.id)).toEqual([
      'allowlist',
      'blocklist',
      'explicit:header',
      'rule:allow-trusted-https'
    ]);
    const dns = getFlow(scenario, 'dns')!;
    expect(dns.trace.steps.map((step) => step.id)).toContain('rule:monitor-dns-queries');
    expect(dns.trace.steps.map((step) => step.id)).not.toContain('rule:log-http-requests');
    expect(dns.trace.steps.map((step) => step.id)).not.toContain('builtin:auto-block-proxy');
  });

  it('evaluates default, inspection and mixed profiles accurately', () => {
    const defaultScenario = getScenario('socks5-proxy')!;
    const socks = defaultScenario.flows[0];
    expect(socks.trace.steps.map((s) => s.id)).toEqual([
      'allowlist',
      'blocklist',
      'explicit:none',
      'builtin:auto-block-proxy'
    ]);
    expect(socks.trace.steps[2].detail).toBe('None configured');
    expect(socks.trace.steps.at(-1)?.action).toBe('DROP');
    expect(socks.trace.steps.at(-1)?.detail).toBe('Matched');

    const https = getScenario('normal-https')!.flows[0];
    expect(https.trace.steps.map((s) => s.id)).toEqual([
      'allowlist',
      'blocklist',
      'explicit:none',
      'builtin:no-match',
      'default'
    ]);
    expect(https.trace.winner.kind).toBe('default');
    expect(https.trace.decisionSource).toBe('Policy default');
    expect(https.trace.matchedRule).toBeNull();

    const dnsHttp = getScenario('dns-http')!;
    const dns = getFlow(dnsHttp, 'dns')!;
    expect(dns.trace.steps.map((s) => s.id)).toEqual(['allowlist', 'blocklist', 'explicit:header', 'rule:demo-monitor-dns']);
    const http = getFlow(dnsHttp, 'http')!;
    expect(http.trace.steps.map((s) => s.id)).toEqual([
      'allowlist',
      'blocklist',
      'explicit:header',
      'rule:demo-monitor-dns',
      'rule:demo-monitor-http'
    ]);
    expect(http.compareTrace?.action).toBe('LOG');
    expect(http.compareTrace?.matchedRule).toBe('log-http-requests');
    expect(http.compareTrace?.steps.map((s) => s.id)).toEqual([
      'allowlist',
      'blocklist',
      'explicit:header',
      'rule:allow-trusted-https',
      'rule:drop-plaintext-proxies',
      'rule:monitor-dns-queries',
      'rule:log-http-requests'
    ]);

    const mixed = getScenario('mixed-traffic')!;
    for (const flow of mixed.flows) {
      if (flow.id === 'tls') {
        expect(flow.action).toBe('ALLOW');
        expect(flow.matchedRule).toBeNull();
        expect(flow.trace.winner.kind).toBe('default');
      } else if (['dns', 'fragmented-dns'].includes(flow.id)) {
        expect(flow.matchedRule).toBe('mixed-monitor-dns');
        expect(flow.action).toBe('MONITOR');
      } else if (flow.id === 'http') {
        expect(flow.matchedRule).toBe('mixed-log-http');
        expect(flow.action).toBe('LOG');
      } else {
        expect(flow.matchedRule).toBe('mixed-drop-proxies');
        expect(flow.action).toBe('DROP');
      }
    }
  });

  it('accounts for rule matcher clauses and built-in fallbacks', () => {
    const facts: FlowFacts = {
      proxyScore: 0.5,
      protocols: ['http1'],
      categories: ['http'],
      categoryScores: { http: 0.5 },
      ports: [50000, 80],
      sni: null,
      securityScore: 0
    };
    const logRule = PROFILES.enforcement.rules.find((rule) => rule.name === 'log-http-requests')!;
    expect(ruleMatches(logRule, facts)).toBe(true);
    expect(ruleMatches(logRule, { ...facts, ports: [443] })).toBe(false);
    expect(ruleMatches(logRule, { ...facts, protocols: ['tls'] })).toBe(false);
    const allowRule = PROFILES.enforcement.rules.find((rule) => rule.name === 'allow-trusted-https')!;
    expect(ruleMatches(allowRule, { ...facts, sni: null })).toBe(false);
    expect(ruleMatches(allowRule, { ...facts, sni: 'WWW.EXAMPLE.COM' })).toBe(true);
    expect(ruleMatches(allowRule, { ...facts, sni: 'cdn.example.com' })).toBe(false);

    const below = evaluateProfile(PROFILES.default, { ...facts, proxyScore: 0.91 });
    expect(below.action).toBe('ALLOW');
    expect(below.matchedRule).toBeNull();
    const atThreshold = evaluateProfile(PROFILES.default, { ...facts, proxyScore: 0.92 });
    expect(atThreshold.action).toBe('DROP');
    expect(atThreshold.matchedRule).toBe('builtin:auto-block-proxy');
    const monitorFallback = evaluateProfile(PROFILES.default, { ...facts, proxyScore: null, securityScore: 0.6 });
    expect(monitorFallback.action).toBe('MONITOR');
    expect(monitorFallback.matchedRule).toBe('builtin:monitor-suspicion');
    const explicitFallback = evaluateProfile(PROFILES.enforcement, {
      proxyScore: null,
      protocols: ['tls'],
      categories: ['encrypted'],
      categoryScores: { encrypted: 0.99 },
      ports: [50000, 443],
      sni: null,
      securityScore: 0
    });
    expect(explicitFallback.action).toBe('ALLOW');
    expect(explicitFallback.matchedRule).toBeNull();
    expect(explicitFallback.winner.kind).toBe('default');
  });
});

describe('demo score formatting', () => {
  it('preserves zero as a meaningful score and hides missing scores as text', () => {
    expect(formatScore(0)).toBe('0.00');
    expect(formatScore(0.97)).toBe('0.97');
    expect(formatScore(0.95)).toBe('0.95');
    expect(formatScore(null)).toBe('Not supplied');
    expect(formatScore(undefined)).toBe('Not supplied');
    expect(formatThreshold(0.92)).toBe('0.92');
    expect(percentPosition(0)).toBe('0.00%');
    expect(percentPosition(0.97)).toBe('97.00%');
    expect(percentPosition(0.92)).toBe('92.00%');
    expect(percentPosition(2)).toBe('100.00%');
    expect(clamp01(-1)).toBe(0);
    expect(formatFrameBytes([43, 66])).toBe('43 B, 66 B');
    expect(formatFrameBytes([])).toBe('Not supplied');
  });
});

describe('demo URL state', () => {
  it('parses defaults and canonical deep links', () => {
    const def = defaultState();
    expect(def).toMatchObject({
      scenarioId: 'socks5-proxy',
      flowId: 'socks5',
      step: 'traffic',
      compare: false,
      compareProfile: 'inspection',
      filters: { protocol: '', action: '' }
    });
    expect(stateFromSearch('')).toEqual(def);
    expect(serializeDemoState(def)).toBe('scenario=socks5-proxy&step=traffic');
    expect(demoPath(def)).toBe(`${B}/demo/?scenario=socks5-proxy&step=traffic`);

    const policy = stateFromSearch('?scenario=socks5-proxy&step=policy');
    expect(policy.step).toBe('policy');
    expect(policy.flowId).toBe('socks5');
    expect(canonicalSearch(policy)).toBe('?scenario=socks5-proxy&step=policy');

    const compare = stateFromSearch('?scenario=dns-http&flow=http&step=policy&compare=1');
    expect(compare.flowId).toBe('http');
    expect(compare.step).toBe('policy');
    expect(compare.compare).toBe(true);
    expect(compare.compareProfile).toBe('inspection');
    expect(serializeDemoState(compare)).toBe('scenario=dns-http&flow=http&step=policy&compare=1');

    const enforce = stateFromSearch('?scenario=dns-http&flow=http&step=policy&compare=1&profile=enforcement');
    expect(enforce.compareProfile).toBe('enforcement');
    expect(serializeDemoState(enforce)).toBe(
      'scenario=dns-http&flow=http&step=policy&compare=1&profile=enforcement'
    );
  });

  it('validates parameters and falls back without reflecting arbitrary values', () => {
    const invalid = stateFromSearch(
      '?scenario=%3Cscript%3E&step=evil&flow=%22%3E%3Cimg&compare=1&profile=hax&protocol=drop&action=execute'
    );
    expect(invalid).toEqual({
      scenarioId: 'socks5-proxy',
      flowId: 'socks5',
      step: 'traffic',
      compare: false,
      compareProfile: 'inspection',
      filters: { protocol: '', action: '' }
    });

    const badFlow = stateFromSearch('?scenario=vless-trojan&flow=nope&step=evidence');
    expect(badFlow.flowId).toBe('vless');
    const missingFlow = stateFromSearch('?scenario=dns-http&compare=1&step=policy');
    expect(missingFlow.flowId).toBe('dns');
    expect(missingFlow.compare).toBe(false);
    const dnsCompare = stateFromSearch('?scenario=dns-http&flow=dns&compare=1&step=policy');
    expect(dnsCompare.compare).toBe(false);
    const wrongProfile = stateFromSearch('?scenario=dns-http&flow=http&compare=1&profile=other');
    expect(wrongProfile.compareProfile).toBe('inspection');
  });

  it('validates mixed-traffic filters and resolves empty results', () => {
    const mixed = stateFromSearch('?scenario=mixed-traffic&protocol=dns&action=monitor&step=policy');
    expect(mixed.filters).toEqual({ protocol: 'dns', action: 'monitor' });
    expect(mixed.flowId).toBe('dns');
    expect(serializeDemoState(mixed)).toBe(
      'scenario=mixed-traffic&flow=dns&step=policy&protocol=dns&action=monitor'
    );

    const empty = stateFromSearch('?scenario=mixed-traffic&protocol=tls&action=drop&step=policy');
    expect(empty.flowId).toBeNull();
    expect(serializeDemoState(empty)).toBe(
      'scenario=mixed-traffic&step=policy&protocol=tls&action=drop'
    );

    const invalidFilter = stateFromSearch('?scenario=mixed-traffic&protocol=carrier-pigeon&action=ALLOW');
    expect(invalidFilter.filters).toEqual({ protocol: '', action: 'allow' });
    expect(invalidFilter.flowId).toBe('tls');

    const ignoredOnOther = stateFromSearch('?scenario=socks5-proxy&protocol=dns&action=drop');
    expect(ignoredOnOther.filters).toEqual({ protocol: '', action: '' });
    expect(ignoredOnOther.flowId).toBe('socks5');

    const filtered = filteredFlows(getScenario('mixed-traffic')!, { protocol: 'dns', action: 'monitor' });
    expect(filtered.map((flow) => flow.id)).toEqual(['dns', 'fragmented-dns']);
    expect(filterProtocolOptions(getScenario('mixed-traffic')!)).toHaveLength(7);
    expect(filterActionOptions(getScenario('mixed-traffic')!)).toEqual(FILTER_ACTIONS);
  });

  it('supports state transitions with scenario, flow and filter reconciliation', () => {
    const start = stateFromSearch('?scenario=mixed-traffic&protocol=dns&action=monitor&step=policy');
    const moved = selectScenario(start, 'socks5-proxy');
    expect(moved.scenarioId).toBe('socks5-proxy');
    expect(moved.step).toBe('policy');
    expect(moved.filters).toEqual({ protocol: '', action: '' });
    expect(moved.flowId).toBe('socks5');
    expect(selectScenario(moved, 'socks5-proxy')).toBe(moved);

    const sameStep = selectStep(moved, 'effect');
    expect(sameStep.step).toBe('effect');
    const badStep = selectStep(sameStep, 'wat' as any);
    expect(badStep.step).toBe('effect');

    const vless = selectFlow(selectScenario(moved, 'vless-trojan'), 'trojan');
    expect(vless.flowId).toBe('trojan');
    expect(selectFlow(vless, 'missing')).toBe(vless);

    const compare = setCompare(stateFromSearch('?scenario=dns-http&flow=http&step=policy'), true);
    expect(compare.compare).toBe(true);
    const compareDns = selectFlow(compare, 'dns');
    expect(compareDns.flowId).toBe('dns');
    expect(compareDns.compare).toBe(false);
    expect(compareDns.compareProfile).toBe('inspection');
    expect(setCompare(compareDns, true).compare).toBe(false);
    expect(setCompareProfile(compareDns, 'enforcement').compareProfile).toBe('inspection');
    const enforced = setCompareProfile(compare, 'enforcement');
    expect(enforced.compareProfile).toBe('enforcement');
    expect(enforced.compare).toBe(true);

    const filterState = setFilters(selectScenario(moved, 'mixed-traffic'), { protocol: 'dns', action: 'monitor' });
    expect(filterState.flowId).toBe('dns');
    const emptyFilters = setFilters(filterState, { action: 'drop' });
    expect(emptyFilters.flowId).toBeNull();
    const cleared = clearFilters(emptyFilters);
    expect(cleared.filters).toEqual({ protocol: '', action: '' });
    expect(cleared.flowId).toBe('tls');

    const restarted = restartScenario(stateFromSearch('?scenario=mixed-traffic&flow=fragmented-dns&step=effect&protocol=dns'));
    expect(restarted).toMatchObject({
      scenarioId: 'mixed-traffic',
      flowId: 'tls',
      step: 'traffic',
      compare: false,
      filters: { protocol: '', action: '' }
    });

    const https = selectScenario(moved, 'normal-https');
    expect(compareTargetFor(https)).toEqual({ scenarioId: 'socks5-proxy', label: 'Compare with SOCKS5 proxy' });
    expect(compareTargetFor(moved)).toEqual({ scenarioId: 'normal-https', label: 'Compare with normal HTTPS' });
    const switched = compareWithScenario(https, 'socks5-proxy');
    expect(switched.scenarioId).toBe('socks5-proxy');
    expect(switched.flowId).toBe('socks5');
    expect(isDefaultState(defaultState())).toBe(true);
    expect(isDefaultState(selectStep(defaultState(), 'policy'))).toBe(false);
    expect(selectedFlow(emptyFilters)).toBeNull();
  });

  it('round-trips scenario state through serialize and parse', () => {
    for (const scenario of SCENARIOS) {
      for (const flow of scenario.flows) {
        for (const step of ['traffic', 'evidence', 'policy', 'effect'] as const) {
          const state = reconcileState({
            scenarioId: scenario.id,
            flowId: flow.id,
            step,
            compare: scenario.id === 'dns-http' && flow.id === 'http',
            compareProfile: 'enforcement',
            filters: { protocol: '', action: '' }
          });
          const parsed = stateFromSearch(`?${serializeDemoState(state)}`);
          expect(parsed).toEqual(state);
        }
      }
    }
  });

  it('builds comparison deep links with canonical parameter order', () => {
    expect(compareDemoPath('dns-http', { flow: 'http', step: 'policy', compare: true })).toBe(
      `${B}/demo/?scenario=dns-http&flow=http&step=policy&compare=1`
    );
    expect(
      compareDemoPath('dns-http', { flow: 'http', step: 'policy', compare: true, profile: 'enforcement' })
    ).toBe(`${B}/demo/?scenario=dns-http&flow=http&step=policy&compare=1&profile=enforcement`);
  });
});

describe('demo presentation helpers', () => {
  it('builds hero traces from the shared scenario data', () => {
    const traces = buildHeroTraces();
    expect(traces).toHaveLength(2);
    const [socks, https] = traces;
    expect(socks).toMatchObject({
      id: 'socks5',
      tabLabel: 'SOCKS5',
      evidence: 'SOCKS5 CONNECT',
      targetLabel: 'Requested target',
      targetValue: 'example.com:443',
      score: 0.97,
      threshold: 0.92,
      decisionSource: 'builtin:auto-block-proxy',
      outcome: 'DROP',
      simulated: true,
      explanation: 'Axion evaluated the rule in monitor mode. No packets were dropped.',
      trafficHref: `${B}/demo/?scenario=socks5-proxy&step=traffic`,
      policyHref: `${B}/demo/?scenario=socks5-proxy&step=policy`
    });
    expect(https).toMatchObject({
      id: 'https',
      tabLabel: 'Normal HTTPS',
      evidence: 'TLS 1.3 ClientHello',
      targetLabel: 'SNI',
      targetValue: 'www.example.com',
      score: 0,
      threshold: 0.92,
      decisionSource: 'Policy default',
      outcome: 'ALLOW',
      simulated: false,
      explanation: 'The handshake reveals a hostname. This example contains no direct proxy evidence.',
      trafficHref: `${B}/demo/?scenario=normal-https&step=traffic`,
      policyHref: `${B}/demo/?scenario=normal-https&step=policy`
    });
  });

  it('writes precise SOCKS5 policy copy and summary fields', () => {
    const socksScenario = getScenario('socks5-proxy')!;
    const socks = socksScenario.flows[0];
    expect(policyHeading(socks.trace)).toBe('Why did Axion choose DROP?');
    expect(policyDescription(socks, socksScenario, socks.trace)).toBe(
      'The request names a proxy target. Its score exceeds the default threshold.'
    );
    const fields = policySummaryFields(socks, socks.trace, 0.92);
    expect(fields.map((field) => [field.label, field.value])).toEqual([
      ['Requested target', 'example.com:443'],
      ['Proxy confidence', '0.97'],
      ['Auto-block threshold', '0.92']
    ]);
    const https = getScenario('normal-https')!.flows[0];
    expect(policySummaryFields(https, https.trace, 0.92).map((field) => field.value)).toEqual([
      'www.example.com',
      '0.00',
      '0.92'
    ]);
    // Explicit-rule decisions show the matched rule, never implying the automatic threshold matched.
    const enforcement = getScenario('traffic-enforcement')!;
    const explicitProxy = getFlow(enforcement, 'socks5')!;
    expect(policySummaryFields(explicitProxy, explicitProxy.trace, 0.92).map((field) => [field.label, field.value])).toEqual([
      ['Requested target', 'example.com:443'],
      ['Proxy confidence', '0.97'],
      ['Matched rule', 'drop-plaintext-proxies']
    ]);
    const mixedTls = getFlow(getScenario('mixed-traffic')!, 'tls')!;
    expect(policySummaryFields(mixedTls, mixedTls.trace, 0.92)[2]).toMatchObject({
      label: 'Auto-block threshold',
      value: '0.92'
    });
  });

  it('separates observed fields from derived scores and hides missing scores', () => {
    const socks = getScenario('socks5-proxy')!.flows[0];
    const socksEvidence = evidenceContent(socks, getScenario('socks5-proxy')!);
    expect(socksEvidence.showScore).toBe(true);
    expect(socksEvidence.score).toBe(0.97);
    expect(socksEvidence.threshold).toBe(0.92);
    expect(socksEvidence.scorePosition).toBe('97.00%');
    expect(socksEvidence.thresholdPosition).toBe('92.00%');
    expect(socksEvidence.observedFields).toContain('Requested target example.com:443');
    expect(socksEvidence.derivedRows.some((row) => row.label === 'Proxy confidence' && row.value === '0.97')).toBe(true);
    expect(socksEvidence.notes.join(' ')).toContain('198.51.100.108:1080');

    const https = getScenario('normal-https')!.flows[0];
    const httpsEvidence = evidenceContent(https, getScenario('normal-https')!);
    expect(httpsEvidence.showScore).toBe(true);
    expect(httpsEvidence.score).toBe(0);
    expect(httpsEvidence.scorePosition).toBe('0.00%');
    expect(httpsEvidence.notes.join(' ')).toContain('0.99');
    expect(httpsEvidence.notes.join(' ')).toContain('not a proxy score');

    const dnsHttp = getScenario('dns-http')!;
    const dnsEvidence = evidenceContent(dnsHttp.flows[0], dnsHttp);
    expect(dnsEvidence.showScore).toBe(false);
    expect(dnsEvidence.score).toBeNull();
    expect(dnsEvidence.derivedRows.some((row) => row.value.includes('Not supplied'))).toBe(true);
    expect(dnsEvidence.notes.join(' ')).toContain('never as a zero proxy score');

    const fragmented = getFlow(getScenario('mixed-traffic')!, 'fragmented-dns')!;
    const fragmentedEvidence = evidenceContent(fragmented, getScenario('mixed-traffic')!);
    expect(fragmentedEvidence.notes.join(' ')).toContain('32 → 0');
    expect(fragmentedEvidence.notes.join(' ')).toContain('43 B and 66 B');
  });

  it('explains the simulated network effect and observations', () => {
    const socksScenario = getScenario('socks5-proxy')!;
    const socks = socksScenario.flows[0];
    const effect = effectContent(socks, socksScenario, socks.trace);
    expect(effect.statusTitle).toBe('No packets were dropped.');
    expect(effect.lead).toContain('monitor-only example did not discard any packet');
    expect(effect.guide.href).toBe(`${B}/docs/detection/#socks44a-and-socks5`);
    expect(effect.secondaryGuide.href).toBe(`${B}/docs/deployment/`);
    expect(effect.bullets.join(' ')).toContain('can_enforce = false');
    expect(effect.bullets.join(' ')).toContain('per packet');
    expect(effect.bullets.join(' ')).toContain('Legitimate apps can also use SOCKS5');

    const observations = trafficObservations(socks, socksScenario);
    expect(observations.join(' ')).toContain('SOCKS5 server socket 198.51.100.108:1080');
    expect(observations.join(' ')).toContain('requested example.com:443 inside the handshake');
    expect(stepAnnouncement(socksScenario, socks, 'policy')).toContain('Step 3 of 4, Policy.');
    expect(stepAnnouncement(socksScenario, socks, 'policy')).toContain('Why did Axion choose DROP?');

    const fragmentedScenario = getScenario('mixed-traffic')!;
    const fragmented = getFlow(fragmentedScenario, 'fragmented-dns')!;
    expect(trafficObservations(fragmented, fragmentedScenario).join(' ')).toContain('offset 32 first');
    expect(effectContent(fragmented, fragmentedScenario, fragmented.trace).bullets.join(' ')).toContain(
      'offset 32 arrived first'
    );
  });

  it('exposes the shared HTTP comparison model', () => {
    expect(HTTP_COMPARISON.request).toEqual({
      client: '192.0.2.10:50001',
      server: '198.51.100.30:80',
      method: 'GET',
      target: '/',
      version: 'HTTP/1.1',
      host: 'example.com'
    });
    expect(HTTP_COMPARISON.profiles.inspection).toMatchObject({
      rule: 'demo-monitor-http',
      action: 'MONITOR',
      effect: 'No packets dropped'
    });
    expect(HTTP_COMPARISON.profiles.enforcement).toMatchObject({
      rule: 'log-http-requests',
      action: 'LOG',
      effect: 'No packets dropped'
    });
  });

  it('keeps scenario profile thresholds in sync with the built-in demo profiles', () => {
    expect(PROFILES.default.autoBlockThreshold).toBe(0.92);
    expect(PROFILES.default.monitorThreshold).toBe(0.5);
    for (const scenario of SCENARIOS) {
      expect(scenario.profileLabel).toBe(PROFILES[scenario.profileId].label);
      expect(scenario.flows.every((flow) => flow.trace.profileId === scenario.profileId)).toBe(true);
    }
  });
});
