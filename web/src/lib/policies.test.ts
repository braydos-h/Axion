import { describe, expect, it } from 'vitest';
import {
  groupSimulation,
  normalizeCidr,
  parseAllowlistCidrs,
  simulationServiceKey,
  type SimItemLike,
} from './policies';

function simItem(overrides: {
  id?: number;
  protocol?: string;
  sni?: string | null;
  server?: string;
  currentAction?: string;
  candidateAction?: string;
  currentRule?: string | null;
  candidateRule?: string | null;
  changed?: boolean;
  ruleChanged?: boolean;
}): SimItemLike {
  const currentAction = overrides.currentAction ?? 'allow';
  const candidateAction = overrides.candidateAction ?? currentAction;
  const currentRule = overrides.currentRule ?? null;
  const candidateRule = overrides.candidateRule ?? currentRule;
  return {
    flow: {
      id: overrides.id ?? 1,
      client: '10.0.0.2:50000',
      server: overrides.server ?? '203.0.113.10:443',
      protocol: 'tcp',
      protocols: [overrides.protocol ?? 'socks5'],
      sni: overrides.sni ?? null,
      confidence: 0.95,
      bytes: 1024,
      current_action: currentAction,
    },
    current: { action: currentAction, matched_rule: currentRule, reason: 'current', log: false },
    candidate: { action: candidateAction, matched_rule: candidateRule, reason: 'candidate', log: false },
    changed: overrides.changed ?? currentAction !== candidateAction,
    rule_changed: overrides.ruleChanged ?? currentRule !== candidateRule,
  };
}

describe('label-only policy helpers', () => {
  it('validates and normalises CIDR values and allowlist entries', () => {
    expect(normalizeCidr('203.0.113.10/32')).toBe('203.0.113.10/32');
    expect(normalizeCidr('2001:db8::1')).toBe('2001:db8::1/128');
    expect(normalizeCidr('192.0.2.5/33')).toBeNull();
    expect(normalizeCidr('not-an-ip')).toBeNull();
    const parsed = parseAllowlistCidrs('10.0.0.0/8, 192.0.2.5\n2001:db8::1, bad');
    expect(parsed.cidrs).toEqual(['10.0.0.0/8', '192.0.2.5/32', '2001:db8::1/128']);
    expect(parsed.errors).toEqual(['Invalid CIDR "bad".']);
  });
});

describe('simulation grouping', () => {
  it('groups affected flows by label change, rule change and service', () => {
    const items = [
      simItem({
        id: 1,
        protocol: 'socks5',
        sni: 'proxy.example',
        currentAction: 'allow',
        candidateAction: 'monitor',
        currentRule: null,
        candidateRule: 'monitor-socks5',
        ruleChanged: true,
      }),
      simItem({
        id: 2,
        protocol: 'socks5',
        sni: 'proxy.example',
        currentAction: 'allow',
        candidateAction: 'monitor',
        currentRule: null,
        candidateRule: 'monitor-socks5',
        ruleChanged: true,
      }),
      simItem({
        id: 3,
        protocol: 'http-connect',
        server: '198.51.100.1:8080',
        currentAction: 'monitor',
        candidateAction: 'log',
        currentRule: 'monitor-http',
        candidateRule: 'log-http',
        ruleChanged: true,
      }),
      simItem({
        id: 4,
        protocol: 'tls',
        sni: 'example.com',
        currentAction: 'allow',
        candidateAction: 'allow',
        currentRule: 'legacy-allow',
        candidateRule: 'new-allow',
        changed: false,
        ruleChanged: true,
      }),
      simItem({
        id: 5,
        protocol: 'dns',
        currentAction: 'allow',
        candidateAction: 'allow',
        changed: false,
        ruleChanged: false,
      }),
    ];

    const preview = groupSimulation(items);
    expect(preview.affectedCount).toBe(4);
    expect(preview.changedCount).toBe(3);
    expect(preview.ruleChangedCount).toBe(4);

    const allowMonitor = preview.actionChanges.find((group) => group.key === 'allow->monitor');
    expect(allowMonitor?.count).toBe(2);
    expect(allowMonitor?.label).toBe('Allow → Monitor');

    const monitorLog = preview.actionChanges.find((group) => group.key === 'monitor->log');
    expect(monitorLog?.count).toBe(1);

    expect(preview.ruleChanges.some((group) => group.key === 'legacy-allow->new-allow' && group.count === 1)).toBe(true);
    const socksService = preview.services.find((group) => group.key === 'socks5 · proxy.example');
    expect(socksService?.count).toBe(2);
    expect(simulationServiceKey(items[2])).toBe('http-connect · 198.51.100.1:8080');
  });
});
