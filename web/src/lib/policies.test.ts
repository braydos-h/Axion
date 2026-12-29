import { describe, expect, it } from 'vitest';
import {
  applyEndpointPolicyPreset,
  defaultEndpointPolicyForm,
  endpointPolicyExpiryLabel,
  endpointPolicyStateLabel,
  endpointPolicyStateTone,
  endpointTransportLabel,
  groupSimulation,
  isCollateralChange,
  normalizeCidr,
  parseEndpointPolicyForm,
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
      current_blocked: false,
    },
    current: { action: currentAction, matched_rule: currentRule, reason: 'current', log: false },
    candidate: { action: candidateAction, matched_rule: candidateRule, reason: 'candidate', log: false },
    changed: overrides.changed ?? currentAction !== candidateAction,
    rule_changed: overrides.ruleChanged ?? currentRule !== candidateRule,
  };
}

describe('endpoint policy helpers', () => {
  it('validates and builds endpoint policy payloads with relative expiry', () => {
    const now = 1_700_000_000_000;
    const values = {
      ...defaultEndpointPolicyForm(),
      id: 'lab-endpoint-1',
      description: 'Deny isolated lab endpoint',
      action: 'reject' as const,
      dstCidrs: '203.0.113.10/32, 2001:db8::1',
      dstPorts: '443, 8443',
      srcCidrs: '10.0.0.0/8',
      source: 'operator',
      owner: 'lab-owner',
      scope: 'dedicated-endpoint',
      reason: 'verified lab endpoint',
      expiryEnabled: true,
      expiryAmount: '15',
      expiryUnit: 'minutes' as const,
    };
    const parsed = parseEndpointPolicyForm(values, now);
    expect(parsed.errors).toEqual([]);
    expect(parsed.policy).toMatchObject({
      id: 'lab-endpoint-1',
      action: 'reject',
      dst_cidrs: ['203.0.113.10/32', '2001:db8::1/128'],
      dst_ports: [443, 8443],
      transports: ['tcp', 'udp'],
      src_cidrs: ['10.0.0.0/8'],
      expires_ms: now + 15 * 60_000,
      created_ms: now,
      enabled: true,
    });

    const udpOnly = parseEndpointPolicyForm({ ...values, transports: ['udp'] }, now);
    expect(udpOnly.policy?.transports).toEqual(['udp']);
    const anyTransport = parseEndpointPolicyForm({ ...values, transports: [] }, now);
    expect(anyTransport.policy?.transports).toEqual([]);
    const badTransport = parseEndpointPolicyForm(
      { ...values, transports: ['icmp' as 'tcp'] },
      now,
    );
    expect(badTransport.policy).toBeNull();
    expect(badTransport.errors.join(' ')).toContain('Unsupported endpoint transport');

    const seconds = parseEndpointPolicyForm(
      { ...values, expiryAmount: '30', expiryUnit: 'seconds' as const },
      now,
    );
    expect(seconds.policy?.expires_ms).toBe(now + 30_000);

    const permanent = parseEndpointPolicyForm({ ...values, expiryEnabled: false }, now);
    expect(permanent.policy?.expires_ms).toBeNull();
  });

  it('provides V2Ray/Xray and Shadowsocks enrollment presets and transport labels', () => {
    const base = defaultEndpointPolicyForm();
    const v2ray = applyEndpointPolicyPreset(base, 'v2ray-xray');
    expect(v2ray.scope).toBe('v2ray-xray-endpoint');
    expect(v2ray.dstPorts).toContain('443');
    expect(v2ray.transports).toEqual(['tcp']);
    const shadowsocks = applyEndpointPolicyPreset(base, 'shadowsocks');
    expect(shadowsocks.scope).toBe('shadowsocks-endpoint');
    expect(shadowsocks.transports).toEqual(['tcp', 'udp']);
    expect(applyEndpointPolicyPreset(base, 'unknown')).toEqual(base);
    expect(endpointTransportLabel([])).toBe('any transport');
    expect(endpointTransportLabel(['tcp', 'udp'])).toBe('TCP + UDP');
  });

  it('reports endpoint policy form errors', () => {
    const now = 1_700_000_000_000;
    const parsed = parseEndpointPolicyForm(
      {
        ...defaultEndpointPolicyForm(),
        id: 'bad id!',
        dstCidrs: '',
        dstPorts: '0, 70000',
        srcCidrs: 'not-a-cidr',
        source: '',
        expiryAmount: '0',
      },
      now,
    );
    expect(parsed.policy).toBeNull();
    const text = parsed.errors.join(' | ');
    expect(text).toContain('Policy id');
    expect(text).toContain('destination CIDR');
    expect(text).toContain('Port "0"');
    expect(text).toContain('Invalid source CIDR');
    expect(text).toContain('Source must be');
    expect(text).toContain('Expiry duration');
    expect(normalizeCidr('192.0.2.5/33')).toBeNull();
    expect(normalizeCidr('not-an-ip')).toBeNull();
  });

  it('formats endpoint policy expiry and state labels', () => {
    const now = 1_700_000_000_000;
    expect(endpointPolicyExpiryLabel(null, now)).toBe('No expiry');
    expect(endpointPolicyExpiryLabel(now + 125_000, now)).toBe('Expires in 2m 5s');
    expect(endpointPolicyExpiryLabel(now + 500, now)).toBe('Expires in <1s');
    expect(endpointPolicyExpiryLabel(now - 90_000, now)).toBe('Expired 1m 30s ago');
    expect(endpointPolicyExpiryLabel(now - 200, now)).toBe('Expired just now');
    expect(endpointPolicyStateLabel('active')).toBe('Active');
    expect(endpointPolicyStateLabel('expired')).toBe('Expired');
    expect(endpointPolicyStateLabel('disabled')).toBe('Disabled');
    expect(endpointPolicyStateTone('active')).toBe('ok');
    expect(endpointPolicyStateTone('expired')).toBe('warn');
  });
});

describe('simulation grouping', () => {
  it('groups affected flows by action change, rule change and service and flags collateral damage', () => {
    const items = [
      simItem({
        id: 1,
        protocol: 'socks5',
        sni: 'proxy.example',
        currentAction: 'allow',
        candidateAction: 'drop',
        currentRule: null,
        candidateRule: 'block-socks5',
        ruleChanged: true,
      }),
      simItem({
        id: 2,
        protocol: 'socks5',
        sni: 'proxy.example',
        currentAction: 'allow',
        candidateAction: 'drop',
        currentRule: null,
        candidateRule: 'block-socks5',
        ruleChanged: true,
      }),
      simItem({
        id: 3,
        protocol: 'http-connect',
        server: '198.51.100.1:8080',
        currentAction: 'monitor',
        candidateAction: 'reject',
        currentRule: 'monitor-http',
        candidateRule: 'block-http',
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
    expect(preview.collateralCount).toBe(3);
    expect(preview.allowedToBlockingCount).toBe(2);
    expect(preview.blockingCount).toBe(3);

    const allowDrop = preview.actionChanges.find((group) => group.key === 'allow->drop');
    expect(allowDrop?.count).toBe(2);
    expect(allowDrop?.label).toBe('Allow → Drop');
    expect(allowDrop?.collateral).toBe(true);
    expect(allowDrop?.blocking).toBe(true);

    const monitorReject = preview.actionChanges.find((group) => group.key === 'monitor->reject');
    expect(monitorReject?.count).toBe(1);

    expect(preview.ruleChanges.some((group) => group.key === 'legacy-allow->new-allow' && group.count === 1)).toBe(true);
    const socksService = preview.services.find((group) => group.key === 'socks5 · proxy.example');
    expect(socksService?.count).toBe(2);
    expect(socksService?.collateral).toBe(true);
    expect(isCollateralChange(items[0])).toBe(true);
    expect(isCollateralChange(items[3])).toBe(false);
    expect(isCollateralChange(items[4])).toBe(false);
  });
});
