import { describe, expect, it } from 'vitest';
import { detectionMethodCategories } from './detectionMethods';
import type { DetectionEvent, ProtocolRegistryEntry } from './types';

const baseEvent: DetectionEvent = {
  id: 1,
  ts_ms: 1,
  flow_id: 1,
  src: '192.0.2.1',
  dst: '198.51.100.1',
  src_port: 12345,
  dst_port: 1080,
  transport: 'tcp',
  protocols: [],
  categories: [],
  confidence: 0.9,
  proxy_score: 0.9,
  evidence: [],
  matched_rule: null,
  action: 'monitor',
  blocked: false,
  mode: 'monitor',
  sni: null,
  dns_names: [],
  findings: [],
};

const registry: ProtocolRegistryEntry[] = [
  {
    id: 'socks5',
    family: 'socks',
    layer: 'proxy',
    category: 'proxy',
    evidence_strength: 'deterministic_parser',
    auto_action_eligible: true,
    limitation: '',
    description: '',
  },
  {
    id: 'wireguard',
    family: 'wireguard',
    layer: 'vpn',
    category: 'encrypted',
    evidence_strength: 'deterministic_parser',
    auto_action_eligible: false,
    limitation: '',
    description: '',
  },
];

describe('detection method categories', () => {
  it('pairs each finding protocol with its finding category and deduplicates repeated findings', () => {
    const event: DetectionEvent = {
      ...baseEvent,
      findings: [
        { protocol: 'socks5', category: 'proxy', confidence: 0.9, evidence: [] },
        { protocol: 'socks5', category: 'proxy', confidence: 0.8, evidence: [] },
        { protocol: 'wireguard', category: 'encrypted', confidence: 0.7, evidence: [] },
      ],
    };
    expect(detectionMethodCategories(event, registry)).toEqual([
      { protocol: 'socks5', category: 'proxy' },
      { protocol: 'wireguard', category: 'encrypted' },
    ]);
  });

  it('fills missing finding categories from the protocol registry', () => {
    const event: DetectionEvent = {
      ...baseEvent,
      findings: [
        { protocol: 'socks5', category: '', confidence: 0.9, evidence: [] },
        { protocol: 'wireguard', category: '', confidence: 0.7, evidence: [] },
      ],
    };
    expect(detectionMethodCategories(event, registry)).toEqual([
      { protocol: 'socks5', category: 'proxy' },
      { protocol: 'wireguard', category: 'encrypted' },
    ]);
  });

  it('supports legacy events without findings using registry or single event category', () => {
    expect(detectionMethodCategories({ ...baseEvent, protocols: ['socks5', 'wireguard'] }, registry)).toEqual([
      { protocol: 'socks5', category: 'proxy' },
      { protocol: 'wireguard', category: 'encrypted' },
    ]);
    expect(
      detectionMethodCategories({ ...baseEvent, protocols: ['unknown-proxy'], categories: ['proxy'] }, registry),
    ).toEqual([{ protocol: 'unknown-proxy', category: 'proxy' }]);
  });

  it('does not guess per-method categories when multiple event categories cannot be paired', () => {
    expect(
      detectionMethodCategories(
        { ...baseEvent, protocols: ['unknown-a', 'unknown-b'], categories: ['proxy', 'encrypted'] },
        registry,
      ),
    ).toEqual([
      { protocol: 'unknown-a', category: '' },
      { protocol: 'unknown-b', category: '' },
    ]);
  });
});
