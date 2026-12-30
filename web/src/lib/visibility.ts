import type { Flow } from './types';

// These labels describe observed protocol layers, not the contents of every packet.
export type EncryptionObservation = 'encrypted' | 'plaintext' | 'mixed' | 'unknown';
const encrypted = new Set(['tls', 'tls-in-connect', 'quic', 'wireguard', 'openvpn', 'dtls', 'ssh', 'esp']);
const plaintext = new Set(['http1', 'http2', 'dns', 'http-connect', 'http-forward', 'socks4', 'socks5', 'xray-vless', 'trojan-plaintext']);

export function encryptionObservation(flow: Flow): EncryptionObservation {
  const trusted = (flow.findings ?? []).filter(f => f.evidence_strength === 'deterministic_parser');
  const hasEncrypted = trusted.some(f => encrypted.has(f.protocol));
  const hasPlaintext = trusted.some(f => plaintext.has(f.protocol));
  return hasEncrypted && hasPlaintext ? 'mixed' : hasEncrypted ? 'encrypted' : hasPlaintext ? 'plaintext' : 'unknown';
}

export function summarizeVisibility(flows: Flow[]) {
  const unique = [...new Map(flows.map(flow => [flow.id, flow])).values()];
  const states: Record<EncryptionObservation, { flows: number; bytes: number }> = {
    encrypted: { flows: 0, bytes: 0 }, plaintext: { flows: 0, bytes: 0 },
    mixed: { flows: 0, bytes: 0 }, unknown: { flows: 0, bytes: 0 },
  };
  let identified = 0, deterministic = 0, structural = 0, weak = 0, eligible = 0, endpoints = 0;
  for (const flow of unique) {
    const state = states[encryptionObservation(flow)];
    state.flows++;
    state.bytes += Math.max(0, flow.total_bytes || 0);
    const findings = flow.findings ?? [];
    if (findings.some(f => f.evidence_strength === 'deterministic_parser' || f.evidence_strength === 'structural_heuristic')) identified++;
    if (findings.some(f => f.evidence_strength === 'deterministic_parser')) deterministic++;
    if (findings.some(f => f.evidence_strength === 'structural_heuristic')) structural++;
    if (findings.some(f => f.evidence_strength === 'weak_heuristic')) weak++;
    if (findings.some(f => f.auto_action_eligible && f.evidence_strength === 'deterministic_parser' && f.category === 'proxy' && f.confidence > 0)) eligible++;
    if (flow.matched_rule?.startsWith('endpoint:')) endpoints++;
  }
  return { flows: unique.length, bytes: unique.reduce((n, f) => n + Math.max(0, f.total_bytes || 0), 0), states, identified, insufficient: unique.length - identified, deterministic, structural, weak, eligible, endpoints };
}



export type VisibilityFilter =
  | { kind: 'encryption'; value: EncryptionObservation }
  | { kind: 'family' | 'strength' | 'zone' | 'abstention'; value: string };

export function abstentionReason(flow: Flow): string | null {
  const findings = flow.findings ?? [];
  if (findings.some(f => f.evidence_strength === 'deterministic_parser' || f.evidence_strength === 'structural_heuristic')) return null;
  if (flow.incomplete) return 'Incomplete flow';
  if (findings.some(f => f.evidence_strength === 'weak_heuristic')) return 'Weak evidence only';
  return 'No qualifying finding';
}

export function matchesVisibility(flow: Flow, filter: VisibilityFilter): boolean {
  switch (filter.kind) {
    case 'encryption': return encryptionObservation(flow) === filter.value;
    case 'family': return (flow.findings ?? []).some(f => (f.family || 'Not recorded') === filter.value);
    case 'strength': return (flow.findings ?? []).some(f => (f.evidence_strength || 'Not recorded') === filter.value);
    case 'zone': return (flow.zone || 'Not recorded') === filter.value;
    case 'abstention': return abstentionReason(flow) === filter.value;
  }
}

/** Multi-valued dimensions count each flow once per distinct label; rows can overlap. */
export function visibilityGroups(flows: Flow[], kind: 'family' | 'strength' | 'zone' | 'abstention') {
  const counts = new Map<string, { label: string; flows: number; bytes: number }>();
  const unique = [...new Map(flows.map(flow => [flow.id, flow])).values()];
  for (const flow of unique) {
    const findings = flow.findings ?? [];
    const labels = kind === 'family' ? findings.map(f => f.family || 'Not recorded') :
      kind === 'strength' ? findings.map(f => f.evidence_strength || 'Not recorded') :
      kind === 'zone' ? [flow.zone || 'Not recorded'] : [abstentionReason(flow)].filter((v): v is string => v !== null);
    for (const label of new Set(labels)) {
      const item = counts.get(label) ?? { label, flows: 0, bytes: 0 };
      item.flows += 1;
      item.bytes += Math.max(0, flow.total_bytes || 0);
      counts.set(label, item);
    }
  }
  return [...counts.values()].sort((a, b) => b.flows - a.flows || a.label.localeCompare(b.label));
}

export interface VisibilityHistoryRecord {
  run_id: string;
  flow_instance_id: number;
  ended_ms: number;
  upload_bytes: number;
  download_bytes: number;
  protocols: string[];
  zone: string | null;
}

/** Deduplicate persisted flow instances by run and ID. No evidence is reconstructed. */
export function historyGroups(records: VisibilityHistoryRecord[]) {
  const seen = new Set<string>();
  const groups = new Map<string, { label: string; flows: number; bytes: number }>();
  for (const record of records) {
    const key = JSON.stringify([record.run_id, record.flow_instance_id]);
    if (seen.has(key)) continue;
    seen.add(key);
    const label = record.zone || 'Not recorded';
    const item = groups.get(label) ?? { label, flows: 0, bytes: 0 };
    item.flows++;
    item.bytes += Math.max(0, record.upload_bytes || 0) + Math.max(0, record.download_bytes || 0);
    groups.set(label, item);
  }
  return [...groups.values()].sort((a, b) => b.flows - a.flows || a.label.localeCompare(b.label));
}
