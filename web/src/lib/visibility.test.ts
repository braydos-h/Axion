import { describe, expect, it } from 'vitest';
import type { Flow, Finding } from './types';
import { encryptionObservation, summarizeVisibility } from './visibility';

const finding = (protocol: string, evidence_strength = 'deterministic_parser'): Finding => ({ protocol, evidence_strength, category: 'encrypted', confidence: 0.9, evidence: [] });
const flow = (id: number, findings: Finding[], total_bytes = 10): Flow => ({ id, findings, total_bytes } as Flow);

describe('visibility aggregation', () => {
  it('keeps weak encryption hints unknown and detects mixed observed layers', () => {
    expect(encryptionObservation(flow(1, [finding('tls', 'weak_heuristic')]))).toBe('unknown');
    expect(encryptionObservation(flow(2, [finding('tls'), finding('http-connect')]))).toBe('mixed');
    expect(encryptionObservation(flow(3, [finding('future-protocol')]))).toBe('unknown');
  });
  it('counts flow instances once, not findings or duplicate rows', () => {
    const a = flow(1, [finding('tls'), finding('tls'), finding('http1')]);
    const b = flow(2, [finding('opaque-encrypted-stream', 'weak_heuristic')], 20);
    const result = summarizeVisibility([a, a, b]);
    expect(result.flows).toBe(2);
    expect(result.bytes).toBe(30);
    expect(result.states.mixed.flows).toBe(1);
    expect(result.deterministic).toBe(1);
    expect(result.weak).toBe(1);
    expect(result.insufficient).toBe(1);
  });
  it('handles no observed flows', () => {
    expect(summarizeVisibility([]).flows).toBe(0);
  });
});
import { visibilityGroups, matchesVisibility, historyGroups, abstentionReason } from './visibility';

describe('visibility drilldown and history', () => {
  it('deduplicates overlapping finding groups and filters the same flow', () => {
    const f = flow(10, [
      { ...finding('tls'), family: 'tls' },
      { ...finding('tls'), family: 'tls' },
      { ...finding('http1', 'structural_heuristic'), family: 'http' },
    ], 100);
    expect(visibilityGroups([f, f], 'family')).toEqual([
      { label: 'http', flows: 1, bytes: 100 }, { label: 'tls', flows: 1, bytes: 100 },
    ]);
    expect(matchesVisibility(f, { kind: 'family', value: 'tls' })).toBe(true);
    expect(matchesVisibility(f, { kind: 'strength', value: 'weak_heuristic' })).toBe(false);
  });
  it('separates incomplete, weak-only, and absent evidence', () => {
    const incomplete = { ...flow(1, []), incomplete: true };
    const weak = flow(2, [finding('opaque-encrypted-stream', 'weak_heuristic')]);
    expect(abstentionReason(incomplete)).toBe('Incomplete flow');
    expect(abstentionReason(weak)).toBe('Weak evidence only');
    expect(abstentionReason(flow(3, []))).toBe('No qualifying finding');
  });
  it('counts persisted identities by run plus instance and groups by zone', () => {
    const record = { run_id: 'run-a', flow_instance_id: 1, ended_ms: 1, upload_bytes: 10, download_bytes: 5, protocols: ['tls'], zone: null };
    const secondRun = { ...record, run_id: 'run-b', zone: 'lan' };
    expect(historyGroups([record, record, secondRun])).toEqual([
      { label: 'lan', flows: 1, bytes: 15 }, { label: 'Not recorded', flows: 1, bytes: 15 },
    ]);
    expect(historyGroups([record, secondRun])).toHaveLength(2);
  });
});
