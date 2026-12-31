import { describe, it, expect } from 'vitest';
// Synthetic test data: counters and labels below are not experimental results.
const completeFlow = (id: string, protocol: string, peer: string) => ({
  flow_id: id,
  source_capture_id: `capture-${id}`,
  duplicate_group: `synthetic-test:${peer}:35047`,
  correlation_status: 'matched',
  expected_protocol: protocol,
  observed_protocols: [protocol],
  capture_completeness: 'complete',
  finding_evidence_strength: 'deterministic_parser',
  classification_confidence: 0.97,
  classification_time_ms: 1,
  exclusion_reason: null,
});
const actualFixture = {
  schema: 1,
  kind: 'axion-browser-evaluation',
  run_id: 'synthetic-test',
  cohort: 'development',
  dataset_origin: 'synthetic',
  total_sessions: 3,
  completed_sessions: 2,
  excluded_sessions: 1,
  offline_loopback_override: true,
  sessions: [
    {
      run_id: 'synthetic-test',
      session_id: 's1',
      sequence: 0,
      scenario_id: 'http1',
      browser: 'chromium',
      browser_version: '1.0',
      axion_version: '2.5',
      status: 'completed',
      server_confirmed_outcome: true,
      independently_verified_protocol: { http: ['HTTP/1.1'], tls: [] },
      requests: [
        { session_id: 's1', connection_id: '127.0.0.1:10001', server_port: 35047, http_version: 'HTTP/1.1', tls_version: null, status: 200 },
        { session_id: 's1', connection_id: '127.0.0.1:10002', server_port: 35047, http_version: 'HTTP/1.1', tls_version: null, status: 200 },
      ],
      flows: [completeFlow('one', 'http1', '127.0.0.1:10001'), { ...completeFlow('partial', 'http1', '127.0.0.1:10002'), capture_completeness: 'partial', exclusion_reason: 'partial capture' }],
    },
    {
      run_id: 'synthetic-test',
      session_id: 's2',
      sequence: 1,
      scenario_id: 'https',
      browser: 'chromium',
      browser_version: '1.0',
      axion_version: '2.5',
      status: 'completed',
      server_confirmed_outcome: true,
      independently_verified_protocol: { http: ['HTTP/1.1'], tls: ['TLSv1.3'] },
      requests: [{ session_id: 's2', connection_id: '127.0.0.1:10003', server_port: 35047, http_version: 'HTTP/1.1', tls_version: 'TLSv1.3', status: 200 }],
      flows: [completeFlow('two', 'tls', '127.0.0.1:10003')],
    },
    { run_id: 'synthetic-test', session_id: 's3', sequence: 2, scenario_id: 'http3', browser: 'chromium', browser_version: null, axion_version: '2.5', status: 'unsupported', flows: [] },
  ],
};
import { importAccuracy, summarize, compareRuns, wilson, csv, type AccuracyRun } from './accuracy';

const actual = () => importAccuracy(JSON.stringify(actualFixture));

describe('independently labelled evaluation', () => {
  it('imports synthetic flows and excludes incomplete observations', () => {
    const run = actual(), result = summarize(run);
    expect(run.sessions).toBe(3);
    expect(run.completed).toBe(2);
    expect(result.values).toHaveLength(3);
    expect(result.scored).toHaveLength(2);
    expect(result.recognized).toBe(2);
    expect(result.excluded).toBe(1);
    expect(run.warnings.join(' ')).toContain('loopback bypass');
  });
  it('rejects malformed confidence and counts', () => {
    const root = JSON.parse(JSON.stringify(actualFixture));
    root.completed_sessions = 99;
    expect(() => importAccuracy(JSON.stringify(root))).toThrow();
    root.completed_sessions = 2;
    const f = root.sessions.find((x: any) => x.flows?.length).flows[0];
    f.classification_confidence = 1.1;
    expect(() => importAccuracy(JSON.stringify(root))).toThrow();
  });
  it('never scores a protocol without origin verification', () => {
    const root = JSON.parse(JSON.stringify(actualFixture));
    for (const s of root.sessions) s.requests = [];
    expect(summarize(importAccuracy(JSON.stringify(root))).scored).toHaveLength(0);
  });
  it('does not borrow a verified protocol from a different connection in the same session', () => {
    const root = JSON.parse(JSON.stringify(actualFixture));
    root.sessions[0].requests[0].tls_version = 'TLSv1.3';
    root.sessions[0].independently_verified_protocol = { http: ['HTTP/1.1'], tls: [] };
    const result = summarize(importAccuracy(JSON.stringify(root)));
    expect(result.scored).toHaveLength(1);
    expect(result.scored[0].protocol).toBe('tls');
  });
  it('deduplicates before filtering and excludes conflicting duplicates', () => {
    const run = actual();
    const original = run.flows.find((f) => f.eligible)!;
    const duplicate = { ...original, browser: 'different' };
    const result = summarize({ ...run, flows: [original, duplicate] });
    expect(result.scored).toHaveLength(1);
    expect(result.duplicates).toBe(1);
    expect(summarize({ ...run, flows: [original, { ...duplicate, observed: [] }] }).scored).toHaveLength(0);
  });
  it('returns unavailable for zero denominators and a non-zero upper bound for zero false positives', () => {
    expect(wilson(0, 0)).toBeNull();
    const interval = wilson(0, 20)!;
    expect(interval[1]).toBeGreaterThan(0);
  });
  it('requires matching composition, distinct identities and known versions for run comparisons', () => {
    const a = actual();
    const b: AccuracyRun = { ...a, run: 'another', version: '2.6', flows: a.flows.map((f) => ({ ...f, key: 'new-' + f.key, duplicate: 'new-' + f.duplicate })) };
    expect(compareRuns(a, b)?.difference).toBe(0);
    expect(compareRuns(a, { ...b, cohort: 'held_out' })).toBeNull();
    expect(compareRuns(a, { ...b, flows: b.flows.map((f) => ({ ...f, scenario: 'different' })) })).toBeNull();
    expect(compareRuns(a, { ...b, flows: a.flows })).toBeNull();
    expect(compareRuns(a, { ...b, version: null })).toBeNull();
  });
  it('imports legacy laboratory identification summaries without decision claims', () => {
    const legacy = importAccuracy(
      JSON.stringify({
        run_id: 'legacy',
        hosts: {
          vps: {
            case_count: 4,
            evaluations: {
              families: { socks5: { total: 4, expected_protocol_present: 3, client_success: 4, origin_success: 4 } },
            },
          },
        },
      }),
    );
    expect(legacy.source).toBe('legacy');
    expect(legacy.warnings.join(' ')).toContain('Legacy laboratory metrics');
    const output = csv(legacy);
    expect(output).toContain('sessions,eligible,recognized,unclassified,other_only,excluded');
    expect(output).not.toContain('127.0.0.1');
  });
  it('exports only numerical aggregates and applies active filters', () => {
    const output = csv(actual(), { browser: 'absent', scenario: '', protocol: '', evidence: '', min: '', max: '' });
    expect(output).toContain('3,0,0,0,0,0');
    expect(output).not.toContain('127.0.0.1');
  });
});
