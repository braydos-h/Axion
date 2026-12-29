import { describe, expect, it } from 'vitest';
import { addCompatibilityRun, comparisonTotals, COMPATIBILITY_MAX_BYTES, parseCompatibilityReport, type CompatibilityReport } from './compatibility';
import { feedbackCounts } from './feedback';

const sanitized = {
  schema_version: 1, report_type: 'axion-parser-compatibility', sanitized: true,
  generated_at: '2026-01-01T00:00:00Z', engines: { tshark: '4.4.0' },
  corpus: [{
    id: 'dns', source_repository: 'local', commit: 'working-tree', path: 'tests/fixtures/benign_dns.pcap',
    sha256: 'a'.repeat(64), license: 'GPL-3.0-only', limitations: [], protocols: ['dns'],
  }],
  fields: [
    { protocol: 'dns', field: 'qtype', counts: { match: 4, unsupported_field: 1 } },
    { protocol: 'dns', field: 'qname', counts: { match: 2, reference_engine_disagreement: 1 } },
    { protocol: 'capture', field: 'reader', counts: { test_execution_failure: 1 } },
  ],
  regressions: [{
    fixture: 'dns', protocol: 'dns', field: 'qname', engine: 'tshark',
    previous: 'match', current: 'unsupported_field', minimum_matches: 3, observed_matches: 2,
  }],
  totals: { match: 6, unsupported_field: 1, reference_engine_disagreement: 1, test_execution_failure: 1 },
  baseline: { label: 'Reviewed DNS baseline', reviewed_at: '2026-01-01T00:00:00+00:00' },
};

describe('sanitized parser compatibility reports', () => {
  it('preserves provenance, reviewed regressions and category totals', () => {
    const report = parseCompatibilityReport(JSON.stringify(sanitized));
    expect(report.corpus[0].path).toContain('benign_dns.pcap');
    expect(report.regressions[0].observed_matches).toBe(2);
    expect(comparisonTotals(report)).toEqual({
      match: 6, confirmed_axion_discrepancy: 0, reference_engine_disagreement: 1,
      unsupported_field: 1, expected_semantic_difference: 0, invalid_or_incomplete_capture: 0,
      test_execution_failure: 1,
    });
  });

  it('rejects raw reports and unexpected nested packet keys', () => {
    expect(() => parseCompatibilityReport(JSON.stringify({ ...sanitized, sanitized: false }))).toThrow(/sanitized/i);
    expect(() => parseCompatibilityReport(JSON.stringify({ ...sanitized, rows: [{ flow: '192.0.2.5' }] }))).toThrow(/sanitized/i);
    expect(() => parseCompatibilityReport(JSON.stringify({
      ...sanitized, fields: [{ ...sanitized.fields[0], actual: '192.0.2.5' }],
    }))).toThrow(/invalid/i);
  });

  it('rejects out of range counts, unknown outcomes and oversized inputs', () => {
    for (const counts of [{ match: -1 }, { match: 1.5 }, { good: 3 }]) {
      expect(() => parseCompatibilityReport(JSON.stringify({
        ...sanitized, fields: [{ protocol: 'dns', field: 'qname', counts }],
      }))).toThrow(/invalid/i);
    }
    expect(() => parseCompatibilityReport(' '.repeat(COMPATIBILITY_MAX_BYTES + 1))).toThrow(/2 MiB/i);
  });

  it('rejects totals that contradict the per-field results', () => {
    expect(() => parseCompatibilityReport(JSON.stringify({ ...sanitized, totals: { match: 900 } }))).toThrow(/totals/i);
  });

  it('keeps a bounded history with the latest import first', () => {
    const report = parseCompatibilityReport(JSON.stringify(sanitized));
    const reports: CompatibilityReport[] = [];
    const history = Array.from({ length: 8 }, (_, index) => index).reduce(
      (previous, index) => addCompatibilityRun(previous, { ...report, engines: { tshark: `4.4.${index}` } }),
      reports,
    );
    expect(history.map((run) => run.engines.tshark)).toEqual(['4.4.7', '4.4.6', '4.4.5', '4.4.4', '4.4.3', '4.4.2']);
  });
});

describe('local feedback count export', () => {
  it('counts review statuses without copying flow details', () => {
    const item = { status: 'pending_review' as const, flowId: 42, note: 'Private packet details' };
    expect(feedbackCounts([item, { status: 'pending_review' }, { status: 'confirmed_false_positive' }])).toEqual({
      schema_version: 1, pending_review: 2, confirmed_false_positive: 1, dismissed: 0,
    });
  });
});
