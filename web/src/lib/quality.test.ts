import { describe, expect, it } from 'vitest';
import { formatQualityCount, formatQualityRatio, parseQualitySummary } from './quality';

describe('detection quality summary parsing', () => {
  it('rejects invalid JSON and summaries without baseline or candidate data', () => {
    const bad = parseQualitySummary('{not json');
    expect(bad.summary).toBeNull();
    expect(bad.errors[0]).toContain('Could not parse JSON');
    const empty = parseQualitySummary('{"source":"lab"}');
    expect(empty.summary).toBeNull();
    expect(empty.errors[0]).toContain('No baseline or candidate metrics');
  });

  it('parses labeled lab summaries with confusion matrices and derived metrics', () => {
    const raw = JSON.stringify({
      source: 'lab',
      baseline: {
        confusion_matrix: { tp: 80, fp: 20, tn: 180, fn: 20 },
        sessions: 300,
      },
      candidate: {
        metrics: {
          tp: 95,
          fp: 5,
          tn: 195,
          fn: 5,
          flows: 300,
        },
        misses: [
          { session_id: 's-14', expected: 'socks5', predicted: 'unknown', reason: 'truncated handshake' },
          's-22',
        ],
        false_alarms: [{ id: 'b-3', protocol: 'tls', expected: 'benign', predicted: 'socks5', note: 'reused fixture' }],
        confusion_matrices: {
          socks5: { tp: 95, fp: 5, fn: 5 },
          tls: { tp: 40, fp: 1, fn: 0 },
        },
      },
    });
    const { summary, errors } = parseQualitySummary(raw);
    expect(errors).toEqual([]);
    expect(summary).not.toBeNull();
    expect(summary?.source).toBe('lab');
    expect(summary?.sourceLabel).toBe('Lab data');
    expect(summary?.sourceRecognized).toBe(true);
    expect(summary?.warnings).toEqual([]);

    expect(summary?.baseline.counts).toEqual({ tp: 80, fp: 20, tn: 180, fn: 20 });
    expect(summary?.baseline.precision).toBeCloseTo(0.8);
    expect(summary?.baseline.recall).toBeCloseTo(0.8);
    expect(summary?.baseline.f1).toBeCloseTo(0.8);
    expect(summary?.baseline.precisionComputed).toBe(true);
    expect(summary?.baseline.sessions).toBe(300);

    expect(summary?.candidate.counts).toEqual({ tp: 95, fp: 5, tn: 195, fn: 5 });
    expect(summary?.candidate.precision).toBeCloseTo(0.95);
    expect(summary?.candidate.recall).toBeCloseTo(0.95);
    expect(summary?.candidate.f1).toBeCloseTo(0.95);
    expect(summary?.candidate.flows).toBe(300);

    expect(summary?.misses).toHaveLength(2);
    expect(summary?.misses[0].label).toContain('s-14');
    expect(summary?.misses[0].label).toContain('socks5 → unknown');
    expect(summary?.misses[0].detail).toContain('truncated handshake');
    expect(summary?.falseAlarms[0].label).toContain('b-3');
    expect(summary?.falseAlarms[0].label).toContain('tls');

    expect(summary?.candidateFamilies).toHaveLength(2);
    const socks = summary?.candidateFamilies.find((row) => row.family === 'socks5');
    expect(socks?.precision).toBeCloseTo(0.95);
    expect(socks?.counts.tp).toBe(95);
  });

  it('parses the Axion two-VPS lab summary schema (hosts, baseline_comparison, regressions)', () => {
    const raw = JSON.stringify({
      run_id: 'run-1',
      suite: 'full',
      hosts: {
        vps: {
          status: 'completed',
          case_count: 3724,
          evaluations: {
            binary_default_block: { tp: 400, fp: 1, tn: 3000, fn: 2 },
            families: {
              socks5: { total: 100, expected_protocol_present: 100, client_success: 100, origin_success: 95, unintended_block: 0, abstentions: 0 },
              baseline_http: { total: 1500, expected_protocol_present: 1500, client_success: 1500, origin_success: 1500, unintended_block: 0, abstentions: 0 },
            },
          },
        },
        oracle: {
          status: 'completed',
          case_count: 3724,
          evaluations: {
            binary_default_block: { tp: 407, fp: 0, tn: 3314, fn: 0 },
            families: {
              socks5: { total: 100, expected_protocol_present: 100, client_success: 100, origin_success: 95, unintended_block: 0, abstentions: 0 },
            },
          },
        },
      },
      baseline_comparison: {
        confusion: {
          baseline: { tp: 100, fp: 2, tn: 200, fn: 50 },
          candidate: { tp: 150, fp: 1, tn: 250, fn: 10 },
        },
        families: {
          socks5: {
            baseline: { total: 20, expected_protocol_present: 10, client_success: 20, origin_success: 18, unintended_block: 0 },
            candidate: { total: 20, expected_protocol_present: 20, client_success: 20, origin_success: 18, unintended_block: 0 },
          },
        },
      },
      regressions: [
        { kind: 'expected_finding_missing', scenario: 'http_forward_absolute_get', family: 'http_proxy', reproduction: 'rerun smoke' },
        { kind: 'unintended_auto_block', scenario: 'benign_origin_absolute_form', family: 'http_proxy_control', reproduction: 'rerun smoke' },
      ],
    });
    const { summary, errors } = parseQualitySummary(raw);
    expect(errors).toEqual([]);
    expect(summary).not.toBeNull();
    expect(summary?.source).toBe('lab');
    expect(summary?.sourceLabel).toBe('Lab data');
    expect(summary?.sourceRecognized).toBe(true);
    expect(summary?.warnings.join(' ')).toContain('Axion two-VPS lab summary');
    expect(summary?.warnings.join(' ')).toContain('inferred as lab');
    expect(summary?.candidate.counts).toEqual({ tp: 150, fp: 1, tn: 250, fn: 10 });
    expect(summary?.candidate.precision).toBeCloseTo(150 / 151);
    expect(summary?.candidate.recall).toBeCloseTo(150 / 160);
    expect(summary?.baseline.counts).toEqual({ tp: 100, fp: 2, tn: 200, fn: 50 });
    expect(summary?.baseline.recall).toBeCloseTo(100 / 150);
    const socks = summary?.candidateFamilies.find((row) => row.family === 'socks5');
    expect(socks?.note).toContain('expected finding 200/200');
    expect(socks?.note).toContain('origin ok 190');
    expect(socks?.counts.tp).toBeNull();
    expect(summary?.baselineFamilies).toHaveLength(1);
    expect(summary?.baselineFamilies[0].note).toContain('expected finding 10/20');
    expect(summary?.misses).toHaveLength(1);
    expect(summary?.misses[0].label).toContain('http_forward_absolute_get');
    expect(summary?.falseAlarms).toHaveLength(1);
    expect(summary?.falseAlarms[0].label).toContain('benign_origin_absolute_form');
  });

  it('preserves provided precision/recall/F1 and warns on unlabeled sources', () => {
    const { summary } = parseQualitySummary({
      candidate: { precision: 0.98, recall: 0.97, f1: 0.975 },
      baseline: { precision: 0.9, recall: 0.85 },
    });
    expect(summary?.source).toBe('unlabeled');
    expect(summary?.sourceRecognized).toBe(false);
    expect(summary?.warnings.join(' ')).toContain('Data source is unlabeled');
    expect(summary?.candidate.precision).toBe(0.98);
    expect(summary?.candidate.precisionComputed).toBe(false);
    expect(summary?.candidate.f1).toBe(0.975);
    expect(summary?.baseline.f1).toBeCloseTo((2 * 0.9 * 0.85) / (0.9 + 0.85));
  });

  it('distinguishes demo, live and synthetic sources and handles insufficient denominators', () => {
    expect(parseQualitySummary({ source: 'demo', candidate: {} }).summary?.sourceLabel).toBe('Demo data');
    expect(parseQualitySummary({ source: 'live capture', candidate: {} }).summary?.sourceLabel).toBe('Live data');
    expect(parseQualitySummary({ meta: { source: 'synthetic' }, candidate: {} }).summary?.sourceLabel).toBe(
      'Synthetic data',
    );
    const other = parseQualitySummary({ source: 'mystery', candidate: {} }).summary;
    expect(other?.source).toBe('other');
    expect(other?.warnings.join(' ')).toContain('mystery');
    const empty = parseQualitySummary({ candidate: { confusion_matrix: { tp: 0, fp: 0, fn: 0 } } }).summary;
    expect(empty?.candidate.precision).toBeNull();
    expect(empty?.candidate.recall).toBeNull();
    expect(empty?.candidate.f1).toBeNull();
    expect(formatQualityRatio(null)).toBe('insufficient data');
    expect(formatQualityRatio(0.967)).toBe('96.7%');
    expect(formatQualityCount(null)).toBe('—');
    expect(formatQualityCount(42)).toBe('42');
  });
});
