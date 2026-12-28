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
