import { describe, expect, it } from 'vitest';
import {
  allowedVsBlocked,
  correlationLabel,
  correlationTone,
  formatBlockedPercent,
  formatSeconds,
  piholeStateLabel,
  piholeStateTone,
  queryMatchesStatus,
} from './integrations';

describe('integration display helpers', () => {
  it('maps Pi-hole connection states to accessible labels and tones', () => {
    expect(piholeStateTone('connected')).toBe('ok');
    expect(piholeStateTone('degraded')).toBe('warn');
    expect(piholeStateTone('error')).toBe('danger');
    expect(piholeStateTone('simulated')).toBe('info');
    expect(piholeStateTone('disabled')).toBe('neutral');
    expect(piholeStateLabel('degraded')).toContain('stale');
    expect(piholeStateLabel('simulated')).toContain('Simulated');
  });

  it('distinguishes confirmed observations from inferred associations', () => {
    expect(correlationTone('confirmed')).toBe('ok');
    expect(correlationTone('inferred')).toBe('warn');
    expect(correlationLabel('confirmed')).toBe('Confirmed observation');
    expect(correlationLabel('inferred')).toBe('Inferred association');
  });

  it('formats Pi-hole percentages and response times safely', () => {
    expect(formatBlockedPercent(25)).toBe('25.0%');
    expect(formatBlockedPercent(250)).toBe('100.0%');
    expect(formatBlockedPercent(undefined)).toBe('0.0%');
    expect(formatSeconds(0.012)).toBe('12 ms');
    expect(formatSeconds(1.25)).toBe('1.250 s');
    expect(formatSeconds(null)).toBe('—');
  });

  it('computes bounded allowed versus blocked breakdown', () => {
    const breakdown = allowedVsBlocked(120, 30);
    expect(breakdown.allowed).toBe(90);
    expect(breakdown.blockedShare).toBeCloseTo(0.25);
    expect(breakdown.allowedShare).toBeCloseTo(0.75);
    expect(allowedVsBlocked(10, 999).blocked).toBe(10);
    expect(allowedVsBlocked(0, 0).blockedShare).toBe(0);
  });

  it('filters blocked and allowed query statuses', () => {
    expect(queryMatchesStatus(true, 'blocked')).toBe(true);
    expect(queryMatchesStatus(true, 'allowed')).toBe(false);
    expect(queryMatchesStatus(false, 'all')).toBe(true);
  });
});
