import { describe, expect, it } from 'vitest';
import {
  actionTone,
  formatBytes,
  formatBytesRate,
  formatDuration,
  formatDurationMs,
  formatNumber,
  formatRate,
  parseList,
  percent,
  shortId,
  titleCase,
} from './format';

describe('format helpers', () => {
  it('formats byte counts with sensible precision', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(1536)).toBe('1.50 KB');
    expect(formatBytes(10 * 1024)).toBe('10.0 KB');
    expect(formatBytes(150 * 1024)).toBe('150 KB');
    expect(formatBytes(undefined)).toBe('0 B');
  });

  it('formats bit rates and byte-derived rates', () => {
    expect(formatRate(0)).toBe('0 bps');
    expect(formatRate(950)).toBe('950 bps');
    expect(formatRate(1500)).toBe('1.50 Kbps');
    expect(formatRate(2_500_000)).toBe('2.50 Mbps');
    expect(formatBytesRate(125_000)).toBe('1.00 Mbps');
  });

  it('formats large counters compactly', () => {
    expect(formatNumber(42)).toBe('42');
    expect(formatNumber(1500)).toBe('1.5k');
    expect(formatNumber(250_000)).toBe('250k');
    expect(formatNumber(1_500_000)).toBe('1.50M');
    expect(formatNumber(2_000_000_000)).toBe('2.00B');
    expect(formatNumber(Number.NaN)).toBe('0');
  });

  it('formats durations at each scale', () => {
    expect(formatDuration(45)).toBe('45s');
    expect(formatDuration(125)).toBe('2m 5s');
    expect(formatDuration(7300)).toBe('2h 1m');
    expect(formatDuration(90_000)).toBe('1d 1h');
    expect(formatDurationMs(250)).toBe('250 ms');
    expect(formatDurationMs(1200)).toBe('1.2 s');
  });

  it('clamps percentages and renders titles', () => {
    expect(percent(0.967)).toBe('97%');
    expect(percent(1.5)).toBe('100%');
    expect(percent(-0.2)).toBe('0%');
    expect(percent(0.5, 1)).toBe('50.0%');
    expect(titleCase('proxy_transport')).toBe('Proxy Transport');
    expect(titleCase('client-to-server')).toBe('Client To Server');
  });

  it('maps actions to tones', () => {
    expect(actionTone('allow')).toBe('ok');
    expect(actionTone('drop')).toBe('danger');
    expect(actionTone('reject')).toBe('danger');
    expect(actionTone('monitor')).toBe('warn');
    expect(actionTone('log')).toBe('warn');
    expect(actionTone('unknown')).toBe('neutral');
  });

  it('parses comma/newline lists and shortens ids', () => {
    expect(parseList('tcp, udp\nicmp , ,')).toEqual(['tcp', 'udp', 'icmp']);
    expect(parseList('   ')).toEqual([]);
    expect(shortId('abcdef123456', 6)).toBe('abcdef…');
    expect(shortId('abc', 6)).toBe('abc');
    expect(shortId(null)).toBe('—');
  });
});
