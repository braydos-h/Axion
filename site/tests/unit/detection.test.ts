import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  detectionGroups,
  detectionRows,
  eligibilityLabels,
  filterDetectionRows,
  isValidEligibility,
  isValidGroup,
  normalizeSearchTokens
} from '#lib/content/detection';
import { stateFromSearch } from '#lib/demo/url-state';
import { getFlow, getScenario } from '#lib/demo/scenarios';
import { siteRoot } from './helpers';

describe('detection matrix data', () => {
  it('covers all five groups and every required signal', () => {
    expect(detectionRows).toHaveLength(21);
    expect(detectionGroups.map((group) => group.id)).toEqual([
      'direct',
      'metadata',
      'transport',
      'weak',
      'unavailable'
    ]);
    for (const group of detectionGroups) {
      expect(detectionRows.some((row) => row.group === group.id)).toBe(true);
      expect(group.summary.length).toBeGreaterThan(40);
    }
    const counts = Object.fromEntries(
      detectionGroups.map((group) => [group.id, detectionRows.filter((row) => row.group === group.id).length])
    );
    expect(counts).toEqual({ direct: 5, metadata: 5, transport: 3, weak: 3, unavailable: 5 });

    const signals = detectionRows.map((row) => row.signal.toLowerCase()).join(' | ');
    for (const needle of [
      'socks5',
      'socks4',
      'connect',
      'vless',
      'trojan',
      'tls',
      'quic initial',
      'http/1.1',
      'dns',
      'websocket',
      'grpc',
      'vmess',
      'reality',
      'xtls'
    ]) {
      expect(signals).toContain(needle);
    }
  });

  it('gives every row complete fields and accurate eligibility', () => {
    const ids = new Set<string>();
    for (const row of detectionRows) {
      expect(ids.has(row.id)).toBe(false);
      ids.add(row.id);
      for (const value of [row.signal, row.evidence, row.category, row.score, row.autoBlock, row.limitations, row.example, row.guideHeading]) {
        expect(value.trim().length).toBeGreaterThan(0);
      }
      expect(isValidEligibility(row.eligibility)).toBe(true);
      expect(eligibilityLabels[row.eligibility]).toBeTruthy();
      if (row.group === 'direct') {
        expect(row.eligibility).toBe('yes');
        expect(row.autoBlock).toMatch(/^Yes/);
        expect(row.category).toContain('proxy');
      }
      if (row.group === 'weak') {
        expect(row.eligibility).toBe('no');
        expect(row.category).toBe('obfuscation');
        expect(row.autoBlock).toMatch(/never auto-block/i);
      }
      if (row.group === 'unavailable') {
        expect(row.eligibility).toBe('unavailable');
        expect(row.score).toBe('Unavailable');
      }
      if (row.group === 'transport' && row.id !== 'flow-heuristics') {
        expect(row.eligibility).toBe('explicit');
        expect(row.autoBlock).toContain('explicit rule');
      }
      if (row.id === 'flow-heuristics') {
        expect(row.eligibility).toBe('no');
        expect(row.score).toContain('supporting');
      }
    }
  });

  it('links expanded rows to real guided demos and detection guide headings', () => {
    const detectionGuide = JSON.parse(
      fs.readFileSync(path.join(siteRoot, 'src/lib/content/generated/guides/detection.json'), 'utf8')
    );
    const anchors = new Set(detectionGuide.toc.map((item: { id: string }) => item.id));
    for (const row of detectionRows) {
      expect(row.guideHref.startsWith('/docs/detection/#')).toBe(true);
      const anchor = row.guideHref.split('#')[1];
      expect(anchors.has(anchor), `${row.id} -> ${anchor}`).toBe(true);
      if (row.demo) {
        expect(row.demo.href.startsWith('/demo/?')).toBe(true);
        const query = row.demo.href.split('?')[1];
        const state = stateFromSearch(query);
        const scenario = getScenario(state.scenarioId);
        expect(scenario, row.demo.href).toBeTruthy();
        expect(scenario!.flows.some((flow) => flow.id === state.flowId)).toBe(true);
        const params = new URLSearchParams(query);
        if (params.get('flow')) {
          expect(getFlow(scenario!, params.get('flow'))).toBeTruthy();
        }
        expect(state.step).toBe('evidence');
      }
    }
    expect(detectionRows.filter((row) => row.demo).length).toBeGreaterThanOrEqual(7);
  });

  it('filters by tokens and groups with AND semantics', () => {
    expect(normalizeSearchTokens('  QUIC  Initial ')).toEqual(['quic', 'initial']);
    expect(normalizeSearchTokens('a b c d e f g h i j')).toHaveLength(8);

    const quic = filterDetectionRows(detectionRows, { query: 'quic', group: 'all' });
    expect(quic.map((row) => row.id)).toEqual(['quic-initial', 'quic-later']);

    const direct = filterDetectionRows(detectionRows, { query: '', group: 'direct' });
    expect(direct).toHaveLength(5);
    expect(direct.every((row) => row.group === 'direct')).toBe(true);

    const combined = filterDetectionRows(detectionRows, { query: 'socks5 greeting', group: 'direct' });
    expect(combined.map((row) => row.id)).toEqual(['socks5-request']);
    expect(filterDetectionRows(detectionRows, { query: 'socks5', group: 'metadata' })).toEqual([]);

    const never = filterDetectionRows(detectionRows, { query: 'never auto-block', group: 'all' });
    expect(never.map((row) => row.id)).toEqual(
      expect.arrayContaining(['opaque-encrypted-stream', 'reality-suspected', 'xtls-suspected'])
    );

    expect(filterDetectionRows(detectionRows, { query: 'no-such-signal-xyz', group: 'all' })).toEqual([]);
    expect(filterDetectionRows(detectionRows, { query: '', group: 'all' })).toHaveLength(21);
  });

  it('validates group identifiers', () => {
    expect(isValidGroup('direct')).toBe(true);
    expect(isValidGroup('unavailable')).toBe(true);
    expect(isValidGroup('all')).toBe(false);
    expect(isValidGroup('<script>')).toBe(false);
    expect(isValidEligibility('yes')).toBe(true);
    expect(isValidEligibility('probably')).toBe(false);
  });
});
