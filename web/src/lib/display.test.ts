import { describe, expect, it } from 'vitest';
import { columnVisible, defaultDisplayPreferences, readDisplayPreferences, sectionOpen, setScopeSections } from './display';

describe('console display preferences', () => {
  it('restores standard defaults for empty and corrupted storage', () => {
    for (const raw of [null, 'broken', 'null', '{"mode":"unsupported"}']) {
      expect(readDisplayPreferences(raw)).toEqual(defaultDisplayPreferences());
    }
  });

  it('validates and persists only known layout choices', () => {
    const stored = '{"mode":"compact","sections":{"flow.trace":true,"flow.parser":"open","flow.123.client":"192.0.2.5"},"columns":{"flows.seen":true,"detections.time":true,"packet.raw":true}}';
    expect(readDisplayPreferences(stored)).toEqual({
      mode: 'compact', sections: { 'flow.trace': true }, columns: { 'flows.seen': true, 'detections.time': true },
    });
  });

  it('opens progressively more sections and columns and honors manual choices', () => {
    const standard = defaultDisplayPreferences();
    expect(sectionOpen(standard, 'flow', 'trace')).toBe(true);
    expect(sectionOpen(standard, 'flow', 'raw')).toBe(false);
    expect(columnVisible(standard, 'flows', 'seen')).toBe(true);
    expect(columnVisible(standard, 'flows', 'rule')).toBe(true);
    expect(columnVisible({ ...standard, mode: 'compact' }, 'flows', 'seen')).toBe(false);
    expect(sectionOpen({ ...standard, mode: 'compact' }, 'flow', 'trace')).toBe(false);
    expect(sectionOpen({ ...standard, mode: 'advanced' }, 'flow', 'raw')).toBe(true);
    expect(columnVisible({ ...standard, mode: 'advanced' }, 'flows', 'rule')).toBe(true);
    expect(columnVisible({ ...standard, columns: { 'flows.seen': true } }, 'flows', 'seen')).toBe(true);
  });

  it('applies expand and collapse to the requested section group only', () => {
    const standard = defaultDisplayPreferences();
    const expanded = setScopeSections(standard, 'flow', true);
    expect(sectionOpen(expanded, 'flow', 'raw')).toBe(true);
    expect(sectionOpen(expanded, 'pcap', 'flowFingerprints')).toBe(false);
    const collapsed = setScopeSections(expanded, 'flow', false);
    expect(sectionOpen(collapsed, 'flow', 'trace')).toBe(false);
    expect(sectionOpen(collapsed, 'overview', 'traffic')).toBe(true);
    expect(readDisplayPreferences(JSON.stringify(collapsed))).toEqual(collapsed);
  });
});
