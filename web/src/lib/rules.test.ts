import { describe, expect, it } from 'vitest';
import { reorderRules } from './rules';

describe('reorderRules', () => {
  it('moves a rule up by swapping distinct priorities', () => {
    const rules = [
      { name: 'high', priority: 500 },
      { name: 'mid', priority: 100 },
      { name: 'low', priority: 10 },
    ];
    const next = reorderRules(rules, 'mid', 1);
    expect(next.find((r) => r.name === 'mid')?.priority).toBe(500);
    expect(next.find((r) => r.name === 'high')?.priority).toBe(100);
    expect(next.sort((a, b) => b.priority - a.priority).map((r) => r.name)).toEqual([
      'mid',
      'high',
      'low',
    ]);
  });

  it('moves a rule down toward the bottom', () => {
    const rules = [
      { name: 'high', priority: 500 },
      { name: 'mid', priority: 100 },
      { name: 'low', priority: 10 },
    ];
    const next = reorderRules(rules, 'mid', -1);
    expect(next.sort((a, b) => b.priority - a.priority).map((r) => r.name)).toEqual([
      'high',
      'low',
      'mid',
    ]);
  });

  it('reorders tied priorities by array order without drifting priority values', () => {
    const rules = [
      { name: 'a', priority: 100 },
      { name: 'b', priority: 100 },
      { name: 'c', priority: 100 },
    ];
    const up = reorderRules(rules, 'b', 1);
    expect(up.map((r) => r.name)).toEqual(['b', 'a', 'c']);
    expect(up.every((r) => r.priority === 100)).toBe(true);
    const down = reorderRules(rules, 'b', -1);
    expect(down.map((r) => r.name)).toEqual(['a', 'c', 'b']);
  });

  it('is a no-op at the boundaries', () => {
    const rules = [
      { name: 'high', priority: 500 },
      { name: 'low', priority: 10 },
    ];
    expect(reorderRules(rules, 'high', 1)).toBe(rules);
    expect(reorderRules(rules, 'low', -1)).toBe(rules);
    expect(reorderRules(rules, 'missing', 1)).toBe(rules);
  });
});
