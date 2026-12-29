export interface PrioritizedRule {
  name: string;
  priority: number;
}

/**
 * Move a rule one position up (direction > 0, higher priority) or down
 * (direction < 0) in a descending-priority list without corrupting priorities.
 * Distinct adjacent priorities are swapped; equal priorities are reordered in
 * the underlying array because the list sort is stable for ties.
 */
export function reorderRules<T extends PrioritizedRule>(
  rules: T[],
  name: string,
  direction: number,
): T[] {
  if (direction === 0) return rules;
  const sorted = [...rules].sort((a, b) => b.priority - a.priority);
  const index = sorted.findIndex((rule) => rule.name === name);
  const target = index - (direction > 0 ? 1 : -1);
  if (index < 0 || target < 0 || target >= sorted.length) return rules;
  const moving = sorted[index];
  const neighbor = sorted[target];
  if (moving.priority !== neighbor.priority) {
    return rules.map((rule) => {
      if (rule.name === moving.name) return { ...rule, priority: neighbor.priority };
      if (rule.name === neighbor.name) return { ...rule, priority: moving.priority };
      return rule;
    });
  }
  const list = [...rules];
  const from = list.findIndex((rule) => rule.name === moving.name);
  if (from < 0) return rules;
  const [item] = list.splice(from, 1);
  const neighborIndex = list.findIndex((rule) => rule.name === neighbor.name);
  if (neighborIndex < 0) return rules;
  const insertAt = direction > 0 ? neighborIndex : neighborIndex + 1;
  list.splice(insertAt, 0, item);
  return list;
}

export const fingerprintMatcherLabels = {
  tls_ja3: 'JA3',
  tls_ja3s: 'JA3S',
  tls_ja4: 'JA4 (TLS)',
  quic_ja4: 'JA4 (QUIC)',
} as const;

export const fingerprintMatchers = Object.keys(fingerprintMatcherLabels) as (keyof typeof fingerprintMatcherLabels)[];
