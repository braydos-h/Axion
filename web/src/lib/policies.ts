import type { Finding } from './types';
import { parseList, titleCase } from './format';

function parseIpv4(value: string): boolean {
  const parts = value.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255);
}

function parseIpv6(value: string): boolean {
  if (!value.includes(':') || !/^[0-9a-fA-F:]+$/.test(value)) return false;
  if (value.includes(':::')) return false;
  const doubleColons = value.split('::').length - 1;
  if (doubleColons > 1) return false;
  const groups = value.split(':').filter((part) => part.length > 0);
  if (groups.some((part) => !/^[0-9a-fA-F]{1,4}$/.test(part))) return false;
  if (doubleColons === 0) return groups.length === 8;
  return groups.length < 8;
}

/** Validate and normalise a single CIDR (bare IPv4/IPv6 becomes /32 or /128). */
export function normalizeCidr(raw: string): string | null {
  const value = raw.trim();
  if (!value || /\s/.test(value)) return null;
  const slash = value.indexOf('/');
  const address = slash >= 0 ? value.slice(0, slash) : value;
  const prefixText = slash >= 0 ? value.slice(slash + 1) : '';
  if (slash >= 0 && (!/^\d{1,3}$/.test(prefixText))) return null;
  if (parseIpv4(address)) {
    if (slash >= 0) {
      const prefix = Number(prefixText);
      return prefix >= 0 && prefix <= 32 ? `${address}/${prefix}` : null;
    }
    return `${address}/32`;
  }
  if (parseIpv6(address)) {
    if (slash >= 0) {
      const prefix = Number(prefixText);
      return prefix >= 0 && prefix <= 128 ? `${address}/${prefix}` : null;
    }
    return `${address}/128`;
  }
  return null;
}

/** Validate and normalise a newline/comma-separated global allowlist. */
export function parseAllowlistCidrs(raw: string): { cidrs: string[]; errors: string[] } {
  const cidrs: string[] = [];
  const errors: string[] = [];
  for (const item of parseList(raw)) {
    const normalized = normalizeCidr(item);
    if (!normalized) errors.push(`Invalid CIDR "${item}".`);
    else cidrs.push(normalized);
  }
  return { cidrs, errors };
}

export interface SimFlowSummary {
  id: number;
  client: string;
  server: string;
  protocol: string;
  transport?: string;
  protocols: string[];
  sni: string | null;
  findings?: Finding[];
  confidence: number;
  bytes: number;
  current_action: string;
}

export interface SimDecisionSummary {
  action: string;
  matched_rule: string | null;
  reason: string;
  log: boolean;
}

export interface SimItemLike {
  flow: SimFlowSummary;
  current: SimDecisionSummary;
  candidate: SimDecisionSummary;
  changed: boolean;
  rule_changed: boolean;
}

export interface SimGroup<T extends SimItemLike = SimItemLike> {
  key: string;
  label: string;
  count: number;
  items: T[];
}

export interface SimulationPreview<T extends SimItemLike = SimItemLike> {
  affected: T[];
  affectedCount: number;
  changedCount: number;
  ruleChangedCount: number;
  actionChanges: SimGroup<T>[];
  ruleChanges: SimGroup<T>[];
  services: SimGroup<T>[];
}

export function simulationServiceKey(item: SimItemLike): string {
  const protocol = item.flow.protocols?.[0] ?? item.flow.protocol ?? 'unknown';
  const host = item.flow.sni?.trim() || item.flow.server || 'unknown';
  return `${protocol} · ${host}`;
}

function buildGroups<T extends SimItemLike>(
  items: T[],
  keyFn: (item: T) => string,
  labelFn: (key: string, item: T) => string,
): SimGroup<T>[] {
  const buckets = new Map<string, T[]>();
  for (const item of items) {
    const key = keyFn(item);
    const bucket = buckets.get(key);
    if (bucket) bucket.push(item);
    else buckets.set(key, [item]);
  }
  return Array.from(buckets.entries())
    .map(([key, bucket]) => ({
      key,
      label: labelFn(key, bucket[0]),
      count: bucket.length,
      items: bucket,
    }))
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
}

/**
 * Group simulated flows by label change, rule change and service so the
 * operator can review how a draft differs from the active label policy.
 */
export function groupSimulation<T extends SimItemLike>(items: T[]): SimulationPreview<T> {
  const all = items ?? [];
  const affected = all.filter((item) => item.changed || item.rule_changed);
  const changed = affected.filter((item) => item.changed);
  const ruleChanged = affected.filter((item) => item.rule_changed);
  return {
    affected,
    affectedCount: affected.length,
    changedCount: changed.length,
    ruleChangedCount: ruleChanged.length,
    actionChanges: buildGroups(
      changed,
      (item) => `${item.current.action}->${item.candidate.action}`,
      (_key, item) => `${titleCase(item.current.action)} → ${titleCase(item.candidate.action)}`,
    ),
    ruleChanges: buildGroups(
      ruleChanged,
      (item) => `${item.current.matched_rule ?? 'policy default'}->${item.candidate.matched_rule ?? 'policy default'}`,
      (_key, item) =>
        `${item.current.matched_rule ?? 'Policy default'} → ${item.candidate.matched_rule ?? 'Policy default'}`,
    ),
    services: buildGroups(affected, simulationServiceKey, (key) => key),
  };
}
