import type { EndpointPolicy, EndpointPolicyInput } from './types';
import { parseList, titleCase } from './format';
import { isBlockingAction } from './findings';
import type { Tone } from './readiness';

export type ExpiryUnit = 'seconds' | 'minutes';
export type EndpointTransport = 'tcp' | 'udp';

export interface EndpointPolicyFormValues {
  id: string;
  description: string;
  action: 'drop' | 'reject';
  dstCidrs: string;
  dstPorts: string;
  transports: EndpointTransport[];
  srcCidrs: string;
  source: string;
  owner: string;
  scope: string;
  reason: string;
  expiryEnabled: boolean;
  expiryAmount: string;
  expiryUnit: ExpiryUnit;
}

export function defaultEndpointPolicyForm(): EndpointPolicyFormValues {
  return {
    id: '',
    description: '',
    action: 'drop',
    dstCidrs: '',
    dstPorts: '',
    transports: ['tcp', 'udp'],
    srcCidrs: '',
    source: 'operator',
    owner: 'operator',
    scope: 'dedicated-endpoint',
    reason: 'operator-supplied endpoint deny',
    expiryEnabled: true,
    expiryAmount: '15',
    expiryUnit: 'minutes',
  };
}

export interface EndpointPolicyPreset {
  id: string;
  label: string;
  description: string;
  dstPorts: string;
  transports: EndpointTransport[];
  scope: string;
  reason: string;
}

/**
 * Operator presets for known V2Ray/Xray and Shadowsocks endpoints. These are
 * enrollment helpers only: they never claim protocol detection or create a
 * protocol finding. Default ports are examples and can be edited before saving.
 */
export const ENDPOINT_POLICY_PRESETS: EndpointPolicyPreset[] = [
  {
    id: 'v2ray-xray',
    label: 'V2Ray / Xray endpoint',
    description: 'Operator-enrolled V2Ray/Xray endpoint (not protocol detection)',
    dstPorts: '443, 80, 8080, 8443',
    transports: ['tcp'],
    scope: 'v2ray-xray-endpoint',
    reason: 'Verified V2Ray/Xray endpoint enrolled by operator; explicit endpoint policy only',
  },
  {
    id: 'shadowsocks',
    label: 'Shadowsocks endpoint',
    description: 'Operator-enrolled Shadowsocks endpoint (not protocol detection)',
    dstPorts: '8388, 443, 80, 1080',
    transports: ['tcp', 'udp'],
    scope: 'shadowsocks-endpoint',
    reason: 'Verified Shadowsocks endpoint enrolled by operator; explicit endpoint policy only',
  },
];

export function applyEndpointPolicyPreset(
  values: EndpointPolicyFormValues,
  presetId: string,
): EndpointPolicyFormValues {
  const preset = ENDPOINT_POLICY_PRESETS.find((item) => item.id === presetId);
  if (!preset) return values;
  return {
    ...values,
    description: values.description.trim() ? values.description : preset.description,
    dstPorts: preset.dstPorts,
    transports: [...preset.transports],
    scope: preset.scope,
    reason: preset.reason,
  };
}

export function endpointTransportLabel(transports: string[] | null | undefined): string {
  if (!transports || transports.length === 0) return 'any transport';
  return transports.map((item) => item.toUpperCase()).join(' + ');
}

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

export function parseEndpointPolicyForm(
  values: EndpointPolicyFormValues,
  nowMs: number,
): { policy: EndpointPolicyInput | null; errors: string[] } {
  const errors: string[] = [];
  const id = values.id.trim();
  if (!id) {
    errors.push('Policy id is required.');
  } else if (id.length > 64 || !/^[A-Za-z0-9._-]+$/.test(id)) {
    errors.push("Policy id must be 1-64 ASCII letters, digits, '-', '_' or '.'.");
  }
  if (values.action !== 'drop' && values.action !== 'reject') {
    errors.push('Endpoint policy action must be drop or reject.');
  }
  const transports: EndpointTransport[] = [];
  for (const raw of values.transports ?? []) {
    const transport = String(raw).trim().toLowerCase();
    if (transport !== 'tcp' && transport !== 'udp') {
      errors.push(`Unsupported endpoint transport "${raw}": expected tcp or udp.`);
    } else if (!transports.includes(transport)) {
      transports.push(transport);
    }
  }
  const dstRaw = parseList(values.dstCidrs);
  if (dstRaw.length === 0) errors.push('At least one destination CIDR is required.');
  const dst_cidrs: string[] = [];
  for (const raw of dstRaw) {
    const normalized = normalizeCidr(raw);
    if (!normalized) errors.push(`Invalid destination CIDR "${raw}".`);
    else dst_cidrs.push(normalized);
  }
  const src_cidrs: string[] = [];
  for (const raw of parseList(values.srcCidrs)) {
    const normalized = normalizeCidr(raw);
    if (!normalized) errors.push(`Invalid source CIDR "${raw}".`);
    else src_cidrs.push(normalized);
  }
  const dst_ports: number[] = [];
  for (const raw of parseList(values.dstPorts)) {
    const port = Number(raw);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      errors.push(`Port "${raw}" must be an integer from 1 to 65535.`);
    } else {
      dst_ports.push(port);
    }
  }
  const source = values.source.trim();
  const owner = values.owner.trim();
  const scope = values.scope.trim();
  for (const [label, value] of [
    ['Source', source],
    ['Owner', owner],
    ['Scope', scope],
  ] as const) {
    if (!value || value.length > 128) errors.push(`${label} must be 1-128 non-empty characters.`);
  }
  let expires_ms: number | null = null;
  if (values.expiryEnabled) {
    const amount = Number(values.expiryAmount);
    if (!Number.isFinite(amount) || amount <= 0) {
      errors.push('Expiry duration must be a positive number of seconds or minutes.');
    } else {
      const durationMs = amount * (values.expiryUnit === 'minutes' ? 60_000 : 1000);
      expires_ms = Math.round(nowMs + durationMs);
    }
  }
  if (errors.length > 0) return { policy: null, errors };
  return {
    errors: [],
    policy: {
      id,
      description: values.description.trim(),
      enabled: true,
      action: values.action,
      dst_cidrs,
      dst_ports,
      transports,
      src_cidrs,
      source,
      owner,
      scope,
      created_ms: Math.round(nowMs),
      expires_ms,
      reason: values.reason.trim() || 'operator-supplied endpoint policy',
    },
  };
}

export function endpointPolicyToInput(policy: EndpointPolicy): EndpointPolicyInput {
  return {
    id: policy.id,
    description: policy.description,
    enabled: policy.enabled,
    action: policy.action === 'reject' ? 'reject' : 'drop',
    dst_cidrs: [...policy.dst_cidrs],
    dst_ports: [...policy.dst_ports],
    transports: [...(policy.transports ?? [])],
    src_cidrs: [...policy.src_cidrs],
    source: policy.source,
    owner: policy.owner,
    scope: policy.scope,
    created_ms: policy.created_ms,
    expires_ms: policy.expires_ms,
    reason: policy.reason,
  };
}

export function endpointPolicyExpiryLabel(expiresMs: number | null | undefined, nowMs: number): string {
  if (expiresMs === null || expiresMs === undefined) return 'No expiry';
  const delta = expiresMs - nowMs;
  if (delta <= 0) {
    const elapsed = Math.abs(delta);
    if (elapsed < 1000) return 'Expired just now';
    const seconds = Math.floor(elapsed / 1000);
    const days = Math.floor(seconds / 86_400);
    const hours = Math.floor((seconds % 86_400) / 3600);
    const minutes = Math.floor((seconds % 3600) / 60);
    const secs = seconds % 60;
    const text = days > 0 ? `${days}d ${hours}h` : hours > 0 ? `${hours}h ${minutes}m` : minutes > 0 ? `${minutes}m ${secs}s` : `${secs}s`;
    return `Expired ${text} ago`;
  }
  if (delta < 1000) return 'Expires in <1s';
  const seconds = Math.ceil(delta / 1000);
  const days = Math.floor(seconds / 86_400);
  const hours = Math.floor((seconds % 86_400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const secs = seconds % 60;
  const text = days > 0 ? `${days}d ${hours}h` : hours > 0 ? `${hours}h ${minutes}m` : minutes > 0 ? `${minutes}m ${secs}s` : `${secs}s`;
  return `Expires in ${text}`;
}

export function endpointPolicyStateLabel(state: string | null | undefined): string {
  switch ((state ?? '').toLowerCase()) {
    case 'active':
      return 'Active';
    case 'expired':
      return 'Expired';
    case 'disabled':
      return 'Disabled';
    default:
      return state ? titleCase(state) : 'Unknown';
  }
}

export function endpointPolicyStateTone(state: string | null | undefined): Tone {
  switch ((state ?? '').toLowerCase()) {
    case 'active':
      return 'ok';
    case 'expired':
      return 'warn';
    case 'disabled':
      return 'neutral';
    default:
      return 'neutral';
  }
}

export interface SimFlowSummary {
  id: number;
  client: string;
  server: string;
  protocol: string;
  protocols: string[];
  sni: string | null;
  confidence: number;
  bytes: number;
  current_action: string;
  current_blocked: boolean;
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
  blocking: boolean;
  collateral: boolean;
}

export interface SimulationPreview<T extends SimItemLike = SimItemLike> {
  affected: T[];
  affectedCount: number;
  changedCount: number;
  ruleChangedCount: number;
  actionChanges: SimGroup<T>[];
  ruleChanges: SimGroup<T>[];
  services: SimGroup<T>[];
  collateralItems: T[];
  collateralCount: number;
  allowedToBlockingCount: number;
  blockingCount: number;
}

export function isCollateralChange(item: SimItemLike): boolean {
  return (
    isBlockingAction(item.candidate.action) &&
    !isBlockingAction(item.current.action) &&
    item.candidate.action !== item.current.action
  );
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
      blocking: bucket.some((item) => isBlockingAction(item.candidate.action)),
      collateral: bucket.some(isCollateralChange),
    }))
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
}

/**
 * Group simulated flows by action change, rule change and service so the
 * operator can inspect likely collateral damage before applying a draft.
 */
export function groupSimulation<T extends SimItemLike>(items: T[]): SimulationPreview<T> {
  const all = items ?? [];
  const affected = all.filter((item) => item.changed || item.rule_changed);
  const changed = affected.filter((item) => item.changed);
  const ruleChanged = affected.filter((item) => item.rule_changed);
  const collateralItems = affected.filter(isCollateralChange);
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
    collateralItems,
    collateralCount: collateralItems.length,
    allowedToBlockingCount: affected.filter(
      (item) => item.current.action === 'allow' && isBlockingAction(item.candidate.action) && item.changed,
    ).length,
    blockingCount: affected.filter((item) => isBlockingAction(item.candidate.action)).length,
  };
}
