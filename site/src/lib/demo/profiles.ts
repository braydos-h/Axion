import type { Action, CompareProfile, FlowFacts, ProfileId } from './types';
import { formatScore } from './score';

export interface MatchSpec {
  categories?: string[];
  protocols?: string[];
  ports?: number[];
  sni?: string[];
}

export interface PolicyRule {
  name: string;
  priority: number;
  action: Action;
  log: boolean;
  description: string;
  match: MatchSpec;
}

export interface PolicyProfile {
  id: ProfileId;
  label: string;
  shortLabel: string;
  note: string;
  allowOverrides: boolean;
  allowlist: string[];
  blocklist: string[];
  rules: PolicyRule[];
  autoBlockThreshold: number;
  monitorThreshold: number;
  defaultAction: 'ALLOW';
}

export type TraceStepKind = 'allowlist' | 'blocklist' | 'explicit' | 'builtin' | 'default';

export interface TraceStep {
  id: string;
  kind: TraceStepKind;
  title: string;
  ruleName?: string;
  action?: Action;
  status: 'match' | 'miss' | 'info';
  detail: string;
  sub?: string;
  priority?: number;
  winner: boolean;
}

export interface PolicyWinner {
  kind: TraceStepKind;
  title: string;
  ruleName: string | null;
  matchedRule: string | null;
  action: Action;
  description: string;
}

export interface PolicyTrace {
  profileId: ProfileId;
  profileLabel: string;
  steps: TraceStep[];
  winner: PolicyWinner;
  action: Action;
  matchedRule: string | null;
  decisionSource: string;
  simulated: true;
  blocked: false;
}

/** Built-in demo profiles mirrored from src/demo/mod.rs in the Axion repository. */
export const PROFILES: Record<ProfileId, PolicyProfile> = {
  default: {
    id: 'default',
    label: 'Default demo policy',
    shortLabel: 'Default demo policy',
    note: 'Built-in thresholds only; no explicit rules, global allowlist or blocklist entries.',
    allowOverrides: true,
    allowlist: [],
    blocklist: [],
    rules: [],
    autoBlockThreshold: 0.92,
    monitorThreshold: 0.5,
    defaultAction: 'ALLOW'
  },
  inspection: {
    id: 'inspection',
    label: 'Inspection demo policy',
    shortLabel: 'Inspection demo policy',
    note: 'Two explicit MONITOR rules surface DNS and HTTP classifications without enforcing anything.',
    allowOverrides: true,
    allowlist: [],
    blocklist: [],
    rules: [
      {
        name: 'demo-monitor-dns',
        priority: 100,
        action: 'MONITOR',
        log: true,
        description: 'Monitor flows with a DNS category finding.',
        match: { categories: ['dns'] }
      },
      {
        name: 'demo-monitor-http',
        priority: 90,
        action: 'MONITOR',
        log: true,
        description: 'Monitor flows classified as HTTP/1.',
        match: { protocols: ['http1'] }
      }
    ],
    autoBlockThreshold: 0.92,
    monitorThreshold: 0.5,
    defaultAction: 'ALLOW'
  },
  enforcement: {
    id: 'enforcement',
    label: 'Enforcement demo policy',
    shortLabel: 'Enforcement demo policy',
    note: 'Explicit ALLOW, MONITOR, LOG and DROP rules demonstrate rule order; drops stay simulated in the demo.',
    allowOverrides: true,
    allowlist: [],
    blocklist: [],
    rules: [
      {
        name: 'allow-trusted-https',
        priority: 300,
        action: 'ALLOW',
        log: true,
        description: 'Allow TLS to the trusted SNI before other rules.',
        match: { sni: ['www.example.com'] }
      },
      {
        name: 'drop-plaintext-proxies',
        priority: 100,
        action: 'DROP',
        log: true,
        description: 'Drop flows with a proxy category finding.',
        match: { categories: ['proxy'] }
      },
      {
        name: 'monitor-dns-queries',
        priority: 80,
        action: 'MONITOR',
        log: true,
        description: 'Record monitor events for DNS flows.',
        match: { categories: ['dns'] }
      },
      {
        name: 'log-http-requests',
        priority: 60,
        action: 'LOG',
        log: true,
        description: 'Log HTTP/1 requests on port 80.',
        match: { ports: [80], protocols: ['http1'] }
      }
    ],
    autoBlockThreshold: 0.92,
    monitorThreshold: 0.5,
    defaultAction: 'ALLOW'
  },
  mixed: {
    id: 'mixed',
    label: 'Mixed demo policy',
    shortLabel: 'Mixed demo policy',
    note: 'Explicit DROP, MONITOR and LOG rules evaluated by priority across the mixed fixture set.',
    allowOverrides: true,
    allowlist: [],
    blocklist: [],
    rules: [
      {
        name: 'mixed-drop-proxies',
        priority: 100,
        action: 'DROP',
        log: true,
        description: 'Drop flows with a proxy category finding.',
        match: { categories: ['proxy'] }
      },
      {
        name: 'mixed-monitor-dns',
        priority: 70,
        action: 'MONITOR',
        log: true,
        description: 'Monitor flows with a DNS category finding.',
        match: { categories: ['dns'] }
      },
      {
        name: 'mixed-log-http',
        priority: 60,
        action: 'LOG',
        log: true,
        description: 'Log HTTP/1 requests on port 80.',
        match: { ports: [80], protocols: ['http1'] }
      }
    ],
    autoBlockThreshold: 0.92,
    monitorThreshold: 0.5,
    defaultAction: 'ALLOW'
  }
};

export function profileById(id: ProfileId): PolicyProfile {
  return PROFILES[id];
}

export function profileIdForLabel(label: string): ProfileId {
  switch (label.trim().toLowerCase()) {
    case 'inspection':
      return 'inspection';
    case 'enforcement':
      return 'enforcement';
    case 'mixed':
      return 'mixed';
    default:
      return 'default';
  }
}

/**
 * Rule precedence: with allow_overrides enabled, ALLOW rules run first by
 * descending priority, then all remaining rules by descending priority.
 * Equal priorities preserve the configured (array) order.
 */
export function orderedRules(profile: PolicyProfile): PolicyRule[] {
  const withIndex = profile.rules.map((rule, index) => ({ rule, index }));
  const byPriority = (a: { rule: PolicyRule; index: number }, b: { rule: PolicyRule; index: number }) =>
    b.rule.priority - a.rule.priority || a.index - b.index;
  if (!profile.allowOverrides) {
    return withIndex.sort(byPriority).map((entry) => entry.rule);
  }
  const allow = withIndex.filter((entry) => entry.rule.action === 'ALLOW').sort(byPriority);
  const rest = withIndex.filter((entry) => entry.rule.action !== 'ALLOW').sort(byPriority);
  return [...allow, ...rest].map((entry) => entry.rule);
}

export function globToRegExp(pattern: string): RegExp {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`, 'i');
}

export function ruleMatches(rule: PolicyRule, facts: FlowFacts): boolean {
  const match = rule.match;
  if (match.categories && match.categories.length > 0) {
    if (!match.categories.some((category) => facts.categories.includes(category))) return false;
  }
  if (match.protocols && match.protocols.length > 0) {
    if (!match.protocols.some((protocol) => facts.protocols.includes(protocol))) return false;
  }
  if (match.ports && match.ports.length > 0) {
    if (!match.ports.some((port) => facts.ports.includes(port))) return false;
  }
  if (match.sni && match.sni.length > 0) {
    if (!facts.sni) return false;
    if (!match.sni.some((pattern) => globToRegExp(pattern).test(facts.sni as string))) return false;
  }
  return true;
}

function describeWinner(
  kind: TraceStepKind,
  title: string,
  ruleName: string | null,
  matchedRule: string | null,
  action: Action,
  description: string
): PolicyWinner {
  return { kind, title, ruleName, matchedRule, action, description };
}

export function evaluateProfile(profile: PolicyProfile, facts: FlowFacts): PolicyTrace {
  const steps: TraceStep[] = [];

  // 1. Global allowlist (empty in every built-in demo profile).
  steps.push({
    id: 'allowlist',
    kind: 'allowlist',
    title: 'Global allowlist',
    status: 'miss',
    detail: 'No match',
    sub: 'No configured allowlist CIDR covers either endpoint.',
    winner: false
  });

  // 2. Global blocklist (empty in every built-in demo profile).
  steps.push({
    id: 'blocklist',
    kind: 'blocklist',
    title: 'Global blocklist',
    status: 'miss',
    detail: 'No match',
    sub: 'No configured blocklist CIDR covers either endpoint.',
    winner: false
  });

  // 3. Explicit policy rules.
  const rules = orderedRules(profile);
  if (rules.length === 0) {
    steps.push({
      id: 'explicit:none',
      kind: 'explicit',
      title: 'Explicit policy rules',
      status: 'info',
      detail: 'None configured',
      sub: 'No [[rules]] are enabled in this demo policy.',
      winner: false
    });
  } else {
    steps.push({
      id: 'explicit:header',
      kind: 'explicit',
      title: 'Explicit policy rules',
      status: 'info',
      detail: `${rules.length} enabled`,
      sub: profile.allowOverrides
        ? 'allow_overrides = true: ALLOW rules run first, then other rules by priority.'
        : 'Rules run by descending priority; equal priorities keep file order.',
      winner: false
    });
    for (const rule of rules) {
      const matched = ruleMatches(rule, facts);
      const step: TraceStep = {
        id: `rule:${rule.name}`,
        kind: 'explicit',
        title: rule.name,
        ruleName: rule.name,
        action: rule.action,
        status: matched ? 'match' : 'miss',
        detail: matched ? 'Matched' : 'No match',
        sub: `Priority ${rule.priority} · ${rule.description}`,
        priority: rule.priority,
        winner: matched
      };
      steps.push(step);
      if (matched) {
        const winner = describeWinner('explicit', rule.name, rule.name, rule.name, rule.action, rule.description);
        return {
          profileId: profile.id,
          profileLabel: profile.label,
          steps,
          winner,
          action: winner.action,
          matchedRule: winner.matchedRule,
          decisionSource: rule.name,
          simulated: true,
          blocked: false
        };
      }
    }
  }

  // 4. Built-in automatic policy (detection.enabled is true in every demo profile).
  const score = facts.proxyScore;
  if (score !== null && score >= profile.autoBlockThreshold) {
    const sub = `Proxy score ${formatScore(score)} is at or above the ${formatScore(profile.autoBlockThreshold)} auto-block threshold.`;
    const step: TraceStep = {
      id: 'builtin:auto-block-proxy',
      kind: 'builtin',
      title: 'builtin:auto-block-proxy',
      ruleName: 'builtin:auto-block-proxy',
      action: 'DROP',
      status: 'match',
      detail: 'Matched',
      sub,
      winner: true
    };
    steps.push(step);
    const winner = describeWinner(
      'builtin',
      step.title,
      step.ruleName ?? null,
      step.ruleName ?? null,
      'DROP',
      'Built-in automatic DROP for proxy findings at or above the threshold.'
    );
    return {
      profileId: profile.id,
      profileLabel: profile.label,
      steps,
      winner,
      action: winner.action,
      matchedRule: winner.matchedRule,
      decisionSource: 'builtin:auto-block-proxy',
      simulated: true,
      blocked: false
    };
  }

  if (facts.securityScore >= profile.monitorThreshold) {
    const step: TraceStep = {
      id: 'builtin:monitor-suspicion',
      kind: 'builtin',
      title: 'builtin:monitor-suspicion',
      ruleName: 'builtin:monitor-suspicion',
      action: 'MONITOR',
      status: 'match',
      detail: 'Matched',
      sub: `Strongest security finding ${formatScore(facts.securityScore)} is at or above the ${formatScore(profile.monitorThreshold)} monitor threshold.`,
      winner: true
    };
    steps.push(step);
    const winner = describeWinner(
      'builtin',
      step.title,
      step.ruleName ?? null,
      step.ruleName ?? null,
      'MONITOR',
      'Built-in monitor event for suspicion above the monitor threshold.'
    );
    return {
      profileId: profile.id,
      profileLabel: profile.label,
      steps,
      winner,
      action: winner.action,
      matchedRule: winner.matchedRule,
      decisionSource: 'builtin:monitor-suspicion',
      simulated: true,
      blocked: false
    };
  }

  const builtinSub =
    score === null
      ? `No proxy score is supplied for this observation. No security finding crosses the ${formatScore(profile.monitorThreshold)} monitor threshold.`
      : `Proxy score ${formatScore(score)} is below the ${formatScore(profile.autoBlockThreshold)} auto-block threshold, and no security finding crosses the ${formatScore(profile.monitorThreshold)} monitor threshold.`;
  steps.push({
    id: 'builtin:no-match',
    kind: 'builtin',
    title: 'Built-in automatic policy',
    ruleName: 'builtin:auto-block-proxy',
    status: 'miss',
    detail: 'No match',
    sub: builtinSub,
    winner: false
  });

  // 5. Policy default.
  const defaultStep: TraceStep = {
    id: 'default',
    kind: 'default',
    title: 'Policy default',
    status: 'match',
    detail: 'Matched',
    action: profile.defaultAction,
    sub: 'No explicit rule or built-in check matched, so the policy default applies.',
    winner: true
  };
  steps.push(defaultStep);
  const winner = describeWinner(
    'default',
    'Policy default',
    null,
    null,
    profile.defaultAction,
    'The configured default action when nothing else matches.'
  );
  return {
    profileId: profile.id,
    profileLabel: profile.label,
    steps,
    winner,
    action: winner.action,
    matchedRule: null,
    decisionSource: 'Policy default',
    simulated: true,
    blocked: false
  };
}

export const COMPARE_PROFILES: Record<CompareProfile, PolicyProfile> = {
  inspection: PROFILES.inspection,
  enforcement: PROFILES.enforcement
};
