import { titleCase } from './format';

export function decisionQuestion(action: string | null | undefined): string {
  switch ((action ?? '').toLowerCase()) {
    case 'allow':
      return 'Why allowed?';
    case 'drop':
      return 'Why blocked?';
    case 'reject':
      return 'Why rejected?';
    case 'monitor':
      return 'Why monitored?';
    case 'log':
      return 'Why logged?';
    default:
      return 'Why this decision?';
  }
}

export function decisionSourceLabel(
  matchedRule: string | null | undefined,
  reason: string | null | undefined,
  source?: string | null,
): string {
  if (matchedRule && matchedRule.trim()) {
    if (matchedRule.startsWith('endpoint:')) {
      return `${matchedRule} (operator endpoint policy — no protocol-detection credit)`;
    }
    return matchedRule;
  }
  if (source === 'endpoint_policy') return 'Operator endpoint policy';
  const lower = (reason ?? '').toLowerCase();
  if (lower.includes('allowlist')) return 'Global allowlist (policy)';
  if (lower.includes('blocklist')) return 'Global blocklist (policy)';
  if (lower.includes('default')) return 'Policy default (no rule matched)';
  if (lower) return `Policy default — ${reason}`;
  return 'Policy default';
}

export function isBlockingAction(action: string | null | undefined): boolean {
  return action === 'drop' || action === 'reject';
}

export function evidenceStrengthLabel(value: string | null | undefined): string {
  switch ((value ?? '').trim().toLowerCase()) {
    case 'deterministic_parser':
      return 'Deterministic parser';
    case 'structural_heuristic':
      return 'Structural heuristic';
    case 'weak_heuristic':
      return 'Weak heuristic';
    default:
      return value ? titleCase(value) : 'Not recorded';
  }
}

export function directionLabel(value: string | null | undefined): string {
  switch ((value ?? '').trim().toLowerCase()) {
    case 'client_to_server':
      return 'client → server';
    case 'server_to_client':
      return 'server → client';
    case 'either':
      return 'either direction';
    default:
      return value || 'unknown';
  }
}

export function stageLabel(value: string | null | undefined): string {
  return value ? titleCase(value) : 'not observed';
}

export function findingConfidenceLabel(confidence: number | null | undefined): string {
  if (confidence === null || confidence === undefined || !Number.isFinite(confidence)) {
    return 'not recorded';
  }
  const clamped = Math.max(0, Math.min(1, confidence));
  return `${Math.round(clamped * 100)}% (${clamped.toFixed(2)})`;
}

export function actionTransitionLabel(blocked: boolean, action: string): string {
  if (action === 'drop' || action === 'reject') {
    return blocked ? 'enforced in kernel' : 'policy verdict only — not enforced';
  }
  return action === 'allow' ? 'allowed' : 'observed';
}
