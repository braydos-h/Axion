import { titleCase } from './format';

export function decisionQuestion(action: string | null | undefined): string {
  switch ((action ?? '').toLowerCase()) {
    case 'allow':
      return 'Why allowed?';
    case 'monitor':
      return 'Why monitored?';
    case 'log':
      return 'Why logged?';
    default:
      return 'Why this label?';
  }
}

export function decisionSourceLabel(
  matchedRule: string | null | undefined,
  reason: string | null | undefined,
  source?: string | null,
): string {
  if (matchedRule && matchedRule.trim()) {
    return matchedRule;
  }
  const lower = (reason ?? '').toLowerCase();
  if (lower.includes('allowlist')) return 'Global allowlist (policy)';
  if (lower.includes('default')) return 'Policy default (no rule matched)';
  if (lower) return `Policy default — ${reason}`;
  return 'Policy default';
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

export function actionTransitionLabel(action: string): string {
  switch ((action ?? '').toLowerCase()) {
    case 'allow':
      return 'allowed';
    case 'log':
      return 'logged';
    case 'monitor':
      return 'monitored';
    default:
      return 'observed';
  }
}
