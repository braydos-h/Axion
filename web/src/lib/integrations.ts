export type Tone = 'ok' | 'warn' | 'danger' | 'info' | 'neutral';

export function piholeStateTone(state: string | null | undefined): Tone {
  switch ((state ?? '').toLowerCase()) {
    case 'connected':
      return 'ok';
    case 'degraded':
    case 'connecting':
      return 'warn';
    case 'error':
      return 'danger';
    case 'simulated':
      return 'info';
    default:
      return 'neutral';
  }
}

export function piholeStateLabel(state: string | null | undefined): string {
  switch ((state ?? '').toLowerCase()) {
    case 'connected':
      return 'Connected';
    case 'degraded':
      return 'Degraded · stale data';
    case 'connecting':
      return 'Connecting';
    case 'error':
      return 'Connection error';
    case 'simulated':
      return 'Simulated demo data';
    case 'disabled':
      return 'Disabled';
    default:
      return state || 'Unknown';
  }
}

export function correlationTone(association: string | null | undefined): Tone {
  switch ((association ?? '').toLowerCase()) {
    case 'confirmed':
      return 'ok';
    case 'inferred':
      return 'warn';
    default:
      return 'neutral';
  }
}

export function correlationLabel(association: string | null | undefined): string {
  const value = (association ?? '').toLowerCase();
  if (value === 'confirmed') return 'Confirmed observation';
  if (value === 'inferred') return 'Inferred association';
  return association || 'unknown';
}

/** Pi-hole reports percent_blocked in 0..100, unlike Axion's 0..1 ratios. */
export function formatBlockedPercent(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '0.0%';
  return `${Math.max(0, Math.min(100, value)).toFixed(1)}%`;
}

export function formatSeconds(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value) || value < 0) return '—';
  if (value < 1) return `${Math.round(value * 1000)} ms`;
  return `${value.toFixed(value >= 10 ? 1 : 3)} s`;
}

export function queryMatchesStatus(queryBlocked: boolean, filter: string): boolean {
  if (filter === 'blocked') return queryBlocked;
  if (filter === 'allowed') return !queryBlocked;
  return true;
}

export function allowedVsBlocked(total: number, blocked: number): {
  total: number;
  blocked: number;
  allowed: number;
  blockedShare: number;
  allowedShare: number;
} {
  const safeTotal = Math.max(0, total);
  const safeBlocked = Math.max(0, Math.min(safeTotal, blocked));
  const allowed = safeTotal - safeBlocked;
  return {
    total: safeTotal,
    blocked: safeBlocked,
    allowed,
    blockedShare: safeTotal > 0 ? safeBlocked / safeTotal : 0,
    allowedShare: safeTotal > 0 ? allowed / safeTotal : 0,
  };
}
