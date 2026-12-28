import type { ObservedScope, Readiness, ReadinessTestResult } from './types';
import { formatBytes, formatTime, titleCase } from './format';

export type Tone = 'ok' | 'warn' | 'danger' | 'info' | 'neutral';

export interface ReadinessStateMeta {
  state: string;
  label: string;
  tone: Tone;
  description: string;
}

const STATE_META: Record<string, Omit<ReadinessStateMeta, 'state'>> = {
  setup_pending: {
    label: 'Setup pending',
    tone: 'warn',
    description: 'First-boot setup has not been completed yet.',
  },
  waiting_for_traffic: {
    label: 'Waiting for traffic',
    tone: 'warn',
    description: 'Capture is running, but no packets have reached the engine yet.',
  },
  monitoring: {
    label: 'Monitoring',
    tone: 'ok',
    description: 'Passive capture is receiving traffic and no loss counters are raised.',
  },
  inline_dry_run: {
    label: 'Inline dry run',
    tone: 'info',
    description: 'Inline verdicts are evaluated, but packets are accepted instead of dropped.',
  },
  enforcing: {
    label: 'Enforcing',
    tone: 'danger',
    description: 'Enforcement is armed and drop/reject verdicts are applied to packets.',
  },
  api_only: {
    label: 'API only',
    tone: 'warn',
    description: 'No capture backend is configured, so no traffic is inspected.',
  },
  degraded: {
    label: 'Degraded visibility',
    tone: 'warn',
    description: 'Traffic is observed, but dropped samples or errors reduce visibility.',
  },
  error: {
    label: 'Capture error',
    tone: 'danger',
    description: 'The capture path reported an error.',
  },
  stopped: {
    label: 'Stopped',
    tone: 'neutral',
    description: 'No capture or inline observation path is active.',
  },
};

export function readinessStateMeta(state: string | null | undefined): ReadinessStateMeta {
  const key = (state ?? '').trim().toLowerCase();
  const known = STATE_META[key];
  if (known) return { state: key, ...known };
  return {
    state: key || 'unknown',
    label: key ? titleCase(key) : 'Unknown',
    tone: 'neutral',
    description: 'Readiness state is not recognised by this console build.',
  };
}

export function readinessStateLabel(state: string | null | undefined): string {
  return readinessStateMeta(state).label;
}

export function readinessStateTone(state: string | null | undefined): Tone {
  return readinessStateMeta(state).tone;
}

/** The five first-run states called out in the install/setup workflow. */
export const READINESS_STATE_GUIDE: ReadinessStateMeta[] = [
  readinessStateMeta('setup_pending'),
  readinessStateMeta('waiting_for_traffic'),
  readinessStateMeta('monitoring'),
  readinessStateMeta('inline_dry_run'),
  readinessStateMeta('enforcing'),
];

export function modeLabel(mode: string | null | undefined, dryRun = false): string {
  switch ((mode ?? '').trim().toLowerCase()) {
    case 'enforce':
      return dryRun ? 'Inline enforcement (dry run)' : 'Inline enforcement';
    case 'monitor':
      return 'Passive monitor';
    case 'api_only':
      return 'API only';
    default:
      return mode ? titleCase(mode) : 'Unknown';
  }
}

export function configuredEffectiveLabel(
  configured: string | null | undefined,
  effective: string | null | undefined,
  dryRunConfigured = false,
  dryRunEffective = false,
): string {
  const configuredText = modeLabel(configured, dryRunConfigured);
  const effectiveText = modeLabel(effective, dryRunEffective);
  return configuredText === effectiveText
    ? configuredText
    : `${configuredText} configured · ${effectiveText} effective`;
}

export function checkTone(status: string | null | undefined): Tone {
  switch ((status ?? '').toLowerCase()) {
    case 'pass':
      return 'ok';
    case 'warn':
      return 'warn';
    case 'fail':
      return 'danger';
    case 'info':
      return 'info';
    default:
      return 'neutral';
  }
}

export function formatPacketAge(ageMs: number | null | undefined): string {
  if (ageMs === null || ageMs === undefined || !Number.isFinite(ageMs)) return 'age unknown';
  const value = Math.max(0, ageMs);
  if (value < 1000) return 'just now';
  if (value < 60_000) return `${(value / 1000).toFixed(value < 10_000 ? 1 : 0)}s ago`;
  if (value < 3_600_000) return `${Math.floor(value / 60_000)}m ago`;
  if (value < 86_400_000) return `${Math.floor(value / 3_600_000)}h ago`;
  return `${Math.floor(value / 86_400_000)}d ago`;
}

export function formatLastPacket(
  input: Pick<Readiness, 'last_packet_ms' | 'last_packet_age_ms'> | {
    last_packet_ms?: number | null;
    last_packet_age_ms?: number | null;
  } | null | undefined,
): string {
  if (!input || input.last_packet_ms === null || input.last_packet_ms === undefined) {
    return 'No packet observed yet';
  }
  const age = formatPacketAge(input.last_packet_age_ms ?? null);
  return `${formatTime(input.last_packet_ms)} (${age})`;
}

export function scopeDirectionLabel(direction: string | null | undefined): string {
  switch ((direction ?? '').toLowerCase()) {
    case 'client_to_server':
      return 'client → server';
    case 'server_to_client':
      return 'server → client';
    default:
      return direction || 'unknown';
  }
}

export function formatScopeDirections(scope: ObservedScope | null | undefined): string {
  if (!scope) return 'unknown';
  const directions = (scope.directions ?? []).map(scopeDirectionLabel);
  return directions.length > 0 ? directions.join(' & ') : 'unknown';
}

export function hasReadinessLoss(readiness: Readiness | null | undefined): boolean {
  if (!readiness) return false;
  return (
    (readiness.capture_drops ?? 0) > 0 ||
    (readiness.queue_drops ?? 0) > 0 ||
    (readiness.enforcement_errors ?? 0) > 0 ||
    (readiness.budget_exhaustions ?? 0) > 0 ||
    (readiness.parser_truncations ?? 0) > 0 ||
    (readiness.reassembly_truncations ?? 0) > 0
  );
}

export function isDegradedVisibility(readiness: Readiness | null | undefined): boolean {
  if (!readiness) return false;
  return (
    readiness.state === 'degraded' ||
    readiness.state === 'error' ||
    hasReadinessLoss(readiness)
  );
}

export function restartPendingReasons(readiness: Readiness | null | undefined): string[] {
  if (!readiness || !readiness.restart_pending) return [];
  const reasons: string[] = [];
  if (readiness.mode_configured !== readiness.mode_effective) {
    reasons.push(
      `configured mode ${modeLabel(readiness.mode_configured, readiness.dry_run_configured)} differs from effective mode ${modeLabel(readiness.mode_effective, readiness.dry_run_effective)}`,
    );
  }
  if (readiness.dry_run_configured !== readiness.dry_run_effective) {
    reasons.push(
      `configured dry_run ${readiness.dry_run_configured} differs from effective dry_run ${readiness.dry_run_effective}`,
    );
  }
  if (
    readiness.mode_configured === 'enforce' &&
    !readiness.enforcement?.running &&
    !readiness.capture?.running
  ) {
    reasons.push('enforce mode is configured but no inline or capture path is attached');
  }
  return reasons;
}

export interface VisibilityResultView {
  tone: 'ok' | 'warn' | 'danger';
  title: string;
  detail: string;
  recovery: string[];
  guidedCheck: string | null;
}

export function visibilityResultView(result: ReadinessTestResult | null | undefined): VisibilityResultView | null {
  if (!result) return null;
  const guided = result.guided_check?.trim() || null;
  if (result.error) {
    return {
      tone: 'danger',
      title: 'Visibility check could not run',
      detail: result.error,
      guidedCheck: guided,
      recovery: [
        result.hint?.trim() ||
          'Start passive capture or attach inline enforcement on the selected interface, then run the check again.',
        'Verify the service has CAP_NET_RAW (and CAP_NET_ADMIN for inline enforcement).',
      ],
    };
  }
  const packets = result.packets_delta ?? 0;
  const bytes = result.bytes_delta ?? 0;
  const destination = result.destination ?? 'the probe target';
  const iface = result.interface ?? 'the selected interface';
  if (result.traversed) {
    return {
      tone: 'ok',
      title: 'Packets reached the engine',
      detail:
        `${packets} packet${packets === 1 ? '' : 's'} (${formatBytes(bytes)}) observed during the probe on ${iface} → ${destination}. ` +
        (result.note ?? 'This confirms the capture path, not that every path through this host is visible.'),
      guidedCheck: guided,
      recovery: [],
    };
  }
  return {
    tone: 'warn',
    title: 'No packets reached the engine',
    detail:
      result.note ??
      'The harmless probe was sent, but the engine did not observe any packets. Capture may be stopped, on another interface, or filtered.',
    guidedCheck: guided,
    recovery: [
      guided ?? 'Generate ordinary traffic through the selected path (for example browse or run curl), then check Packets total and Last packet.',
      'A VPS or remote server only sees traffic that traverses it. Traffic between other hosts needs IPv4 forwarding (gateway) and must cross the captured interface.',
      'Locally terminated traffic is invisible to a non-loopback interface unless outgoing frames are included; a WireGuard tunnel requires the tunnel interface or WireGuard capture.',
      'Check CAP_NET_RAW / service capabilities and any capture error in Capture & Enforcement or System.',
    ],
  };
}
