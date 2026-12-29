export interface LatestRelease {
  version: string;
  tag: string;
  release_url: string;
  published_at: string | null;
  notes: string;
  notes_truncated: boolean;
  installable: boolean;
  reason: string | null;
}

export interface UpdateCheck {
  status: 'idle' | 'checking' | 'error';
  checking: boolean;
  last_checked_ms: number | null;
  last_attempt_ms: number | null;
  latest: LatestRelease | null;
  update_available: boolean;
  error: string | null;
  rate_limited_until_ms: number | null;
}

export type UpdatePhase =
  | 'queued'
  | 'starting'
  | 'downloading'
  | 'verifying'
  | 'backing_up'
  | 'installing'
  | 'restarting'
  | 'verifying_service'
  | 'rolling_back'
  | 'succeeded'
  | 'failed'
  | 'rolled_back'
  | 'interrupted';

export interface UpdateOperation {
  schema: number;
  operation_id: string;
  phase: UpdatePhase;
  from_version: string | null;
  target_version: string;
  started_ms: number | null;
  updated_ms: number;
  finished_ms: number | null;
  message: string | null;
  error: string | null;
  active: boolean;
  terminal: boolean;
  phase_label?: string;
}

export interface UpdateStatus {
  supported: boolean;
  current: {
    version: string;
    commit: string;
    target: string;
    debug: boolean;
  };
  settings: {
    auto_check: boolean;
    check_interval_hours: number;
  };
  check: UpdateCheck;
  updater: {
    available: boolean;
    reason: string | null;
    marker_version: string | null;
    operation: UpdateOperation | null;
  };
  enforcement: {
    configured_mode: string;
    effective_mode: string;
    dry_run: boolean;
    enforcing: boolean;
    restart_pending: boolean;
  } | null;
  permissions: {
    can_manage: boolean;
    can_check: boolean;
    can_apply: boolean;
  };
}

export const ACTIVE_PHASES: UpdatePhase[] = [
  'queued',
  'starting',
  'downloading',
  'verifying',
  'backing_up',
  'installing',
  'restarting',
  'verifying_service',
];

export const TERMINAL_PHASES: UpdatePhase[] = ['succeeded', 'failed', 'rolled_back', 'interrupted'];

export interface PhaseMeta {
  label: string;
  description: string;
  tone: 'info' | 'ok' | 'warn' | 'danger';
}

const PHASE_META: Record<UpdatePhase, PhaseMeta> = {
  queued: {
    label: 'Queued',
    description: 'Waiting for the privileged updater helper to pick up the request.',
    tone: 'info',
  },
  starting: {
    label: 'Starting',
    description: 'The updater helper is starting the verified release installer.',
    tone: 'info',
  },
  downloading: {
    label: 'Downloading',
    description: 'Downloading the release archive, signed manifest and checksums from GitHub.',
    tone: 'info',
  },
  verifying: {
    label: 'Verifying release',
    description: 'Checking the Ed25519 manifest signature, SHA-256 digests, archive and binary.',
    tone: 'info',
  },
  backing_up: {
    label: 'Backing up',
    description: 'Saving the current binary, units and installation state for automatic rollback.',
    tone: 'info',
  },
  installing: {
    label: 'Installing',
    description: 'Atomically replacing the Axion binary and service files. Configuration is preserved.',
    tone: 'info',
  },
  restarting: {
    label: 'Restarting Axion',
    description: 'The console connection will drop briefly while the new version starts.',
    tone: 'warn',
  },
  verifying_service: {
    label: 'Verifying the service',
    description: 'Checking the service, API health, readiness and running version.',
    tone: 'info',
  },
  rolling_back: {
    label: 'Rolling back',
    description: 'The new version failed verification; restoring the previous installation.',
    tone: 'danger',
  },
  succeeded: {
    label: 'Updated',
    description: 'The new version is installed and running. Reload the console to use its frontend.',
    tone: 'ok',
  },
  failed: {
    label: 'Update failed',
    description: 'The update did not complete. Review the error and Axion remains on the previous version.',
    tone: 'danger',
  },
  rolled_back: {
    label: 'Failed and rolled back',
    description: 'The new version failed verification and the previous installation was restored.',
    tone: 'danger',
  },
  interrupted: {
    label: 'Interrupted',
    description: 'The update was interrupted before verification completed. Review the installation state.',
    tone: 'danger',
  },
};

export function phaseMeta(phase: UpdatePhase | string | null | undefined): PhaseMeta {
  if (phase && phase in PHASE_META) return PHASE_META[phase as UpdatePhase];
  return {
    label: phase ? String(phase) : 'Unknown',
    description: 'The updater reported an unrecognized state. Check the Axion service logs.',
    tone: 'warn',
  };
}

export function operationIsActive(operation: UpdateOperation | null | undefined): boolean {
  return !!operation && operation.active && !operation.terminal;
}

export function isTerminalPhase(phase: UpdatePhase | string | null | undefined): boolean {
  return !!phase && (TERMINAL_PHASES as string[]).includes(phase);
}

export function installDisabledReason(status: UpdateStatus): string | null {
  if (!status.supported) return 'Updates are not available in this runtime.';
  if (!status.permissions.can_manage) {
    return 'Unlock management in the console before installing an update.';
  }
  if (!status.updater.available) {
    return status.updater.reason ?? 'The updater helper is not available on this host.';
  }
  if (operationIsActive(status.updater.operation)) return 'An update operation is already running.';
  const latest = status.check.latest;
  if (!latest) return 'Check for updates before installing.';
  if (!status.check.update_available) return 'Axion is already running the latest eligible release.';
  if (!latest.installable) {
    return latest.reason ?? 'This release cannot be installed automatically.';
  }
  if (status.permissions.can_apply === false) {
    return 'This update cannot be applied right now.';
  }
  return null;
}

/** The last helper operation is worth showing when it is active, or when its
 * terminal result refers to a version other than the currently running one. */
export function shouldShowOperation(status: UpdateStatus): boolean {
  const op = status.updater.operation;
  if (!op) return false;
  if (operationIsActive(op)) return true;
  if (op.phase === 'succeeded') {
    return status.current.version !== op.target_version;
  }
  if (op.phase === 'failed' || op.phase === 'rolled_back' || op.phase === 'interrupted') {
    return op.updated_ms > 0;
  }
  return false;
}

export function isSuccessfulUpdate(status: UpdateStatus): boolean {
  const op = status.updater.operation;
  return !!op && op.phase === 'succeeded' && op.terminal;
}

export function stepStates(
  phase: UpdatePhase | string | null | undefined,
): Array<'done' | 'current' | 'pending' | 'failed'> {
  const steps: UpdatePhase[] = [
    'downloading',
    'verifying',
    'backing_up',
    'installing',
    'restarting',
    'verifying_service',
  ];
  const currentIndex = steps.indexOf(phase as UpdatePhase);
  if (phase === 'succeeded') return steps.map(() => 'done');
  if (phase === 'queued' || phase === 'starting') return steps.map(() => 'pending');
  if (phase === 'rolling_back') return steps.map(() => 'pending');
  if (phase === 'failed' || phase === 'rolled_back' || phase === 'interrupted') {
    return steps.map(() => 'pending');
  }
  return steps.map((_, index) => {
    if (currentIndex < 0) return 'pending';
    if (index < currentIndex) return 'done';
    if (index === currentIndex) return 'current';
    return 'pending';
  });
}

export const UPDATE_STEP_LABELS = [
  'Download',
  'Verify',
  'Back up',
  'Install',
  'Restart',
  'Health check',
];

export function manualCommand(version: string): string {
  const safe = /^\d+\.\d+\.\d+$/.test(version) ? version : '<version>';
  return `sudo bash ./install.sh --update --version ${safe}`;
}

export function helperWaitingTooLong(operation: UpdateOperation | null, now: number): boolean {
  if (!operation || operation.phase !== 'queued' || operation.started_ms == null) return false;
  return now - operation.started_ms > 15_000;
}

export function releaseNeedsEnforcementAck(status: UpdateStatus): boolean {
  return !!status.enforcement && (status.enforcement.enforcing || status.enforcement.configured_mode === 'enforce');
}
