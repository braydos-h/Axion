import { describe, expect, it } from 'vitest';
import {
  helperWaitingTooLong,
  installDisabledReason,
  isSuccessfulUpdate,
  manualCommand,
  operationIsActive,
  phaseMeta,
  releaseNeedsEnforcementAck,
  shouldShowOperation,
  stepStates,
  type UpdateOperation,
  type UpdateStatus,
} from './updates';

function status(overrides: Partial<UpdateStatus> = {}): UpdateStatus {
  return {
    supported: true,
    current: { version: '2.1.0', commit: 'abc123', target: 'x86_64-linux', debug: false },
    settings: { auto_check: false, check_interval_hours: 24 },
    check: {
      status: 'idle',
      checking: false,
      last_checked_ms: 1000,
      last_attempt_ms: 1000,
      latest: {
        version: '2.2.0',
        tag: 'v2.2.0',
        release_url: 'https://github.com/braydos-h/Axion/releases/tag/v2.2.0',
        published_at: '2026-12-29T00:00:00Z',
        notes: 'Changes',
        notes_truncated: false,
        installable: true,
        reason: null,
      },
      update_available: true,
      error: null,
      rate_limited_until_ms: null,
    },
    updater: { available: true, reason: null, marker_version: '2.1.0', operation: null },
    enforcement: {
      configured_mode: 'monitor',
      effective_mode: 'monitor',
      dry_run: false,
      enforcing: false,
      restart_pending: false,
    },
    permissions: { can_manage: true, can_check: true, can_apply: true },
    ...overrides,
  };
}

function operation(phase: UpdateOperation['phase'], overrides: Partial<UpdateOperation> = {}): UpdateOperation {
  return {
    schema: 1,
    operation_id: '0123456789abcdef',
    phase,
    from_version: '2.1.0',
    target_version: '2.2.0',
    started_ms: 1000,
    updated_ms: 2000,
    finished_ms: null,
    message: null,
    error: null,
    active: !['succeeded', 'failed', 'rolled_back', 'interrupted'].includes(phase),
    terminal: ['succeeded', 'failed', 'rolled_back', 'interrupted'].includes(phase),
    ...overrides,
  };
}

describe('update status helpers', () => {
  it('exposes an install action only for an installable, available release', () => {
    expect(installDisabledReason(status())).toBeNull();
    const unsigned = status({
      check: {
        ...status().check,
        latest: { ...status().check.latest!, installable: false, reason: 'missing signature' },
      },
    });
    expect(installDisabledReason(unsigned)).toContain('missing signature');
  });

  it('explains helper and permission limitations', () => {
    const noHelper = status({
      updater: { available: false, reason: 'run install.sh --repair', marker_version: null, operation: null },
    });
    expect(installDisabledReason(noHelper)).toBe('run install.sh --repair');
    const readOnly = status({ permissions: { can_manage: false, can_check: false, can_apply: false } });
    expect(installDisabledReason(readOnly)).toContain('Unlock management');
    const unsupported = status({ supported: false });
    expect(installDisabledReason(unsupported)).toContain('not available');
  });

  it('blocks a second install while an update is in flight', () => {
    const busy = status({
      updater: {
        available: true,
        reason: null,
        marker_version: '2.1.0',
        operation: operation('downloading'),
      },
    });
    expect(operationIsActive(busy.updater.operation)).toBe(true);
    expect(installDisabledReason(busy)).toContain('already running');
  });

  it('maps phases to progress steps and terminal states', () => {
    expect(stepStates('queued')).toEqual(['pending', 'pending', 'pending', 'pending', 'pending', 'pending']);
    expect(stepStates('verifying')).toEqual(['done', 'current', 'pending', 'pending', 'pending', 'pending']);
    expect(stepStates('verifying_service')).toEqual(['done', 'done', 'done', 'done', 'done', 'current']);
    expect(stepStates('succeeded')).toEqual(['done', 'done', 'done', 'done', 'done', 'done']);
    expect(stepStates('rolled_back')).toEqual(['pending', 'pending', 'pending', 'pending', 'pending', 'pending']);
    expect(phaseMeta('rolled_back').tone).toBe('danger');
    expect(phaseMeta('succeeded').tone).toBe('ok');
  });

  it('shows the last operation while active or after a non-successful terminal result', () => {
    const failed = status({ updater: { ...status().updater, operation: operation('rolled_back') } });
    expect(shouldShowOperation(failed)).toBe(true);
    const succeeded = status({
      current: { ...status().current, version: '2.2.0' },
      updater: { ...status().updater, operation: operation('succeeded') },
    });
    expect(isSuccessfulUpdate(succeeded)).toBe(true);
    const active = status({ updater: { ...status().updater, operation: operation('installing') } });
    expect(shouldShowOperation(active)).toBe(true);
  });

  it('requires explicit acknowledgment when enforcement is configured or active', () => {
    expect(releaseNeedsEnforcementAck(status())).toBe(false);
    expect(
      releaseNeedsEnforcementAck(
        status({
          enforcement: {
            configured_mode: 'enforce',
            effective_mode: 'enforce',
            dry_run: false,
            enforcing: true,
            restart_pending: false,
          },
        }),
      ),
    ).toBe(true);
  });

  it('only reports a queued operation as stalled after the helper deadline', () => {
    const queued = operation('queued', { started_ms: 1000 });
    expect(helperWaitingTooLong(queued, 5_000)).toBe(false);
    expect(helperWaitingTooLong(queued, 20_000)).toBe(true);
    expect(helperWaitingTooLong(operation('downloading', { started_ms: 1000 }), 99_000)).toBe(false);
  });

  it('never interpolates arbitrary version text into the manual command', () => {
    expect(manualCommand('2.2.0')).toBe('sudo bash ./install.sh --update --version 2.2.0');
    expect(manualCommand('2.2.0; rm -rf /')).toContain('<version>');
  });
});
