import { describe, expect, it } from 'vitest';
import {
  configuredEffectiveLabel,
  formatLastPacket,
  formatScopeDirections,
  isDegradedVisibility,
  modeLabel,
  readinessStateLabel,
  readinessStateMeta,
  readinessStateTone,
  visibilityResultView,
} from './readiness';
import type { Readiness } from './types';

const baseReadiness = (overrides: Partial<Readiness> = {}): Readiness => ({
  version: '2.0.0',
  ready: false,
  state: 'waiting_for_traffic',
  next_action: 'Send test traffic',
  configured_mode: 'monitor',
  effective_mode: 'monitor',
  mode_configured: 'monitor',
  mode_effective: 'monitor',
  restart_pending: false,
  dry_run: false,
  dry_run_configured: false,
  dry_run_effective: false,
  backend: 'af_packet',
  configured_backend: 'auto',
  interface: 'eth0',
  capture_source: 'eth0',
  capture: {
    running: true,
    source: 'eth0',
    workers: 1,
    drops: 0,
    finished: false,
    last_error: null,
  },
  enforcement: {
    available: true,
    running: false,
    queue_num: 0,
    fail_open: true,
    mode: 'monitor',
    dry_run: false,
    active: false,
  },
  console_url: 'http://127.0.0.1:8787/',
  ssh_forward_command: 'ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 HOST',
  traffic_check_available: true,
  last_packet_ms: null,
  last_packet_age_ms: null,
  packets_total: 0,
  bytes_total: 0,
  capture_drops: 0,
  queue_drops: 0,
  enforcement_errors: 0,
  parser_truncations: 0,
  reassembly_truncations: 0,
  budget_exhaustions: 0,
  flow_expirations: 0,
  ambiguities: 0,
  finalized_flows: 0,
  observed_scope: {
    interface: 'eth0',
    backend: 'auto',
    capture_source: 'eth0',
    gateway: false,
    include_outgoing: true,
    promiscuous: true,
    directions: ['client_to_server', 'server_to_client'],
    wireguard_tunnel: null,
  },
  warnings: [],
  checks: [],
  limitations: [],
  ...overrides,
});

describe('readiness helpers', () => {
  it('labels every readiness state explicitly', () => {
    expect(readinessStateLabel('setup_pending')).toBe('Setup pending');
    expect(readinessStateLabel('waiting_for_traffic')).toBe('Waiting for traffic');
    expect(readinessStateLabel('monitoring')).toBe('Monitoring');
    expect(readinessStateLabel('inline_dry_run')).toBe('Inline dry run');
    expect(readinessStateLabel('enforcing')).toBe('Enforcing');
    expect(readinessStateLabel('api_only')).toBe('API only');
    expect(readinessStateLabel('degraded')).toBe('Degraded visibility');
    expect(readinessStateLabel('error')).toBe('Capture error');
    expect(readinessStateLabel('stopped')).toBe('Stopped');
    expect(readinessStateLabel('something_new')).toBe('Something New');
    expect(readinessStateTone('monitoring')).toBe('ok');
    expect(readinessStateTone('error')).toBe('danger');
    expect(readinessStateTone('setup_pending')).toBe('warn');
    expect(readinessStateTone('inline_dry_run')).toBe('info');
    expect(readinessStateMeta('monitoring').description).toContain('Passive capture');
  });

  it('formats modes, last-packet age and observed scope', () => {
    expect(modeLabel('monitor')).toBe('Passive monitor');
    expect(modeLabel('enforce', true)).toBe('Inline enforcement (dry run)');
    expect(modeLabel('enforce')).toBe('Inline enforcement');
    expect(configuredEffectiveLabel('monitor', 'enforce', false, true)).toBe(
      'Passive monitor configured · Inline enforcement (dry run) effective',
    );
    expect(formatLastPacket({ last_packet_ms: null, last_packet_age_ms: null })).toBe(
      'No packet observed yet',
    );
    expect(formatLastPacket({ last_packet_ms: Date.now(), last_packet_age_ms: 1500 })).toContain('1.5s ago');
    expect(
      formatScopeDirections({
        interface: 'eth0',
        backend: 'auto',
        capture_source: 'eth0',
        gateway: true,
        include_outgoing: true,
        promiscuous: false,
        directions: ['client_to_server', 'server_to_client'],
        wireguard_tunnel: null,
      }),
    ).toBe('client → server & server → client');
  });

  it('classifies degraded visibility from state and counters', () => {
    expect(isDegradedVisibility(baseReadiness())).toBe(false);
    expect(isDegradedVisibility(baseReadiness({ capture_drops: 2 }))).toBe(true);
    expect(isDegradedVisibility(baseReadiness({ budget_exhaustions: 1 }))).toBe(true);
    expect(isDegradedVisibility(baseReadiness({ state: 'degraded' }))).toBe(true);
    expect(isDegradedVisibility(null)).toBe(false);
  });

  it('explains visibility results and recovery when packets are missing', () => {
    const ok = visibilityResultView({
      traversed: true,
      packets_delta: 3,
      bytes_delta: 96,
      datagrams_sent: 3,
      interface: 'eth0',
      destination: '192.0.2.1:53',
      guided_check: 'Browse from this host',
      note: 'Packets reached the engine.',
    });
    expect(ok?.tone).toBe('ok');
    expect(ok?.detail).toContain('3 packets');
    expect(ok?.recovery).toHaveLength(0);

    const missing = visibilityResultView({
      traversed: false,
      packets_delta: 0,
      interface: 'eth0',
      destination: '192.0.2.1:53',
      guided_check: 'Generate ordinary traffic on the selected path',
      note: 'No packets reached the engine.',
    });
    expect(missing?.tone).toBe('warn');
    expect(missing?.recovery.join(' ')).toContain('Generate ordinary traffic on the selected path');
    expect(missing?.recovery.join(' ')).toContain('IPv4 forwarding');

    const error = visibilityResultView({
      traversed: false,
      error: 'no observation path is active',
      hint: 'Start capture first',
    });
    expect(error?.tone).toBe('danger');
    expect(error?.recovery[0]).toContain('Start capture first');
  });
});
