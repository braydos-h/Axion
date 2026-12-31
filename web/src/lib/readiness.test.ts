import { describe, expect, it } from 'vitest';
import {
  formatLastPacket,
  formatScopeDirections,
  isDegradedVisibility,
  readinessStateLabel,
  readinessStateMeta,
  readinessStateTone,
  visibilityResultView,
} from './readiness';
import type { Readiness } from './types';

const baseReadiness = (overrides: Partial<Readiness> = {}): Readiness => ({
  version: '2.5.0',
  ready: false,
  state: 'waiting_for_traffic',
  next_action: 'Send test traffic',
  mode: 'detect',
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
  console_url: 'http://127.0.0.1:8787/',
  ssh_forward_command: 'ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 HOST',
  traffic_check_available: true,
  last_packet_ms: null,
  last_packet_age_ms: null,
  packets_total: 0,
  bytes_total: 0,
  capture_drops: 0,
  parser_truncations: 0,
  reassembly_truncations: 0,
  budget_exhaustions: 0,
  flow_expirations: 0,
  ambiguities: 0,
  finalized_flows: 0,
  finalized_dropped: 0,
  events_dropped: 0,
  fragment_drops: 0,
  flow_reuses: 0,
  observed_scope: {
    interface: 'eth0',
    backend: 'auto',
    capture_source: 'eth0',
    include_outgoing: true,
    promiscuous: true,
    directions: ['client_to_server', 'server_to_client'],
  },
  warnings: [],
  checks: [],
  limitations: [],
  ...overrides,
});

describe('readiness helpers', () => {
  it('labels every detection-only readiness state explicitly', () => {
    expect(readinessStateLabel('setup_pending')).toBe('Setup pending');
    expect(readinessStateLabel('waiting_for_traffic')).toBe('Waiting for traffic');
    expect(readinessStateLabel('monitoring')).toBe('Monitoring');
    expect(readinessStateLabel('api_only')).toBe('API only');
    expect(readinessStateLabel('degraded')).toBe('Degraded visibility');
    expect(readinessStateLabel('error')).toBe('Capture error');
    expect(readinessStateLabel('stopped')).toBe('Stopped');
    expect(readinessStateLabel('something_new')).toBe('Something New');
    expect(readinessStateTone('monitoring')).toBe('ok');
    expect(readinessStateTone('error')).toBe('danger');
    expect(readinessStateTone('setup_pending')).toBe('warn');
    expect(readinessStateTone('stopped')).toBe('neutral');
    expect(readinessStateMeta('monitoring').description).toContain('Passive capture');
  });

  it('formats last-packet age and observed scope', () => {
    expect(formatLastPacket({ last_packet_ms: null, last_packet_age_ms: null })).toBe(
      'No packet observed yet',
    );
    expect(formatLastPacket({ last_packet_ms: Date.now(), last_packet_age_ms: 1500 })).toContain('1.5s ago');
    expect(
      formatScopeDirections({
        interface: 'eth0',
        backend: 'auto',
        capture_source: 'eth0',
        include_outgoing: true,
        promiscuous: false,
        directions: ['client_to_server', 'server_to_client'],
      }),
    ).toBe('client → server & server → client');
  });

  it('classifies degraded visibility from state and counters', () => {
    expect(isDegradedVisibility(baseReadiness())).toBe(false);
    expect(isDegradedVisibility(baseReadiness({ capture_drops: 2 }))).toBe(true);
    expect(isDegradedVisibility(baseReadiness({ budget_exhaustions: 1 }))).toBe(true);
    expect(isDegradedVisibility(baseReadiness({ fragment_drops: 1 }))).toBe(true);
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
    expect(missing?.recovery.join(' ')).toContain('between other hosts');

    const error = visibilityResultView({
      traversed: false,
      error: 'no observation path is active',
      hint: 'Start capture first',
    });
    expect(error?.tone).toBe('danger');
    expect(error?.recovery[0]).toContain('Start capture first');
  });
});
