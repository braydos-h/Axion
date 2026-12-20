import { describe, expect, it } from 'vitest';
import {
  endpointSourceLabel,
  peerHandshakeLabel,
  peerIsOnline,
  peerStatusTone,
  wireguardAvailabilityIssues,
  wireguardStateLabel,
  wireguardStateTone,
} from './wireguard';

describe('WireGuard display helpers', () => {
  it('lists only the missing prerequisites that matter for the configured mode', () => {
    expect(
      wireguardAvailabilityIssues({
        kernel_available: true,
        ip_available: true,
        nft_available: true,
        state_dir_available: true,
        nat: true,
      }),
    ).toEqual([]);
    expect(
      wireguardAvailabilityIssues({
        kernel_available: false,
        ip_available: false,
        nft_available: false,
        state_dir_available: false,
        nat: false,
      }),
    ).toEqual(['kernel WireGuard generic-netlink family', 'ip (iproute2)', 'writable state directory']);
    expect(
      wireguardAvailabilityIssues({
        kernel_available: true,
        ip_available: true,
        nft_available: false,
        state_dir_available: true,
        nat: true,
      }),
    ).toEqual(['nft (nftables)']);
  });

  it('describes handshake freshness and online state', () => {
    const now = 1_700_000_000_000;
    expect(peerIsOnline(null, now)).toBe(false);
    expect(peerIsOnline(now - 60_000, now)).toBe(true);
    expect(peerIsOnline(now - 181_000, now)).toBe(false);
    expect(peerStatusTone(now - 60_000, now)).toBe('ok');
    expect(peerStatusTone(null, now)).toBe('neutral');
    expect(peerHandshakeLabel(null, now)).toBe('No handshake yet');
    expect(peerHandshakeLabel(now - 12_000, now)).toBe('Handshake 12s ago');
    expect(peerHandshakeLabel(now - 120_000, now)).toBe('Handshake 2m ago');
  });

  it('labels endpoints and overall ingress state', () => {
    expect(endpointSourceLabel('config')).toContain('endpoint_host');
    expect(endpointSourceLabel('host_header')).toContain('Host header');
    expect(endpointSourceLabel(null)).toBe('Not resolved');
    expect(wireguardStateLabel({ running: true, available: true, enabled: false })).toBe('Running');
    expect(wireguardStateLabel({ running: false, available: false, enabled: true })).toBe('Unavailable');
    expect(wireguardStateLabel({ running: false, available: true, enabled: true })).toBe('Enabled · stopped');
    expect(wireguardStateLabel({ running: false, available: true, enabled: false })).toBe('Disabled');
    expect(wireguardStateTone({ running: true, available: true, enabled: false })).toBe('ok');
    expect(wireguardStateTone({ running: false, available: false, enabled: true })).toBe('warn');
    expect(wireguardStateTone({ running: false, available: true, enabled: true })).toBe('info');
  });
});
