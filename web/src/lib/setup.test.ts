import { describe, expect, it } from 'vitest';
import {
  backendLabel,
  enforcementBlockedReason,
  generateManagementToken,
  interfaceLabel,
} from './setup';
import type { HostCapabilities } from './types';

const caps = (overrides: Partial<HostCapabilities> = {}): HostCapabilities => ({
  uid: 1000,
  euid: 1000,
  is_root: false,
  cap_net_raw: true,
  cap_net_admin: true,
  libpcap_present: true,
  nft_present: true,
  ip_present: true,
  wireguard_available: true,
  nfqueue_proc_present: true,
  ...overrides,
});

describe('setup helpers', () => {
  it('generates hex tokens of the requested entropy', () => {
    const token = generateManagementToken(24);
    expect(token).toMatch(/^[0-9a-f]{48}$/);
    expect(generateManagementToken(24)).not.toBe(token);
    expect(generateManagementToken(8)).toMatch(/^[0-9a-f]{16}$/);
  });

  it('explains why inline enforcement is unavailable', () => {
    expect(enforcementBlockedReason(caps())).toBeNull();
    expect(enforcementBlockedReason(caps({ cap_net_admin: false }))).toContain('CAP_NET_ADMIN');
    expect(enforcementBlockedReason(caps({ nfqueue_proc_present: false }))).toContain('NFQUEUE');
  });

  it('labels backends and interfaces for the wizard', () => {
    expect(backendLabel('auto')).toContain('Auto');
    expect(backendLabel('af_packet')).toContain('AF_PACKET');
    expect(backendLabel('none')).toBe('No capture');
    expect(interfaceLabel('eth0', 'up', ['192.0.2.10/24'])).toBe('eth0 · up · 192.0.2.10/24');
    expect(interfaceLabel('lo', 'unknown', [])).toBe('lo');
  });
});
