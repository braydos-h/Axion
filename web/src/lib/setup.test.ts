import { describe, expect, it } from 'vitest';
import {
  backendLabel,
  enforcementBlockedReason,
  generateManagementToken,
  initialBackend,
  interfaceLabel,
  interfaceRecommendationReason,
  isLoopbackBind,
  privateBind,
  recommendInterface,
  sshForwardCommand,
} from './setup';
import type { HostCapabilities, InterfaceInfo } from './types';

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

const iface = (overrides: Partial<InterfaceInfo>): InterfaceInfo => ({
  name: 'eth0',
  index: 1,
  mac: '',
  mtu: 1500,
  operstate: 'up',
  is_loopback: false,
  ipv4: [],
  ipv6: [],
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

  it('never inherits the bootstrap none backend as an implicit API-only choice', () => {
    expect(initialBackend('none', true)).toBe('auto');
    expect(initialBackend('', true)).toBe('auto');
    expect(initialBackend(null, true)).toBe('auto');
    expect(initialBackend('libpcap', true)).toBe('libpcap');
    expect(initialBackend('none', false)).toBe('none');
    expect(initialBackend('af_packet', false)).toBe('af_packet');
  });

  it('auto-selects the first non-loopback up interface on first boot', () => {
    const interfaces = [
      iface({ name: 'lo', index: 1, is_loopback: true, ipv4: ['127.0.0.1/8'] }),
      iface({ name: 'docker0', index: 2, operstate: 'down' }),
      iface({ name: 'ens3', index: 3, operstate: 'up', ipv4: ['203.0.113.5/24'] }),
      iface({ name: 'eth0', index: 4, operstate: 'up' }),
    ];
    expect(recommendInterface(interfaces, 'lo', true)?.name).toBe('ens3');
    expect(recommendInterface(interfaces, 'docker0', true)?.name).toBe('ens3');
    // Existing explicit config is preserved outside first-boot setup.
    expect(recommendInterface(interfaces, 'docker0', false)?.name).toBe('docker0');
    expect(recommendInterface([iface({ name: 'lo', is_loopback: true })], 'lo', true)?.name).toBe('lo');
    expect(recommendInterface([], null, true)).toBeNull();
    const reason = interfaceRecommendationReason(interfaces[2], interfaces);
    expect(reason).toContain('ens3');
    expect(reason).toContain('first non-loopback interface reporting up');
  });

  it('builds the exact SSH forwarding command and keeps Quick Monitor private', () => {
    expect(sshForwardCommand('127.0.0.1:8787')).toBe('ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 HOST');
    expect(sshForwardCommand('127.0.0.1:8787', 'vps')).toBe('ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 vps');
    expect(sshForwardCommand('0.0.0.0:8787', 'vps')).toBe('ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 vps');
    expect(sshForwardCommand('127.0.0.1:8788', 'localhost')).toBe('ssh -N -L 127.0.0.1:8788:127.0.0.1:8788 HOST');
    expect(isLoopbackBind('127.0.0.1:8787')).toBe(true);
    expect(isLoopbackBind('[::1]:8787')).toBe(true);
    expect(isLoopbackBind('0.0.0.0:8787')).toBe(false);
    expect(privateBind('0.0.0.0:8787')).toBe('127.0.0.1:8787');
    expect(privateBind('127.0.0.1:9000')).toBe('127.0.0.1:9000');
  });
});
