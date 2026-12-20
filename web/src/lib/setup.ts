import type { HostCapabilities } from './types';

/** Generate a hex management token from the browser CSPRNG. */
export function generateManagementToken(bytes = 24): string {
  const buffer = new Uint8Array(bytes);
  crypto.getRandomValues(buffer);
  return Array.from(buffer, (value) => value.toString(16).padStart(2, '0')).join('');
}

export function backendLabel(backend: string): string {
  switch (backend) {
    case 'af_packet':
      return 'AF_PACKET (native)';
    case 'libpcap':
      return 'libpcap';
    case 'none':
      return 'No capture';
    default:
      return 'Auto (AF_PACKET, then libpcap)';
  }
}

/** Why inline enforcement cannot be selected on this host, if it cannot. */
export function enforcementBlockedReason(caps: HostCapabilities): string | null {
  if (!caps.cap_net_admin) return 'Inline enforcement needs CAP_NET_ADMIN. Run the packaged service or grant the capability.';
  if (!caps.nfqueue_proc_present) return 'NFQUEUE is not available; load nfnetlink_queue and install queue rules first.';
  return null;
}

export function interfaceLabel(name: string, operstate: string, addresses: string[]): string {
  const state = operstate && operstate !== 'unknown' ? ` · ${operstate}` : '';
  const addr = addresses.length > 0 ? ` · ${addresses.join(', ')}` : '';
  return `${name}${state}${addr}`;
}
