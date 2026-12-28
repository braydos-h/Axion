import type { HostCapabilities, InterfaceInfo } from './types';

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

/**
 * Resolve the backend shown when the setup wizard loads.
 *
 * Fresh bootstrap configs ship with `capture.backend = "none"` only so the
 * API can start without privileges. That placeholder must never become an
 * implicit API-only choice: on a first-boot setup the default is always Auto.
 * API-only is only inherited when setup is no longer required (an explicit
 * operator configuration).
 */
export function initialBackend(
  currentBackend: string | null | undefined,
  setupRequired = true,
): string {
  const value = (currentBackend ?? '').trim();
  if (setupRequired) {
    return value && value !== 'none' ? value : 'auto';
  }
  return value || 'auto';
}

/** Pick the interface recommended on first boot: first non-loopback interface reporting up. */
export function recommendInterface(
  interfaces: InterfaceInfo[],
  currentInterface?: string | null,
  setupRequired = true,
): InterfaceInfo | null {
  if (!interfaces || interfaces.length === 0) return null;
  const pickRecommended = (): InterfaceInfo | null =>
    interfaces.find((entry) => !entry.is_loopback && entry.operstate === 'up') ??
    interfaces.find((entry) => !entry.is_loopback) ??
    interfaces.find((entry) => entry.is_loopback) ??
    interfaces[0] ??
    null;
  if (!setupRequired && currentInterface) {
    const existing = interfaces.find((entry) => entry.name === currentInterface);
    if (existing) return existing;
  }
  return pickRecommended();
}

export function interfaceAddresses(iface: InterfaceInfo | null | undefined): string[] {
  if (!iface) return [];
  return [...(iface.ipv4 ?? []), ...(iface.ipv6 ?? [])];
}

export function interfaceRecommendationReason(
  iface: InterfaceInfo | null | undefined,
  interfaces: InterfaceInfo[] = [],
): string {
  if (!iface) {
    return 'No network interfaces were discovered. Check host networking before enabling capture.';
  }
  const addresses = interfaceAddresses(iface);
  const addressText = addresses.length > 0 ? ` with address ${addresses.join(', ')}` : ' without a configured address';
  if (iface.is_loopback) {
    return `${iface.name} is a loopback interface. It only observes local loopback traffic on this host, not traffic on the network.`;
  }
  if (iface.operstate === 'up') {
    return `Selected ${iface.name} because it is the first non-loopback interface reporting up${addressText}.`;
  }
  if (!interfaces.some((entry) => !entry.is_loopback && entry.operstate === 'up')) {
    return `Selected ${iface.name}${addressText}; no non-loopback interface reported up, so capture may not see traffic until the link is active.`;
  }
  return `Selected ${iface.name}${addressText}; operstate is ${iface.operstate || 'unknown'}.`;
}

export interface ParsedBind {
  host: string;
  port: number;
}

export function parseBind(bind: string | null | undefined): ParsedBind | null {
  const text = (bind ?? '').trim();
  if (!text) return null;
  let host = '';
  let portText = '';
  if (text.startsWith('[')) {
    const end = text.indexOf(']');
    if (end < 0 || text[end + 1] !== ':') return null;
    host = text.slice(1, end);
    portText = text.slice(end + 2);
  } else {
    const index = text.lastIndexOf(':');
    if (index <= 0) return null;
    host = text.slice(0, index);
    portText = text.slice(index + 1);
  }
  const port = Number(portText);
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host, port };
}

export function isLoopbackBind(bind: string | null | undefined): boolean {
  const parsed = parseBind(bind);
  if (!parsed) return false;
  const host = parsed.host.toLowerCase();
  return host === 'localhost' || host === '::1' || host.startsWith('127.');
}

/** Keep Quick Monitor private: use the loopback bind if configured, otherwise 127.0.0.1:8787. */
export function privateBind(bind: string | null | undefined): string {
  return isLoopbackBind(bind) ? (bind ?? '').trim() : '127.0.0.1:8787';
}

export function sshForwardCommand(apiBind: string | null | undefined, host = 'HOST'): string {
  const parsed = parseBind(apiBind) ?? { host: '127.0.0.1', port: 8787 };
  let targetHost = parsed.host;
  if (targetHost === '0.0.0.0' || targetHost === '::' || targetHost === 'localhost') {
    targetHost = '127.0.0.1';
  } else if (targetHost.includes(':') && !targetHost.startsWith('[')) {
    targetHost = `[${targetHost}]`;
  }
  const sshHost = !host || ['localhost', '127.0.0.1', '::1', '[::1]'].includes(host.trim())
    ? 'HOST'
    : host.trim();
  return `ssh -N -L 127.0.0.1:${parsed.port}:${targetHost}:${parsed.port} ${sshHost}`;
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
