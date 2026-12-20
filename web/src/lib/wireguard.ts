export type Tone = 'ok' | 'warn' | 'danger' | 'info' | 'neutral';

export interface WireGuardAvailability {
  kernel_available: boolean;
  ip_available: boolean;
  nft_available: boolean;
  state_dir_available: boolean;
  nat: boolean;
}

export function wireguardAvailabilityIssues(state: WireGuardAvailability): string[] {
  const issues: string[] = [];
  if (!state.kernel_available) issues.push('kernel WireGuard generic-netlink family');
  if (!state.ip_available) issues.push('ip (iproute2)');
  if (state.nat && !state.nft_available) issues.push('nft (nftables)');
  if (!state.state_dir_available) issues.push('writable state directory');
  return issues;
}

export function endpointSourceLabel(source: string | null | undefined): string {
  switch (source) {
    case 'config':
      return 'Configured endpoint_host';
    case 'host_header':
      return 'Request Host header';
    default:
      return 'Not resolved';
  }
}

export function peerIsOnline(lastHandshakeMs: number | null | undefined, now = Date.now()): boolean {
  if (!lastHandshakeMs || !Number.isFinite(lastHandshakeMs)) return false;
  const delta = now - lastHandshakeMs;
  return delta >= 0 && delta <= 180_000;
}

export function peerStatusTone(lastHandshakeMs: number | null | undefined, now = Date.now()): Tone {
  return peerIsOnline(lastHandshakeMs, now) ? 'ok' : 'neutral';
}

export function peerHandshakeLabel(lastHandshakeMs: number | null | undefined, now = Date.now()): string {
  if (!lastHandshakeMs) return 'No handshake yet';
  const delta = Math.max(0, now - lastHandshakeMs);
  if (delta < 2000) return 'Handshake just now';
  if (delta < 60_000) return `Handshake ${Math.round(delta / 1000)}s ago`;
  if (delta < 3_600_000) return `Handshake ${Math.round(delta / 60_000)}m ago`;
  if (delta < 86_400_000) return `Handshake ${Math.round(delta / 3_600_000)}h ago`;
  return `Handshake ${Math.round(delta / 86_400_000)}d ago`;
}

export function wireguardStateTone(state: { running: boolean; available: boolean; enabled: boolean }): Tone {
  if (state.running) return 'ok';
  if (!state.available) return 'warn';
  if (state.enabled) return 'info';
  return 'neutral';
}

export function wireguardStateLabel(state: { running: boolean; available: boolean; enabled: boolean }): string {
  if (state.running) return 'Running';
  if (!state.available) return 'Unavailable';
  if (state.enabled) return 'Enabled · stopped';
  return 'Disabled';
}
