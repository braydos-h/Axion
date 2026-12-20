<script lang="ts">
  import { onMount } from 'svelte';
  import {
    CheckCircle2,
    Copy,
    Download,
    KeyRound,
    Lock,
    Play,
    Plus,
    RefreshCw,
    RotateCcw,
    Save,
    ShieldCheck,
    Square,
    Trash2,
    TriangleAlert,
    Waypoints,
    Wifi,
  } from '@lucide/svelte';
  import { apiFetch, session } from '../lib/session.svelte';
  import { status as liveStatus } from '../lib/status.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import { downloadFile } from '../lib/api';
  import Modal from '../lib/Modal.svelte';
  import type {
    WireGuardConfig,
    WireGuardPeer,
    WireGuardPeerCreated,
    WireGuardStatusPayload,
  } from '../lib/types';
  import {
    formatBytes,
    formatDateTime,
    formatNumber,
    timeAgo,
  } from '../lib/format';
  import {
    endpointSourceLabel,
    peerHandshakeLabel,
    peerIsOnline,
    peerStatusTone,
    wireguardAvailabilityIssues,
    wireguardStateLabel,
    wireguardStateTone,
  } from '../lib/wireguard';

  let wg = $state<WireGuardStatusPayload | null>(null);
  let loading = $state(true);
  let error = $state<string | null>(null);
  let busy = $state<string | null>(null);
  let nowMs = $state(Date.now());

  // Configuration form
  let formInitialized = $state(false);
  let formEnabled = $state(false);
  let formInterface = $state('axion-wg');
  let formAddress = $state('10.66.0.1/24');
  let formListenPort = $state(51820);
  let formEndpointHost = $state('');
  let formDns = $state('1.1.1.1');
  let formMtu = $state(1420);
  let formNat = $state(true);
  let formNatInterface = $state('');
  let formCaptureTraffic = $state(true);
  let formKeepalive = $state(25);
  let saving = $state(false);
  let saveError = $state<string | null>(null);
  let saveMessage = $state<string | null>(null);

  // Peer management
  let addPeerOpen = $state(false);
  let peerName = $state('');
  let peerAddress = $state('');
  let peerError = $state<string | null>(null);
  let addingPeer = $state(false);
  let removeTarget = $state<WireGuardPeer | null>(null);
  let removing = $state(false);
  let configModal = $state<{ peer: WireGuardPeer; filename: string; config: string } | null>(null);

  const canManage = $derived(session.canManage);
  const snapshot = $derived(wg?.state ?? null);
  const availabilityIssues = $derived(
    snapshot
      ? wireguardAvailabilityIssues({
          kernel_available: snapshot.kernel_available,
          ip_available: snapshot.ip_available,
          nft_available: snapshot.nft_available,
          state_dir_available: snapshot.state_dir_available,
          nat: snapshot.nat,
        })
      : [],
  );
  const onlinePeers = $derived(
    (snapshot?.peers ?? []).filter((peer) => peerIsOnline(peer.last_handshake_ms, nowMs)).length,
  );
  const stateTone = $derived(
    snapshot
      ? wireguardStateTone({
          running: snapshot.running,
          available: snapshot.available,
          enabled: snapshot.enabled,
        })
      : 'neutral',
  );
  const stateText = $derived(
    snapshot
      ? wireguardStateLabel({
          running: snapshot.running,
          available: snapshot.available,
          enabled: snapshot.enabled,
        })
      : 'Loading',
  );
  const formDirty = $derived.by(() => {
    if (!formInitialized || !wg) return false;
    const cfg = wg.config;
    return (
      formEnabled !== cfg.enabled ||
      formInterface.trim() !== cfg.interface ||
      formAddress.trim() !== cfg.address ||
      Number(formListenPort) !== cfg.listen_port ||
      formEndpointHost.trim() !== cfg.endpoint_host ||
      formDns.trim() !== cfg.dns ||
      Number(formMtu) !== cfg.mtu ||
      formNat !== cfg.nat ||
      formNatInterface.trim() !== cfg.nat_interface ||
      formCaptureTraffic !== cfg.capture_traffic ||
      Number(formKeepalive) !== cfg.persistent_keepalive_seconds
    );
  });
  const addPeerDisabledReason = $derived.by(() => {
    if (!canManage) return 'Management authentication is required to add peers.';
    if (!snapshot) return 'Loading…';
    if (snapshot.state_error) return 'WireGuard state is unreadable; fix the state file first.';
    if (!snapshot.state_dir_available) return 'A writable state directory is required to store keys.';
    if (snapshot.peers.length >= 128) return 'Peer limit reached (128); remove a peer first.';
    if (!wg?.client_endpoint) return 'Set wireguard.endpoint_host below or open the console by a routable hostname.';
    return '';
  });

  function applyForm(cfg: WireGuardConfig) {
    formEnabled = cfg.enabled;
    formInterface = cfg.interface;
    formAddress = cfg.address;
    formListenPort = cfg.listen_port;
    formEndpointHost = cfg.endpoint_host;
    formDns = cfg.dns;
    formMtu = cfg.mtu;
    formNat = cfg.nat;
    formNatInterface = cfg.nat_interface;
    formCaptureTraffic = cfg.capture_traffic;
    formKeepalive = cfg.persistent_keepalive_seconds;
    formInitialized = true;
  }

  async function load(silent = false) {
    if (!silent) loading = true;
    try {
      const data = await apiFetch<WireGuardStatusPayload>('/api/v1/wireguard');
      wg = data;
      nowMs = Date.now();
      if (!formInitialized || !formDirty) applyForm(data.config);
      error = null;
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to load WireGuard state';
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    void load();
    const timer = window.setInterval(() => {
      if (!liveStatus.paused && !busy && !saving && !addingPeer && !removing) void load(true);
    }, 5000);
    return () => window.clearInterval(timer);
  });

  async function run(label: string, action: () => Promise<unknown>, success: string) {
    if (busy) return;
    busy = label;
    try {
      await action();
      toasts.ok(success);
      await load(true);
      void liveStatus.refresh();
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'WireGuard action failed');
    } finally {
      busy = null;
    }
  }

  function startIngress() {
    return run('start', () => apiFetch('/api/v1/wireguard/start', { method: 'POST' }), 'WireGuard ingress started');
  }

  function stopIngress() {
    return run('stop', () => apiFetch('/api/v1/wireguard/stop', { method: 'POST' }), 'WireGuard ingress stopped');
  }

  function restartIngress() {
    return run('restart', () => apiFetch('/api/v1/wireguard/restart', { method: 'POST' }), 'WireGuard ingress restarted');
  }

  async function saveConfig() {
    if (!canManage || saving) return;
    saving = true;
    saveError = null;
    saveMessage = null;
    try {
      const result = await apiFetch<{
        outcome: { version: number; restart_required: string[]; backup: string | null };
        restart_applied: boolean;
        restart_pending: boolean;
        status: WireGuardStatusPayload;
      }>('/api/v1/wireguard/config', {
        method: 'PUT',
        body: JSON.stringify({
          enabled: formEnabled,
          interface: formInterface.trim(),
          address: formAddress.trim(),
          listen_port: Number(formListenPort),
          endpoint_host: formEndpointHost.trim(),
          dns: formDns.trim(),
          mtu: Number(formMtu),
          nat: formNat,
          nat_interface: formNatInterface.trim(),
          capture_traffic: formCaptureTraffic,
          persistent_keepalive_seconds: Number(formKeepalive),
          restart: true,
        }),
      });
      wg = result.status;
      nowMs = Date.now();
      formInitialized = false;
      applyForm(result.status.config);
      if (result.restart_pending || result.status.state.restart_required) {
        saveMessage = `Configuration saved (policy v${result.outcome.version}). Restart WireGuard to apply the interface, port, NAT or capture changes.`;
      } else if (result.restart_applied) {
        saveMessage = `Configuration saved (policy v${result.outcome.version}) and applied to the running WireGuard ingress.`;
      } else if (result.outcome.restart_required.includes('wireguard')) {
        saveMessage = `Configuration saved (policy v${result.outcome.version}). Runtime WireGuard settings are unchanged; auto-start changes take effect on the next Axion start.`;
      } else {
        saveMessage = `Configuration saved (policy v${result.outcome.version}).`;
      }
      toasts.ok('WireGuard configuration saved');
      void liveStatus.refresh();
    } catch (err) {
      saveError = err instanceof Error ? err.message : 'Could not save WireGuard configuration';
      toasts.error(saveError);
      // The backend can save the TOML and then fail a requested restart; reload
      // so the page shows the actual running state and any last_error.
      await load(true);
    } finally {
      saving = false;
    }
  }

  function openAddPeer() {
    if (addPeerDisabledReason) return;
    peerName = '';
    peerAddress = '';
    peerError = null;
    addPeerOpen = true;
  }

  async function addPeer() {
    if (addingPeer) return;
    addingPeer = true;
    peerError = null;
    try {
      const result = await apiFetch<WireGuardPeerCreated>('/api/v1/wireguard/peers', {
        method: 'POST',
        body: JSON.stringify({
          name: peerName.trim(),
          address: peerAddress.trim() || null,
        }),
      });
      wg = result.status;
      nowMs = Date.now();
      addPeerOpen = false;
      configModal = {
        peer: result.peer,
        filename: result.filename,
        config: result.client_config,
      };
      toasts.ok(`WireGuard peer ${result.peer.name} created`);
    } catch (err) {
      peerError = err instanceof Error ? err.message : 'Could not add WireGuard peer';
    } finally {
      addingPeer = false;
    }
  }

  async function copyPeerConfig(peer: WireGuardPeer) {
    try {
      const text = await apiFetch<string>(`/api/v1/wireguard/peers/${peer.id}/config`);
      await navigator.clipboard.writeText(text);
      toasts.ok(`WireGuard config for ${peer.name} copied`);
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Could not copy client config');
    }
  }

  async function downloadPeerConfig(peer: WireGuardPeer) {
    try {
      await downloadFile(`/api/v1/wireguard/peers/${peer.id}/config`, `axion-wg-${peer.id}.conf`);
      toasts.ok(`WireGuard config for ${peer.name} downloaded`);
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Could not download client config');
    }
  }

  function downloadConfigText(filename: string, text: string) {
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 30_000);
    toasts.ok('WireGuard config downloaded');
  }

  async function confirmRemovePeer() {
    const peer = removeTarget;
    if (!peer || removing) return;
    removing = true;
    try {
      const result = await apiFetch<{ removed: WireGuardPeer; status: WireGuardStatusPayload }>(
        `/api/v1/wireguard/peers/${peer.id}`,
        { method: 'DELETE' },
      );
      wg = result.status;
      nowMs = Date.now();
      removeTarget = null;
      toasts.ok(`WireGuard peer ${peer.name} removed`);
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Could not remove WireGuard peer');
    } finally {
      removing = false;
    }
  }

  async function copyText(text: string, label: string) {
    try {
      await navigator.clipboard.writeText(text);
      toasts.ok(`${label} copied`);
    } catch {
      toasts.error('Clipboard is unavailable');
    }
  }
</script>

<div class="page-header">
  <div>
    <h2>WireGuard</h2>
    <p>Terminate client WireGuard tunnels in the kernel and inspect their decrypted traffic with Axion's DPI pipeline. Generate per-client configs, manage peers and control the ingress.</p>
  </div>
  <div class="page-actions">
    {#if snapshot}
      <span class="badge {stateTone}"><span class="dot {snapshot.running ? 'on' : ''}"></span>{stateText}</span>
    {/if}
    <button class="btn" type="button" onclick={() => void load()} disabled={loading}>
      <RefreshCw size={14} /> Refresh
    </button>
  </div>
</div>

{#if error}
  <div class="notice danger" style="margin-bottom: 14px">
    <TriangleAlert size={15} />
    <div class="grow">{error}</div>
    <button class="btn small" onclick={() => void load()}>Retry</button>
  </div>
{/if}

{#if !canManage}
  <div class="notice info" style="margin-bottom: 14px">
    <Lock size={15} />
    <span>This console is read-only. Status is visible, but starting WireGuard, editing configuration, managing peers and downloading client configs (which contain private keys) require a management token and sign-in.</span>
  </div>
{/if}

{#if loading && !wg}
  <div class="kpi-row">
    {#each Array(4) as _}<div class="kpi-card"><div class="skeleton" style="height: 44px"></div></div>{/each}
  </div>
  <div class="panel mt-16"><div class="panel-body"><div class="skeleton" style="height: 260px"></div></div></div>
{:else if wg && snapshot}
  <div class="kpi-row">
    <article class="kpi-card">
      <div class="kpi-label"><Waypoints size={13} /> Ingress state</div>
      <div class="kpi-value" style="font-size: 20px">{stateText}</div>
      <div class="kpi-sub">{snapshot.enabled ? 'Auto-start enabled' : 'Auto-start disabled'}{#if snapshot.started_ms} · up since {formatDateTime(snapshot.started_ms)}{/if}</div>
    </article>
    <article class="kpi-card">
      <div class="kpi-label"><ShieldCheck size={13} /> Tunnel interface</div>
      <div class="kpi-value" style="font-size: 20px">{snapshot.active_interface ?? snapshot.interface}</div>
      <div class="kpi-sub">{snapshot.address} · subnet {snapshot.subnet}</div>
    </article>
    <article class="kpi-card">
      <div class="kpi-label"><Wifi size={13} /> Client endpoint</div>
      <div class="kpi-value" style="font-size: 18px">{wg.client_endpoint ?? 'Not resolved'}</div>
      <div class="kpi-sub">UDP listen {snapshot.listen_port} · {endpointSourceLabel(wg.client_endpoint_source)}</div>
    </article>
    <article class="kpi-card">
      <div class="kpi-label"><KeyRound size={13} /> Peers</div>
      <div class="kpi-value">{formatNumber(snapshot.peers.length)}</div>
      <div class="kpi-sub">{onlinePeers} online in the last 3 minutes · {snapshot.running ? 'ingress running' : 'ingress stopped'}</div>
    </article>
  </div>

  {#if snapshot.state_error}
    <div class="notice danger mt-16">
      <TriangleAlert size={15} />
      <div class="grow"><strong>WireGuard state could not be loaded.</strong> {snapshot.state_error}</div>
    </div>
  {/if}
  {#if snapshot.last_error}
    <div class="notice danger mt-16">
      <TriangleAlert size={15} />
      <div class="grow"><strong>Last WireGuard start/operation failed.</strong> {snapshot.last_error}</div>
    </div>
  {/if}
  {#if !snapshot.available}
    <div class="notice warn mt-16">
      <TriangleAlert size={15} />
      <div class="grow">
        <strong>WireGuard cannot start on this host yet.</strong>
        Missing: {availabilityIssues.join(', ') || 'required host prerequisites'}.
        <span class="small"> Kernel WireGuard must be available, iproute2 is used to create the interface, nftables is needed for NAT when enabled, and Axion needs a writable state directory.</span>
      </div>
    </div>
  {/if}
  {#if snapshot.restart_required}
    <div class="notice warn mt-16">
      <TriangleAlert size={15} />
      <div class="grow">
        <strong>Restart required.</strong> WireGuard is running with older interface, port, NAT or capture settings than the saved configuration.
      </div>
      <button class="btn small" type="button" onclick={() => void restartIngress()} disabled={!canManage || !!busy}>
        <RotateCcw size={13} /> Restart now
      </button>
    </div>
  {/if}
  {#if !wg.client_endpoint && wg.client_endpoint_error}
    <div class="notice warn mt-16">
      <TriangleAlert size={15} />
      <div class="grow">
        <strong>Client endpoint not resolved.</strong> {wg.client_endpoint_error}
      </div>
    </div>
  {/if}

  <div class="grid main-side mt-16">
    <section class="panel">
      <div class="panel-head">
        <div>
          <h3>WireGuard ingress</h3>
          <div class="sub">Kernel WireGuard terminates the tunnel; Axion captures the decrypted packets on the tunnel interface for DPI, flow tracking and rules.</div>
        </div>
        <span class="badge {stateTone}">{stateText}</span>
      </div>
      <div class="panel-body stack">
        {#if snapshot.running && snapshot.capture_traffic && !wg.capture.running}
          <div class="notice info small">
            <TriangleAlert size={14} />
            <span>Tunnel is up, but passive capture is not running. This is expected in inline NFQUEUE mode; otherwise start passive capture or restart WireGuard so decrypted traffic reaches Axion.</span>
          </div>
        {/if}
        <dl class="kv">
          <dt>Interface</dt>
          <dd class="mono">{snapshot.active_interface ?? snapshot.interface}{#if snapshot.running}<span class="badge ok" style="margin-left: 6px">active</span>{/if}</dd>
          <dt>Tunnel address</dt>
          <dd class="mono">{snapshot.address}</dd>
          <dt>Listen port</dt>
          <dd class="mono">UDP {snapshot.listen_port}</dd>
          <dt>Client endpoint</dt>
          <dd class="mono">{wg.client_endpoint ?? 'Not resolved'} <span class="muted small">({endpointSourceLabel(wg.client_endpoint_source)})</span></dd>
          <dt>Server public key</dt>
          <dd>
            {#if snapshot.server_public_key}
              <div class="row">
                <code class="code-inline wrap-any">{snapshot.server_public_key}</code>
                <button class="btn small ghost icon" type="button" aria-label="Copy server public key" title="Copy server public key" onclick={() => void copyText(snapshot!.server_public_key!, 'Server public key')}><Copy size={12} /></button>
              </div>
            {:else}
              <span class="muted">Generated on first peer or start</span>
            {/if}
          </dd>
          <dt>NAT forwarding</dt>
          <dd>
            {#if snapshot.nat}
              {#if snapshot.nat_active}
                <span class="badge ok">active</span>
                <span class="mono small"> via {snapshot.active_nat_interface ?? (snapshot.nat_interface || 'default route')}</span>
              {:else}
                <span class="badge">configured · inactive</span>
              {/if}
              <div class="muted small">nftables table <span class="code-inline">inet axion_wireguard</span> · IPv4 forwarding</div>
            {:else}
              <span class="muted">disabled</span>
            {/if}
          </dd>
          <dt>DPI capture</dt>
          <dd>
            {#if snapshot.capture_traffic}
              {#if wg.capture.running && wg.capture.source.includes(snapshot.active_interface ?? snapshot.interface)}
                <span class="badge ok">capturing decrypted traffic</span>
                <div class="mono small">{wg.capture.source} · {wg.capture.workers} worker{wg.capture.workers === 1 ? '' : 's'}</div>
              {:else}
                <span class="badge">enabled · capture not active</span>
                <div class="muted small">Passive capture source: {wg.capture.running ? wg.capture.source : 'not running'}</div>
              {/if}
            {:else}
              <span class="muted">disabled</span>
            {/if}
          </dd>
          <dt>Persistent keepalive</dt>
          <dd class="mono">{snapshot.persistent_keepalive_seconds > 0 ? `${snapshot.persistent_keepalive_seconds}s (client configs)` : 'omitted from client configs'}</dd>
        </dl>
        <div class="row wrap">
          {#if snapshot.running}
            <button class="btn" type="button" onclick={() => void restartIngress()} disabled={!canManage || !!busy}>
              <RotateCcw size={13} /> Restart
            </button>
            <button class="btn danger" type="button" onclick={() => void stopIngress()} disabled={!canManage || !!busy}>
              <Square size={13} /> Stop WireGuard
            </button>
            {#if busy === 'stop' || busy === 'restart'}<span class="spinner"></span>{/if}
          {:else}
            <button
              class="btn primary"
              type="button"
              onclick={() => void startIngress()}
              disabled={!canManage || !!busy || !snapshot.available || !!snapshot.state_error}
              title={!canManage ? 'Management authentication required' : !snapshot.available ? `Missing: ${availabilityIssues.join(', ')}` : snapshot.state_error ?? ''}
            >
              {#if busy === 'start'}<span class="spinner"></span>{:else}<Play size={13} />{/if} Start WireGuard
            </button>
          {/if}
        </div>
        <div class="notice info small">
          <div>
            <strong>How traffic reaches DPI:</strong> clients connect to UDP {snapshot.listen_port}; the kernel decrypts WireGuard packets; Axion captures the inner IP packets on <span class="code-inline">{snapshot.active_interface ?? snapshot.interface}</span> and feeds the normal flow, protocol, detection and rule pipeline. In inline NFQUEUE mode, apply your queue rules to the tunnel interface.
          </div>
        </div>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <div>
          <h3>Configuration</h3>
          <div class="sub">Saved atomically to TOML · private keys stay in the 0600 state file</div>
        </div>
        {#if !canManage}<span class="badge warn"><Lock size={11} /> Operator only</span>{/if}
      </div>
      <div class="panel-body">
        <form class="stack" onsubmit={(event) => { event.preventDefault(); void saveConfig(); }}>
          <label class="checkbox">
            <input type="checkbox" bind:checked={formEnabled} disabled={!canManage} />
            Start WireGuard automatically when Axion starts
          </label>
          <div class="form-grid">
            <div class="field">
              <label for="wg-interface">Interface name</label>
              <input id="wg-interface" class="input mono" bind:value={formInterface} disabled={!canManage} placeholder="axion-wg" maxlength="15" />
              <span class="hint">1–15 characters. Axion creates it, or adopts an existing WireGuard interface (left in place on stop).</span>
            </div>
            <div class="field">
              <label for="wg-address">Server tunnel address</label>
              <input id="wg-address" class="input mono" bind:value={formAddress} disabled={!canManage} placeholder="10.66.0.1/24" />
              <span class="hint">IPv4 CIDR /8–/30; peers are allocated from this subnet.</span>
            </div>
            <div class="field">
              <label for="wg-port">Listen port (UDP)</label>
              <input id="wg-port" class="input" type="number" min="1" max="65535" bind:value={formListenPort} disabled={!canManage} />
            </div>
            <div class="field">
              <label for="wg-endpoint">Endpoint host</label>
              <input id="wg-endpoint" class="input" bind:value={formEndpointHost} disabled={!canManage} placeholder="vpn.example.com" autocomplete="off" />
              <span class="hint">Public hostname/IP clients dial. Blank uses the request Host header; set this when using localhost or a reverse proxy.</span>
            </div>
            <div class="field">
              <label for="wg-dns">Client DNS</label>
              <input id="wg-dns" class="input" bind:value={formDns} disabled={!canManage} placeholder="1.1.1.1" />
              <span class="hint">Written to client configs as <span class="code-inline">DNS =</span>; leave blank to omit.</span>
            </div>
            <div class="field">
              <label for="wg-mtu">MTU</label>
              <input id="wg-mtu" class="input" type="number" min="576" max="65535" bind:value={formMtu} disabled={!canManage} />
            </div>
            <div class="field">
              <label for="wg-keepalive">Persistent keepalive (seconds)</label>
              <input id="wg-keepalive" class="input" type="number" min="0" max="65535" bind:value={formKeepalive} disabled={!canManage} />
              <span class="hint">0 omits <span class="code-inline">PersistentKeepalive</span> from client configs.</span>
            </div>
            <div class="field">
              <label for="wg-nat-interface">NAT outbound interface</label>
              <input id="wg-nat-interface" class="input mono" bind:value={formNatInterface} disabled={!canManage} placeholder="auto (default route)" />
              <span class="hint">Empty auto-detects the IPv4 default-route interface.</span>
            </div>
            <div class="field span-2">
              <div class="row wrap" style="gap: 18px">
                <label class="checkbox"><input type="checkbox" bind:checked={formNat} disabled={!canManage} /> Enable NAT forwarding (nftables + IPv4 forwarding)</label>
                <label class="checkbox"><input type="checkbox" bind:checked={formCaptureTraffic} disabled={!canManage} /> Capture decrypted traffic for DPI</label>
              </div>
              <span class="hint">NAT uses the dedicated <span class="code-inline">inet axion_wireguard</span> table and restores the previous IPv4 forwarding value on stop. Capture redirects the passive pipeline to the WireGuard interface while running.</span>
            </div>
          </div>
          {#if saveError}<div class="notice danger small"><TriangleAlert size={14} /><span>{saveError}</span></div>{/if}
          {#if saveMessage}<div class="notice ok small"><CheckCircle2 size={14} /><span>{saveMessage}</span></div>{/if}
          <div class="row wrap">
            <button class="btn primary" type="submit" disabled={!canManage || saving}>
              {#if saving}<span class="spinner"></span>{:else}<Save size={14} />{/if} Save configuration
            </button>
            {#if !formDirty && formInitialized}<span class="muted small">No unsaved changes</span>{/if}
          </div>
        </form>
      </div>
    </section>
  </div>

  <section class="panel mt-16">
    <div class="panel-head">
      <div>
        <h3>Peers</h3>
        <div class="sub">Each peer gets its own X25519 key pair, a <span class="mono">/32</span> tunnel address and a downloadable client configuration.</div>
      </div>
      <div class="row wrap">
        {#if snapshot.peers.length > 0}<span class="badge plain">{snapshot.peers.length} peer{snapshot.peers.length === 1 ? '' : 's'}</span>{/if}
        <button
          class="btn primary small"
          type="button"
          onclick={openAddPeer}
          disabled={!!addPeerDisabledReason}
          title={addPeerDisabledReason || 'Create a peer and generate its client config'}
        >
          <Plus size={13} /> Add peer
        </button>
      </div>
    </div>
    <div class="table-wrap">
      <table class="data">
        <thead>
          <tr>
            <th>Peer</th>
            <th>Address</th>
            <th>Public key</th>
            <th>Handshake</th>
            <th>Traffic</th>
            <th>Observed endpoint</th>
            <th>Client config</th>
          </tr>
        </thead>
        <tbody>
          {#if snapshot.peers.length === 0}
            <tr>
              <td colspan="7" class="empty-row">
                No WireGuard peers yet. {addPeerDisabledReason || 'Add a peer to generate a client configuration.'}
              </td>
            </tr>
          {:else}
            {#each snapshot.peers as peer (peer.id)}
              <tr>
                <td>
                  <div class="strong">{peer.name}</div>
                  <div class="mono muted small">{peer.id} · created {formatDateTime(peer.created_ms)}</div>
                </td>
                <td class="mono">{peer.address}<span class="muted">/32</span></td>
                <td style="max-width: 210px">
                  <div class="row">
                    <code class="code-inline truncate" title={peer.public_key}>{peer.public_key}</code>
                    <button class="btn small ghost icon" type="button" aria-label={`Copy public key for ${peer.name}`} title="Copy public key" onclick={() => void copyText(peer.public_key, 'Peer public key')}><Copy size={12} /></button>
                  </div>
                </td>
                <td>
                  <span class="badge {peerStatusTone(peer.last_handshake_ms, nowMs)}">
                    <span class="dot {peerIsOnline(peer.last_handshake_ms, nowMs) ? 'on' : ''}"></span>
                    {peerIsOnline(peer.last_handshake_ms, nowMs) ? 'Online' : 'Waiting'}
                  </span>
                  <div class="muted small" title={peer.last_handshake_ms ? formatDateTime(peer.last_handshake_ms) : undefined}>
                    {peerHandshakeLabel(peer.last_handshake_ms, nowMs)}{#if peer.last_handshake_ms} · {timeAgo(peer.last_handshake_ms)}{/if}
                  </div>
                </td>
                <td class="small">
                  <div class="mono">TX {formatBytes(peer.tx_bytes)}</div>
                  <div class="mono muted">RX {formatBytes(peer.rx_bytes)}</div>
                </td>
                <td class="mono small">{peer.endpoint ?? '—'}</td>
                <td>
                  <div class="row wrap">
                    <button class="btn small" type="button" onclick={() => void copyPeerConfig(peer)} disabled={!canManage || !!busy} title={!canManage ? 'Management authentication is required' : 'Copy full client config including private key'}>
                      <Copy size={12} /> Copy
                    </button>
                    <button class="btn small" type="button" onclick={() => void downloadPeerConfig(peer)} disabled={!canManage || !!busy} title={!canManage ? 'Management authentication is required' : 'Download client .conf'}>
                      <Download size={12} /> .conf
                    </button>
                    <button class="btn small danger" type="button" aria-label={`Remove peer ${peer.name}`} title="Remove peer" onclick={() => (removeTarget = peer)} disabled={!canManage || !!busy || removing}>
                      <Trash2 size={12} />
                    </button>
                  </div>
                </td>
              </tr>
            {/each}
          {/if}
        </tbody>
      </table>
    </div>
    <div class="panel-body" style="border-top: 1px solid var(--line)">
      <div class="row wrap small muted">
        <span>Client configs route <span class="code-inline">AllowedIPs = 0.0.0.0/0</span> through Axion.</span>
        <span>Private keys are never shown in status, diagnostics, logs or audit records.</span>
      </div>
    </div>
  </section>
{/if}

{#if addPeerOpen}
  <Modal title="Add WireGuard peer" onclose={() => { if (!addingPeer) addPeerOpen = false; }}>
    <form class="stack" onsubmit={(event) => { event.preventDefault(); void addPeer(); }}>
      <div class="field">
        <label for="wg-peer-name">Peer name</label>
        <input id="wg-peer-name" class="input" bind:value={peerName} placeholder="laptop" maxlength="64" disabled={addingPeer} autocomplete="off" />
        <span class="hint">1–64 printable characters, shown only in Axion.</span>
      </div>
      <div class="field">
        <label for="wg-peer-address">Tunnel address <span class="faint">(optional)</span></label>
        <input id="wg-peer-address" class="input mono" bind:value={peerAddress} placeholder={`auto from ${snapshot?.subnet ?? 'the tunnel subnet'} (e.g. 10.66.0.2/32)`} disabled={addingPeer} autocomplete="off" />
        <span class="hint">Leave blank to allocate the lowest free address. Explicit addresses must be inside {snapshot?.subnet ?? 'the configured subnet'} and not the server, network or broadcast address.</span>
      </div>
      {#if peerError}<div class="notice danger small"><TriangleAlert size={14} /><span>{peerError}</span></div>{/if}
      <p class="muted small">The generated client config embeds this peer's private key once at creation. Save or copy it now; you can download it again later while signed in.</p>
      <div class="row between">
        <button class="btn" type="button" onclick={() => (addPeerOpen = false)} disabled={addingPeer}>Cancel</button>
        <button class="btn primary" type="submit" disabled={addingPeer || !peerName.trim()}>
          {#if addingPeer}<span class="spinner"></span>{:else}<Plus size={14} />{/if} Create peer &amp; config
        </button>
      </div>
    </form>
  </Modal>
{/if}

{#if configModal}
  <Modal title="WireGuard client config" onclose={() => (configModal = null)} width="wide">
    <div class="stack">
      <div class="notice warn">
        <TriangleAlert size={15} />
        <div>
          <strong>This file contains the client's private key.</strong>
          Store it securely and import it into the WireGuard client. Axion never exposes private keys in peer listings, status, diagnostics, logs or audit records.
        </div>
      </div>
      <div class="row between wrap">
        <span class="strong">{configModal.peer.name} <span class="mono muted small">· {configModal.peer.address}/32 · {configModal.filename}</span></span>
        <span class="badge plain">{wg?.client_endpoint ?? 'endpoint not resolved'}</span>
      </div>
      <pre class="code-block">{configModal.config}</pre>
      <div class="row between wrap">
        <span class="muted small">All client traffic (<span class="code-inline">0.0.0.0/0</span>) is routed to Axion for DPI.</span>
        <div class="row">
          <button class="btn" type="button" onclick={() => void copyText(configModal!.config, 'WireGuard client config')}>
            <Copy size={14} /> Copy config
          </button>
          <button class="btn primary" type="button" onclick={() => downloadConfigText(configModal!.filename, configModal!.config)}>
            <Download size={14} /> Download .conf
          </button>
        </div>
      </div>
    </div>
  </Modal>
{/if}

{#if removeTarget}
  <Modal title="Remove WireGuard peer?" onclose={() => { if (!removing) removeTarget = null; }}>
    <div class="stack">
      <div class="notice warn">
        <TriangleAlert size={15} />
        <div>
          <strong>{removeTarget.name}</strong> (<span class="mono">{removeTarget.address}/32</span>) will be removed from the kernel WireGuard peer list and its key pair will be deleted from Axion state. Any client still using the old config will no longer connect.
        </div>
      </div>
      <div class="row between">
        <button class="btn" type="button" onclick={() => (removeTarget = null)} disabled={removing}>Cancel</button>
        <button class="btn danger" type="button" onclick={() => void confirmRemovePeer()} disabled={removing}>
          {#if removing}<span class="spinner"></span>{:else}<Trash2 size={14} />{/if} Remove peer
        </button>
      </div>
    </div>
  </Modal>
{/if}
