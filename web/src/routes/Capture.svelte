<script lang="ts">
  import { onMount } from 'svelte';
  import {
    Cable,
    CheckCircle2,
    Copy,
    Play,
    RefreshCw,
    RotateCcw,
    ShieldAlert,
    Square,
    Siren,
    TriangleAlert,
    Wifi,
  } from '@lucide/svelte';
  import { apiFetch, session } from '../lib/session.svelte';
  import { status } from '../lib/status.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import Modal from '../lib/Modal.svelte';
  import type {
    CaptureState,
    DoctorCheck,
    EnforcementState,
    InterfaceInfo,
  } from '../lib/types';
  import { formatDateTime, formatDuration, formatNumber, titleCase } from '../lib/format';

  interface CapturePayload {
    state: CaptureState;
    config: Record<string, any>;
    backend: string;
    interfaces: InterfaceInfo[];
    wireguard?: {
      enabled: boolean;
      running: boolean;
      capture_traffic: boolean;
      interface: string | null;
      capture_active: boolean;
    };
  }
  interface EnforcementPayload {
    state: EnforcementState;
    queue_bound: boolean;
    bound_queues: number[];
    firewall: Record<string, any>;
    backend: string;
    capture: CaptureState;
  }
  interface DoctorPayload {
    checks: DoctorCheck[];
    interfaces: InterfaceInfo[];
    capabilities: {
      uid: number;
      euid: number;
      is_root: boolean;
      cap_net_raw: boolean;
      cap_net_admin: boolean;
      libpcap_present: boolean;
      nft_present: boolean;
      nfqueue_proc_present: boolean;
    };
    capture: CaptureState;
    enforcement: EnforcementState;
  }
  interface Impact {
    window_ms: number;
    sampled_flows: number;
    would_drop: number;
    by_rule: Record<string, number>;
    heuristic_generation: number;
    mode: string;
    dry_run: boolean;
    enforcement_active: boolean;
    caveat: string;
  }

  let capture = $state<CapturePayload | null>(null);
  let enforcement = $state<EnforcementPayload | null>(null);
  let doctor = $state<DoctorPayload | null>(null);
  let impact = $state<Impact | null>(null);
  let loading = $state(true);
  let error = $state<string | null>(null);
  let busy = $state<string | null>(null);
  let confirm = $state<'enforce' | 'disarm' | 'stop-enforcement' | 'dry-run-off' | null>(null);
  let selectedInterface = $state('');
  let selectedBackend = $state('auto');
  let selectionInitialized = $state(false);

  async function load(silent = false) {
    if (!silent) loading = true;
    try {
      const [cap, enf, doc, imp] = await Promise.all([
        apiFetch<CapturePayload>('/api/v1/capture'),
        apiFetch<EnforcementPayload>('/api/v1/enforcement'),
        apiFetch<DoctorPayload>('/api/v1/system/doctor'),
        apiFetch<Impact>('/api/v1/enforcement/impact'),
      ]);
      capture = cap;
      enforcement = enf;
      doctor = doc;
      impact = imp;
      if (!selectionInitialized) {
        selectedInterface = String(cap.config.interface ?? '');
        selectedBackend = String(cap.config.backend ?? 'auto');
        selectionInitialized = true;
      }
      error = null;
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to load capture state';
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    void load();
    const timer = window.setInterval(() => {
      if (!status.paused && !busy) void load(true);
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
      void status.refresh();
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Action failed');
    } finally {
      busy = null;
    }
  }

  function setMode(mode: 'monitor' | 'enforce') {
    return run('mode', () => apiFetch('/api/v1/enforcement/mode', { method: 'POST', body: JSON.stringify({ mode }) }), `Mode set to ${mode}`);
  }

  function toggleDryRun() {
    if (!enforcement) return;
    if (enforcement.state.dry_run && enforcement.state.mode === 'enforce') {
      // Turning dry-run off while mode is already enforce arms packet drops.
      confirm = 'dry-run-off';
      return;
    }
    const enabled = !enforcement.state.dry_run;
    return run(
      'dry-run',
      () => apiFetch('/api/v1/enforcement/dry-run', { method: 'POST', body: JSON.stringify({ enabled }) }),
      enabled ? 'Dry-run enabled: policy evaluated, packets accepted' : 'Dry-run disabled',
    );
  }

  function disarmDryRun() {
    return run(
      'dry-run',
      () => apiFetch('/api/v1/enforcement/dry-run', { method: 'POST', body: JSON.stringify({ enabled: false }) }),
      'Dry-run disabled: enforcement is now active',
    );
  }

  async function configureCapture() {
    if (!capture) return;
    await run(
      'configure',
      () =>
        apiFetch('/api/v1/capture/configure', {
          method: 'POST',
          body: JSON.stringify({
            interface: selectedInterface,
            backend: selectedBackend,
            restart: capture!.state.running,
          }),
        }),
      capture.state.running ? 'Capture configuration applied and restarted' : 'Capture configuration saved; start capture to apply',
    );
  }

  async function copyText(text: string, label: string) {
    try {
      await navigator.clipboard.writeText(text);
      toasts.ok(`${label} copied`);
    } catch {
      toasts.error('Clipboard is unavailable');
    }
  }

  async function confirmAction() {
    const action = confirm;
    confirm = null;
    if (!action) return;
    if (action === 'enforce') {
      await setMode('enforce');
    } else if (action === 'disarm') {
      await run(
        'disarm',
        () => apiFetch('/api/v1/enforcement/disarm', { method: 'POST' }),
        'Enforcement disarmed: monitor mode, dry-run enabled',
      );
    } else if (action === 'stop-enforcement') {
      await run('stop-enf', () => apiFetch('/api/v1/enforcement/stop', { method: 'POST' }), 'NFQUEUE enforcement stopped');
    } else if (action === 'dry-run-off') {
      await disarmDryRun();
    }
  }

  const failures = $derived((doctor?.checks ?? []).filter((check) => check.status === 'fail').length);
  const warnings = $derived((doctor?.checks ?? []).filter((check) => check.status === 'warn').length);
  const step = $derived.by(() => {
    if (enforcement?.state.active) return 4;
    if (enforcement?.state.running && (enforcement?.state.dry_run || enforcement?.state.mode === 'monitor')) return 3;
    if (capture?.state.running || enforcement?.state.running) return 2;
    return 1;
  });
  const nftExample = $derived(
    `nft add rule inet filter forward tcp dport 443 queue num ${enforcement?.state.queue_num ?? 0}`,
  );
  const canManage = $derived(session.canManage);
  const enforceDisabledReason = $derived.by(() => {
    if (!canManage) return 'Unlock management to change enforcement state.';
    if (!enforcement) return 'Loading…';
    if (!enforcement.state.running) return 'Start inline NFQUEUE first.';
    return '';
  });
</script>

<div class="page-header">
  <div>
    <h2>Capture &amp; Enforcement</h2>
    <p>Control the data path and move deliberately from observation to enforcement. Preflight checks never change your firewall; they show exactly what is missing.</p>
  </div>
  <div class="page-actions">
    <button class="btn" onclick={() => void load()} disabled={loading}><RefreshCw size={14} /> Refresh</button>
    {#if enforcement && (enforcement.state.mode === 'enforce' || enforcement.state.active)}
      <button class="btn danger" onclick={() => (confirm = 'disarm')} disabled={!canManage || !!busy}>
        <Siren size={14} /> Emergency disarm
      </button>
    {/if}
  </div>
</div>

{#if error}
  <div class="notice danger" style="margin-bottom: 14px"><span class="grow">{error}</span><button class="btn small" onclick={() => void load()}>Retry</button></div>
{/if}
{#if !canManage}
  <div class="notice info" style="margin-bottom: 14px"><TriangleAlert size={15} /><span>This console is read-only. Preflight and status work; start/stop, mode changes and configuration require a management token.</span></div>
{/if}

{#if loading && !capture}
  <div class="panel"><div class="panel-body"><div class="skeleton" style="height: 240px"></div></div></div>
{:else if enforcement && capture && doctor}
  <section class="panel">
    <div class="panel-head">
      <div>
        <h3>Enforcement ladder</h3>
        <div class="sub">Validate the host → observe traffic → dry-run the policy → enforce with confirmation.</div>
      </div>
      <span class="badge {enforcement.state.active ? 'danger' : enforcement.state.dry_run ? 'warn' : 'accent'}">
        {enforcement.state.active ? 'Enforcing' : enforcement.state.dry_run ? 'Dry run' : enforcement.state.mode === 'enforce' ? 'Enforce requested' : 'Monitoring'}
      </span>
    </div>
    <div class="panel-body">
      <div class="grid" style="grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px">
        {#each [
          { n: 1, title: 'Validate', detail: failures ? `${failures} blocking check(s)` : warnings ? `${warnings} warning(s)` : 'Preflight checks pass', ok: failures === 0, warn: warnings > 0 },
          { n: 2, title: 'Observe', detail: capture.state.running ? `Capturing on ${capture.wireguard?.capture_active ? capture.wireguard.interface : capture.config.interface}` : enforcement.state.running ? 'Inline queue attached' : 'No data path running', ok: capture.state.running || enforcement.state.running, warn: false },
          { n: 3, title: 'Dry-run', detail: enforcement.state.dry_run ? 'Would-be decisions recorded, packets accepted' : 'Dry-run off', ok: enforcement.state.running && enforcement.state.dry_run, warn: enforcement.state.running && !enforcement.state.dry_run },
          { n: 4, title: 'Enforce', detail: enforcement.state.active ? 'Matching blocked flows are dropped' : 'Not dropping packets', ok: enforcement.state.active, warn: enforcement.state.mode === 'enforce' && !enforcement.state.active },
        ] as ladder}
          <div class="card" style="border-color: {step === ladder.n ? 'var(--accent)' : 'var(--line)'}; background: {step === ladder.n ? 'var(--accent-soft)' : 'var(--panel)'}">
            <div class="row between">
              <span class="kpi-label">Step {ladder.n}</span>
              {#if ladder.n < step || (ladder.n === 4 && ladder.ok)}
                <CheckCircle2 size={15} style="color: var(--ok)" />
              {:else if ladder.n === step}
                <span class="dot on"></span>
              {:else}
                <span class="dot"></span>
              {/if}
            </div>
            <div class="strong mt-8">{ladder.title}</div>
            <div class="muted small mt-4">{ladder.detail}</div>
          </div>
        {/each}
      </div>

      {#if impact}
        <div class="notice {impact.would_drop > 0 ? 'warn' : 'info'} mt-12">
          <ShieldAlert size={15} />
          <div class="grow">
            <strong>Observed impact preview:</strong> {impact.would_drop} of {impact.sampled_flows} retained flows currently evaluate to a blocking action
            {#if impact.heuristic_generation > 0} ({impact.heuristic_generation} from heuristic transport categories){/if}.
            <span class="small"> {impact.caveat}</span>
          </div>
        </div>
      {/if}

      <div class="row wrap mt-12">
        <button class="btn" onclick={() => (confirm = 'enforce')} disabled={!canManage || !!busy || !!enforceDisabledReason} title={enforceDisabledReason || ''}>
          <ShieldAlert size={14} /> Switch to enforce…
        </button>
        <button class="btn" onclick={() => void setMode('monitor')} disabled={!canManage || !!busy || enforcement.state.mode === 'monitor'}>
          Return to monitor
        </button>
        <button class="btn ghost" onclick={() => void toggleDryRun()} disabled={!canManage || !!busy || !enforcement.state.running}>
          Dry run: {enforcement.state.dry_run ? 'on' : 'off'}
        </button>
        {#if enforceDisabledReason}<span class="muted small">{enforceDisabledReason}</span>{/if}
      </div>
    </div>
  </section>

  <div class="grid two mt-16">
    <section class="panel">
      <div class="panel-head">
        <div>
          <h3>Passive capture</h3>
          <div class="sub">{capture.state.running ? capture.state.source : 'No passive capture running'}</div>
        </div>
        <span class="badge {capture.state.running ? 'ok' : capture.state.last_error ? 'danger' : ''}">
          {capture.state.running ? 'Running' : capture.state.last_error ? 'Error' : 'Stopped'}
        </span>
      </div>
      <div class="panel-body stack">
        {#if capture.wireguard?.running && capture.wireguard?.capture_traffic}
          <div class="notice info small">
            <Wifi size={14} />
            <div class="grow">
              WireGuard ingress is running: decrypted client packets are captured on <span class="code-inline">{capture.wireguard.interface}</span> instead of the configured external interface. <a href="#/wireguard">Manage WireGuard</a>
            </div>
          </div>
        {/if}
        {#if capture.state.last_error}
          <div class="notice danger"><TriangleAlert size={14} /><span>{capture.state.last_error}</span></div>
        {/if}
        <dl class="kv">
          <dt>Backend</dt><dd class="mono">{capture.backend}</dd>
          <dt>Configured source</dt><dd class="mono">{capture.config.interface} ({capture.config.backend})</dd>
          {#if capture.wireguard?.running && capture.wireguard?.capture_traffic}
            <dt>Effective capture source</dt><dd class="mono">{capture.wireguard.interface} (WireGuard ingress)</dd>
          {/if}
          <dt>Workers</dt><dd class="mono">{capture.state.workers}</dd>
          <dt>Queue drops</dt><dd class="mono">{formatNumber(capture.state.drops)}</dd>
          <dt>State</dt><dd>{capture.state.finished ? 'finished' : capture.state.running ? 'capturing' : 'stopped'}</dd>
        </dl>
        <div class="row wrap">
          {#if capture.state.running}
            <button class="btn" onclick={() => void run('capture-stop', () => apiFetch('/api/v1/capture/stop', { method: 'POST' }), 'Capture stopped')} disabled={!canManage || !!busy}>
              <Square size={13} /> Stop capture
            </button>
            <button class="btn" onclick={() => void run('capture-restart', () => apiFetch('/api/v1/capture/restart', { method: 'POST' }), 'Capture restarted')} disabled={!canManage || !!busy}>
              <RotateCcw size={13} /> Restart
            </button>
          {:else}
            <button class="btn primary" onclick={() => void run('capture-start', () => apiFetch('/api/v1/capture/start', { method: 'POST' }), 'Capture started')} disabled={!canManage || !!busy || enforcement.state.running} title={enforcement.state.running ? 'Stop inline enforcement before starting passive capture' : ''}>
              <Play size={13} /> Start capture
            </button>
          {/if}
        </div>
        <hr />
        <div class="section-title" style="margin-top: 0">Capture source</div>
        <div class="form-grid">
          <div class="field">
            <label for="capture-interface">Interface</label>
            <select id="capture-interface" class="select" bind:value={selectedInterface} disabled={!canManage}>
              {#if selectedInterface && !doctor.interfaces.some((i) => i.name === selectedInterface)}
                <option value={selectedInterface}>{selectedInterface} (not discovered)</option>
              {/if}
              {#each doctor.interfaces as iface}
                <option value={iface.name}>{iface.name} · {iface.operstate || 'unknown'} {iface.is_loopback ? '· loopback' : ''}</option>
              {/each}
            </select>
          </div>
          <div class="field">
            <label for="capture-backend">Backend</label>
            <select id="capture-backend" class="select" bind:value={selectedBackend} disabled={!canManage}>
              <option value="auto">auto (AF_PACKET, then libpcap)</option>
              <option value="af_packet">AF_PACKET</option>
              <option value="libpcap">libpcap</option>
              <option value="none">none (disabled)</option>
            </select>
          </div>
        </div>
        <div class="row between">
          <span class="muted small">Changes write configuration and restart capture if it is running.</span>
          <button class="btn small primary" onclick={() => void configureCapture()} disabled={!canManage || !!busy}>
            Apply capture source
          </button>
        </div>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <div>
          <h3>Inline NFQUEUE enforcement</h3>
          <div class="sub">Queue {enforcement.state.queue_num} · {enforcement.queue_bound ? 'bound in procfs' : 'not observed in procfs'}</div>
        </div>
        <span class="badge {enforcement.state.active ? 'danger' : enforcement.state.running ? 'warn' : ''}">
          {enforcement.state.active ? 'Active' : enforcement.state.running ? 'Attached' : 'Detached'}
        </span>
      </div>
      <div class="panel-body stack">
        <dl class="kv">
          <dt>Verdict loop</dt><dd>{enforcement.state.running ? 'running' : 'stopped'}</dd>
          <dt>Queue bound</dt><dd>{enforcement.queue_bound ? `yes (bound queues: ${enforcement.bound_queues.join(', ') || '—'})` : 'no'}</dd>
          <dt>Kernel fail-open</dt><dd>{enforcement.state.fail_open ? 'enabled' : 'disabled'}</dd>
          <dt>Mode / dry-run</dt><dd>{titleCase(enforcement.state.mode)} · dry-run {enforcement.state.dry_run ? 'on' : 'off'}</dd>
          <dt>nftables bypass</dt><dd class="small">Rules must include <span class="code-inline">bypass</span> for fail-open; Axion never edits your firewall.</dd>
        </dl>
        <div class="row wrap">
          {#if enforcement.state.running}
            <button class="btn" onclick={() => void run('enf-restart', () => apiFetch('/api/v1/enforcement/restart', { method: 'POST' }), 'Enforcement restarted')} disabled={!canManage || !!busy}>
              <RotateCcw size={13} /> Restart queue
            </button>
            <button class="btn danger" onclick={() => (confirm = 'stop-enforcement')} disabled={!canManage || !!busy}>
              <Square size={13} /> Stop enforcement
            </button>
          {:else}
            <button class="btn primary" onclick={() => void run('enf-start', () => apiFetch('/api/v1/enforcement/start', { method: 'POST' }), 'Inline NFQUEUE attached')} disabled={!canManage || !!busy || capture.state.running} title={capture.state.running ? 'Stop passive capture first' : ''}>
              <Cable size={13} /> Attach inline queue
            </button>
          {/if}
        </div>
        <div class="notice info small">
          <div>
            Bind Axion to a queue installed by nftables, for example:
            <div class="row mt-8">
              <code class="code-inline wrap-any">{nftExample}</code>
              <button class="btn small ghost" aria-label="Copy nftables rule" title="Copy nftables rule" onclick={() => void copyText(nftExample, 'nftables rule')}><Copy size={12} /></button>
            </div>
            <div class="mt-8">Use <span class="code-inline">scripts/install-nfqueue.sh</span> for fail-open/fail-closed setup and management bypasses.</div>
          </div>
        </div>
      </div>
    </section>
  </div>

  <div class="grid main-side mt-16">
    <section class="panel">
      <div class="panel-head">
        <div>
          <h3>Preflight checks</h3>
          <div class="sub">{failures} failure(s) · {warnings} warning(s) · this does not change host configuration</div>
        </div>
        <button class="btn small ghost" onclick={() => void load()}><RefreshCw size={13} /> Recheck</button>
      </div>
      <div class="panel-body stack tight">
        {#each doctor.checks as check (check.id)}
          <div class="notice {check.status === 'fail' ? 'danger' : check.status === 'warn' ? 'warn' : check.status === 'pass' ? 'ok' : 'info'}">
            {#if check.status === 'fail'}<TriangleAlert size={15} />{:else if check.status === 'pass'}<CheckCircle2 size={15} />{:else}<span class="dot"></span>{/if}
            <div class="grow">
              <div class="row wrap"><strong>{check.title}</strong><span class="badge {check.status === 'pass' ? 'ok' : check.status === 'fail' ? 'danger' : check.status === 'warn' ? 'warn' : 'info'}">{check.status}</span></div>
              <div class="small muted mt-4 wrap-any">{check.detail}</div>
              {#if check.fix && check.status !== 'pass'}
                <div class="row mt-8"><code class="code-inline wrap-any">{check.fix}</code><button class="btn small ghost" onclick={() => void copyText(check.fix!, 'Fix')}><Copy size={12} /></button></div>
              {/if}
            </div>
          </div>
        {/each}
      </div>
    </section>

    <section class="panel">
      <div class="panel-head"><h3>Interfaces</h3><span class="muted small">{doctor.interfaces.length}</span></div>
      <div class="table-wrap">
        <table class="data">
          <thead><tr><th>Name</th><th>State</th><th>Addresses</th><th>MTU</th></tr></thead>
          <tbody>
            {#each doctor.interfaces as iface (iface.name)}
              <tr>
                <td class="mono strong">{iface.name} {#if iface.name === capture.config.interface}<span class="badge accent">configured</span>{/if}</td>
                <td><span class="row"><span class="dot {iface.operstate === 'up' ? 'on' : ''}"></span> {iface.operstate || 'unknown'}</span></td>
                <td class="mono small">
                  {#each [...iface.ipv4, ...iface.ipv6].slice(0, 2) as address}<div>{address}</div>{:else}<span class="muted">—</span>{/each}
                </td>
                <td class="num">{iface.mtu || '—'}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      <div class="panel-body" style="border-top: 1px solid var(--line)">
        <div class="small muted">Capabilities: {doctor.capabilities.is_root ? 'root' : `uid ${doctor.capabilities.uid}`} · CAP_NET_RAW {doctor.capabilities.cap_net_raw ? 'yes' : 'no'} · CAP_NET_ADMIN {doctor.capabilities.cap_net_admin ? 'yes' : 'no'} · libpcap {doctor.capabilities.libpcap_present ? 'yes' : 'no'}</div>
      </div>
    </section>
  </div>
{/if}

{#if confirm === 'enforce' && enforcement && impact}
  <Modal title="Enable inline enforcement?" onclose={() => (confirm = null)}>
    <div class="stack">
      <div class="notice danger">
        <TriangleAlert size={15} />
        <div>
          <strong>Traffic matching blocking rules can be dropped as soon as mode becomes enforce.</strong>
          This requires an attached NFQUEUE verdict loop and an nftables rule that queues traffic to queue {enforcement.state.queue_num}. Inline verdicts are per packet; early packets or fragments may already have passed before classification.
        </div>
      </div>
      <div class="card">
        <dl class="kv">
          <dt>Current mode</dt><dd>{titleCase(enforcement.state.mode)}</dd>
          <dt>Dry-run</dt><dd>{enforcement.state.dry_run ? 'on — packets would still be accepted' : 'off — blocking rules take effect'}</dd>
          <dt>Observed impact</dt><dd>{impact.would_drop} of {impact.sampled_flows} retained flows evaluate to blocking actions</dd>
          <dt>Heuristic generations</dt><dd>{impact.heuristic_generation} (these never auto-block without an explicit rule)</dd>
        </dl>
      </div>
      {#if enforcement.state.dry_run}
        <div class="notice info">Dry-run is currently on. Enforcing with dry-run enabled records decisions but still accepts packets. Turn dry-run off separately when ready.</div>
      {/if}
      <p class="muted small">Keep SSH and the console reachable: confirm your nftables rules bypass management ports (the installer script does this by default). You can disarm at any time with one button.</p>
      <div class="row between">
        <button class="btn" onclick={() => (confirm = null)} disabled={!!busy}>Cancel</button>
        <button class="btn danger" onclick={() => void confirmAction()} disabled={!!busy}>
          {#if busy}<span class="spinner"></span>{/if} Enable enforce mode
        </button>
      </div>
    </div>
  </Modal>
{/if}

{#if confirm === 'disarm'}
  <Modal title="Emergency disarm" onclose={() => (confirm = null)}>
    <div class="stack">
      <p>Switch to <strong>monitor</strong> and enable <strong>dry-run</strong> immediately. The queue can stay attached for inspection, but Axion will accept packets instead of dropping them.</p>
      <div class="row between">
        <button class="btn" onclick={() => (confirm = null)} disabled={!!busy}>Cancel</button>
        <button class="btn danger" onclick={() => void confirmAction()} disabled={!!busy}>Disarm enforcement</button>
      </div>
    </div>
  </Modal>
{/if}

{#if confirm === 'stop-enforcement'}
  <Modal title="Stop inline enforcement?" onclose={() => (confirm = null)}>
    <div class="stack">
      <p>Detach the NFQUEUE listener and return to monitor mode. Packets queued by nftables will then follow the kernel/nftables fail policy (<span class="code-inline">bypass</span> or queue timeout), so make sure that policy is what you intend.</p>
      <div class="row between">
        <button class="btn" onclick={() => (confirm = null)} disabled={!!busy}>Cancel</button>
        <button class="btn danger" onclick={() => void confirmAction()} disabled={!!busy}>Stop and return to monitor</button>
      </div>
    </div>
  </Modal>
{/if}

{#if confirm === 'dry-run-off' && enforcement && impact}
  <Modal title="Disable dry-run and start dropping?" onclose={() => (confirm = null)}>
    <div class="stack">
      <div class="notice danger">
        <TriangleAlert size={15} />
        <div>
          <strong>Enforcement is already in enforce mode.</strong> Turning dry-run off immediately makes blocking rules drop packets on the attached NFQUEUE {enforcement.state.queue_num}. Inline verdicts are per packet; early packets or fragments may already have passed.
        </div>
      </div>
      <div class="card">
        <dl class="kv">
          <dt>Current mode</dt><dd>{titleCase(enforcement.state.mode)}</dd>
          <dt>Dry-run</dt><dd>on — packets are still accepted</dd>
          <dt>Observed impact</dt><dd>{impact.would_drop} of {impact.sampled_flows} retained flows evaluate to blocking actions</dd>
        </dl>
      </div>
      <p class="muted small">Confirm your nftables rules bypass SSH and the console port before arming drops. Emergency disarm returns to monitor + dry-run at any time.</p>
      <div class="row between">
        <button class="btn" onclick={() => (confirm = null)} disabled={!!busy}>Cancel</button>
        <button class="btn danger" onclick={() => void confirmAction()} disabled={!!busy}>
          {#if busy}<span class="spinner"></span>{/if} Disable dry-run and arm enforcement
        </button>
      </div>
    </div>
  </Modal>
{/if}
