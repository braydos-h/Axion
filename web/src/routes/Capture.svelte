<script lang="ts">
  import { onMount } from 'svelte';
  import {
    CheckCircle2,
    Play,
    RefreshCw,
    RotateCcw,
    ShieldCheck,
    Square,
    TriangleAlert,
  } from '@lucide/svelte';
  import { apiFetch, session } from '../lib/session.svelte';
  import { status } from '../lib/status.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import type {
    CaptureConfig,
    CaptureState,
    DoctorCheck,
    HostCapabilities,
    InterfaceInfo,
    Readiness,
    ReadinessTestResult,
  } from '../lib/types';
  import { formatLastPacket, formatScopeDirections, readinessStateMeta, visibilityResultView } from '../lib/readiness';
  import { backendLabel } from '../lib/config';
  import { formatBytes, formatNumber } from '../lib/format';

  interface CapturePayload {
    state: CaptureState;
    config: CaptureConfig;
    backend: string;
    interfaces: InterfaceInfo[];
  }
  interface DoctorPayload {
    checks: DoctorCheck[];
    interfaces: InterfaceInfo[];
    capabilities: HostCapabilities;
    capture: CaptureState;
  }

  let capture = $state<CapturePayload | null>(null);
  let doctor = $state<DoctorPayload | null>(null);
  let readiness = $state<Readiness | null>(null);
  let loading = $state(true);
  let error = $state<string | null>(null);
  let busy = $state<string | null>(null);
  let selectedInterface = $state('');
  let selectedBackend = $state('auto');
  let selectedPromiscuous = $state(true);
  let selectionInitialized = $state(false);
  let visibilityChecking = $state(false);
  let visibilityResult = $state<ReadinessTestResult | null>(null);
  let visibilityError = $state<string | null>(null);

  async function load(silent = false) {
    if (!silent) loading = true;
    try {
      const [cap, doc, ready] = await Promise.all([
        apiFetch<CapturePayload>('/api/v1/capture'),
        apiFetch<DoctorPayload>('/api/v1/system/doctor'),
        apiFetch<Readiness>('/api/v1/readiness'),
      ]);
      capture = cap;
      doctor = doc;
      readiness = ready;
      if (!selectionInitialized) {
        selectedInterface = String(cap.config.interface ?? '');
        selectedBackend = String(cap.config.backend ?? 'auto');
        selectedPromiscuous = Boolean(cap.config.promiscuous);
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

  function startCapture() {
    return run('start', () => apiFetch('/api/v1/capture/start', { method: 'POST' }), 'Passive capture started');
  }

  function stopCapture() {
    return run('stop', () => apiFetch('/api/v1/capture/stop', { method: 'POST' }), 'Passive capture stopped');
  }

  function restartCapture() {
    return run('restart', () => apiFetch('/api/v1/capture/restart', { method: 'POST' }), 'Passive capture restarted');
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
            promiscuous: selectedPromiscuous,
            restart: capture!.state.running,
          }),
        }),
      capture.state.running
        ? 'Capture configuration applied and restarted'
        : 'Capture configuration saved; start capture to apply',
    );
  }

  async function runVisibilityCheck() {
    if (visibilityChecking) return;
    visibilityChecking = true;
    visibilityError = null;
    visibilityResult = null;
    try {
      visibilityResult = await apiFetch<ReadinessTestResult>('/api/v1/readiness/test', { method: 'POST' });
    } catch (err) {
      visibilityError = err instanceof Error ? err.message : 'Visibility check could not run';
    } finally {
      visibilityChecking = false;
    }
    await load(true);
  }

  const canManage = $derived(session.canManage);
  const interfaces = $derived(capture?.interfaces ?? doctor?.interfaces ?? []);
  const failures = $derived((doctor?.checks ?? []).filter((check) => check.status === 'fail').length);
  const warnings = $derived((doctor?.checks ?? []).filter((check) => check.status === 'warn').length);
  const stateMeta = $derived(readiness ? readinessStateMeta(readiness.state) : null);
  const visibilityView = $derived(visibilityResultView(visibilityResult));
</script>

<div class="page-header">
  <div>
    <h2>Capture</h2>
    <p>Configure passive capture and verify that packets reach the detection engine. Capture observes traffic and never alters it.</p>
  </div>
  <div class="page-actions">
    <button class="btn" onclick={() => void load()} disabled={loading}><RefreshCw size={14} /> Refresh</button>
  </div>
</div>

{#if error}
  <div class="notice danger" style="margin-bottom: 14px"><span class="grow">{error}</span><button class="btn small" onclick={() => void load()}>Retry</button></div>
{/if}
{#if !canManage}
  <div class="notice info" style="margin-bottom: 14px"><TriangleAlert size={15} /><span>This console is read-only. Status and checks work; start/stop and configuration require a management token.</span></div>
{/if}

{#if loading && !capture}
  <div class="panel"><div class="panel-body"><div class="skeleton" style="height: 240px"></div></div></div>
{:else if capture}
  <div class="grid two">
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
        {#if capture.state.last_error}
          <div class="notice danger"><TriangleAlert size={14} /><span>{capture.state.last_error}</span></div>
        {/if}
        <dl class="kv">
          <dt>Backend</dt><dd class="mono">{capture.backend}</dd>
          <dt>Configured source</dt><dd class="mono">{capture.config.interface} ({capture.config.backend})</dd>
          <dt>Workers</dt><dd class="mono">{capture.state.workers}</dd>
          <dt>Capture drops</dt><dd class="mono">{formatNumber(capture.state.drops)}</dd>
          <dt>Promiscuous</dt><dd>{capture.config.promiscuous ? 'on' : 'off'}</dd>
          <dt>State</dt><dd>{capture.state.finished ? 'finished' : capture.state.running ? 'capturing' : 'stopped'}</dd>
        </dl>
        <div class="row wrap">
          {#if capture.state.running}
            <button class="btn" onclick={() => void stopCapture()} disabled={!canManage || !!busy}>
              <Square size={13} /> Stop capture
            </button>
            <button class="btn" onclick={() => void restartCapture()} disabled={!canManage || !!busy}>
              <RotateCcw size={13} /> Restart
            </button>
          {:else}
            <button class="btn primary" onclick={() => void startCapture()} disabled={!canManage || !!busy}>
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
              {#if selectedInterface && !interfaces.some((iface) => iface.name === selectedInterface)}
                <option value={selectedInterface}>{selectedInterface} (not discovered)</option>
              {/if}
              {#each interfaces as iface (iface.name)}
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
              <option value="none">none (API only, no capture)</option>
            </select>
          </div>
        </div>
        <label class="checkbox">
          <input type="checkbox" bind:checked={selectedPromiscuous} disabled={!canManage} />
          Promiscuous mode (see traffic not addressed to this host)
        </label>
        {#if selectedBackend === 'none'}
          <div class="notice warn small" role="status">
            <TriangleAlert size={14} />
            <span>API-only is selected explicitly: the console runs, but no traffic is inspected.</span>
          </div>
        {/if}
        <div class="row between">
          <span class="muted small">Selected: {backendLabel(selectedBackend)}. Changes write configuration and restart capture if it is running.</span>
          <button class="btn small primary" onclick={() => void configureCapture()} disabled={!canManage || !!busy}>
            Apply capture source
          </button>
        </div>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <div>
          <h3>Readiness</h3>
          <div class="sub">Live observation path and packet counters</div>
        </div>
        {#if stateMeta}<span class="badge {stateMeta.tone}">{stateMeta.label}</span>{/if}
      </div>
      <div class="panel-body stack">
        {#if readiness}
          <p class="small muted">{stateMeta?.description} {readiness.next_action}</p>
          <dl class="kv">
            <dt>Interface / backend</dt><dd class="mono">{readiness.interface} · {readiness.backend} (configured {readiness.configured_backend})</dd>
            <dt>Capture source</dt><dd class="mono">{readiness.capture_source || 'none'}</dd>
            <dt>Last packet</dt><dd>{formatLastPacket(readiness)}</dd>
            <dt>Packets / bytes</dt><dd class="mono">{formatNumber(readiness.packets_total)} / {formatBytes(readiness.bytes_total)}</dd>
            <dt>Observed directions</dt><dd>{formatScopeDirections(readiness.observed_scope)}</dd>
            <dt>Loss counters</dt><dd class="mono">capture {readiness.capture_drops} · fragment {readiness.fragment_drops} · budget {readiness.budget_exhaustions} · trunc {readiness.parser_truncations + readiness.reassembly_truncations}</dd>
          </dl>
          {#if readiness.warnings.length > 0}
            <div class="stack tight">
              {#each readiness.warnings as warning}
                <div class="notice warn small"><TriangleAlert size={14} /><span>{warning}</span></div>
              {/each}
            </div>
          {/if}
          <div class="stack tight">
            <div class="row wrap">
              <button class="btn small primary" type="button" onclick={() => void runVisibilityCheck()} disabled={visibilityChecking || !readiness.traffic_check_available}>
                {#if visibilityChecking}<span class="spinner"></span>{:else}<ShieldCheck size={14} />{/if}
                {visibilityChecking ? 'Checking…' : 'Run visibility check'}
              </button>
              {#if !readiness.traffic_check_available && !readiness.capture.running}
                <span class="small muted">Start passive capture before testing the observation path.</span>
              {/if}
            </div>
            {#if visibilityError}
              <div class="notice danger small"><TriangleAlert size={14} /><span>{visibilityError}</span></div>
            {/if}
            {#if visibilityView}
              <div class="notice {visibilityView.tone} small" role="status">
                <div>
                  <strong>{visibilityView.title}</strong>
                  <div class="mt-4">{visibilityView.detail}</div>
                  {#if visibilityResult?.packets_delta !== undefined || visibilityResult?.bytes_delta !== undefined || visibilityResult?.datagrams_sent !== undefined}
                    <div class="mono small mt-4">
                      traversed={String(visibilityResult?.traversed ?? false)} · packets_delta={visibilityResult?.packets_delta ?? '—'} · bytes_delta={visibilityResult?.bytes_delta ?? '—'} · datagrams_sent={visibilityResult?.datagrams_sent ?? '—'}
                    </div>
                  {/if}
                  {#if visibilityView.recovery.length > 0}
                    <ul class="stack tight small mt-8">
                      {#each visibilityView.recovery as tip}<li>› {tip}</li>{/each}
                    </ul>
                  {/if}
                </div>
              </div>
            {/if}
          </div>
          <details>
            <summary class="small muted" style="cursor: pointer">Readiness checks ({readiness.checks.length})</summary>
            <div class="stack tight mt-8">
              {#each readiness.checks as check (check.id)}
                <div class="row top" style="gap: 6px">
                  <span class="badge {check.status === 'pass' ? 'ok' : check.status === 'warn' ? 'warn' : check.status === 'fail' ? 'danger' : ''}">{check.status}</span>
                  <div class="grow small"><span class="mono">{check.id}</span> — {check.detail}</div>
                </div>
              {/each}
            </div>
          </details>
        {:else}
          <p class="muted small">Readiness unavailable.</p>
        {/if}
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
        {#if !doctor}
          <p class="muted small">Doctor checks unavailable.</p>
        {:else}
          {#each doctor.checks as check (check.id)}
            <div class="notice {check.status === 'fail' ? 'danger' : check.status === 'warn' ? 'warn' : check.status === 'pass' ? 'ok' : 'info'}">
              {#if check.status === 'fail'}<TriangleAlert size={15} />{:else if check.status === 'pass'}<CheckCircle2 size={15} />{:else}<span class="dot"></span>{/if}
              <div class="grow">
                <div class="row wrap"><strong>{check.title}</strong><span class="badge {check.status === 'pass' ? 'ok' : check.status === 'fail' ? 'danger' : check.status === 'warn' ? 'warn' : 'info'}">{check.status}</span></div>
                <div class="small muted mt-4 wrap-any">{check.detail}</div>
                {#if check.fix && check.status !== 'pass'}
                  <div class="row mt-8"><code class="code-inline wrap-any">{check.fix}</code></div>
                {/if}
              </div>
            </div>
          {/each}
        {/if}
      </div>
    </section>

    <section class="panel">
      <div class="panel-head"><h3>Interfaces</h3><span class="muted small">{interfaces.length}</span></div>
      <div class="table-wrap">
        <table class="data">
          <thead><tr><th>Name</th><th>State</th><th>Addresses</th><th>MTU</th></tr></thead>
          <tbody>
            {#each interfaces as iface (iface.name)}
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
      {#if doctor}
        <div class="panel-body" style="border-top: 1px solid var(--line)">
          <div class="small muted">Capabilities: {doctor.capabilities.is_root ? 'root' : `uid ${doctor.capabilities.uid}`} · CAP_NET_RAW {doctor.capabilities.cap_net_raw ? 'yes' : 'no'} · libpcap {doctor.capabilities.libpcap_present ? 'yes' : 'no'}</div>
        </div>
      {/if}
    </section>
  </div>
{/if}
