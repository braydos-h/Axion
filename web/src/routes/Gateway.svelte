<script lang="ts">
  import { onMount } from 'svelte';
  import {
    CheckCircle2,
    Copy,
    RefreshCw,
    RotateCcw,
    Save,
    Shield,
    TriangleAlert,
  } from '@lucide/svelte';
  import { apiFetch, session } from '../lib/session.svelte';
  import { status as liveStatus } from '../lib/status.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import { formatDateTime, formatNumber, timeAgo } from '../lib/format';

  interface GatewayStatus {
    configured: {
      enabled: boolean;
      config_revision: number;
      spec: any;
      preview: any;
    };
    helper: {
      available: boolean;
      error: string | null;
      status: any;
      effective_matches_configured: boolean;
      active_revision: number | null;
      effective_spec: any;
      pending: any;
      drift: boolean;
      ready: boolean;
    };
    configured_vs_effective: any;
    startup: any;
    enforcement: any;
    capabilities: any;
    management_preview: any;
    zones: any;
    queue: any;
    blockers: string[];
    warnings: string[];
    helper_documentation: any;
  }
  interface PreviewResponse {
    ok: boolean;
    helper_available: boolean;
    base_revision: number;
    spec: any;
    preview: any;
    diff: string[];
    blockers: string[];
    warnings: string[];
    nft_validated: boolean;
    helper_error?: string | null;
  }
  interface ApplyResponse {
    ok: boolean;
    revision: number;
    base_revision: number;
    expires_at_ms: number;
    confirmation_token: string;
    preview: any;
    diff: string[];
    status: any;
    message?: string;
  }

  let data = $state<GatewayStatus | null>(null);
  let loading = $state(true);
  let error = $state<string | null>(null);
  let busy = $state<string | null>(null);
  let tab = $state<'status' | 'preview' | 'counters' | 'connections'>('status');
  let preview = $state<PreviewResponse | null>(null);
  let previewError = $state<string | null>(null);
  let applyResult = $state<ApplyResponse | null>(null);
  let applyError = $state<string | null>(null);
  let confirmToken = $state('');
  let applyTimeout = $state(120);
  let counters = $state<any>(null);
  let connections = $state<any>(null);
  let connectionFilters = $state({ src: '', dst: '', port: '', protocol: '', state: '', limit: 100 });
  let nowMs = $state(Date.now());

  const canManage = $derived(session.canManage);
  const status = $derived(data?.helper?.status ?? null);
  const pending = $derived(status?.pending ?? null);
  const zones = $derived(data?.zones ?? null);
  const blockers = $derived(data?.blockers ?? []);
  const warnings = $derived(data?.warnings ?? []);
  const activeRevision = $derived(data?.helper?.active_revision ?? 0);
  const pendingRemaining = $derived(pending ? Math.max(0, pending.armed_until_ms - nowMs) : 0);

  async function load(silent = false) {
    if (!silent) loading = true;
    try {
      data = await apiFetch<GatewayStatus>('/api/v1/gateway');
      error = null;
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to load gateway state';
    } finally {
      loading = false;
    }
  }

  async function runPreview() {
    busy = 'preview';
    previewError = null;
    try {
      preview = await apiFetch<PreviewResponse>('/api/v1/gateway/preview', {
        method: 'POST',
        body: JSON.stringify({}),
      });
      if (preview.blockers?.length) {
        toasts.warn(`Preview found ${preview.blockers.length} blocker(s)`);
      } else {
        toasts.ok('Gateway preview compiled and validated');
      }
    } catch (err) {
      const e = err as any;
      previewError = e?.details?.helper_error || e?.message || 'Preview failed';
      toasts.error(previewError ?? 'Preview failed');
    } finally {
      busy = null;
    }
  }

  async function applyGateway() {
    if (!canManage) {
      toasts.error('Management authentication is required to apply gateway changes.');
      return;
    }
    busy = 'apply';
    applyError = null;
    try {
      const result = await apiFetch<ApplyResponse>('/api/v1/gateway/apply', {
        method: 'POST',
        body: JSON.stringify({ base_revision: activeRevision, timeout_seconds: Number(applyTimeout) }),
      });
      applyResult = result;
      confirmToken = result.confirmation_token || '';
      toasts.ok(`Gateway revision ${result.revision} applied; confirmation required before deadline.`);
      await load(true);
    } catch (err) {
      const e = err as any;
      applyError = e?.details?.helper_error || e?.details?.helper_code || e?.message || 'Apply failed';
      toasts.error(applyError ?? 'Apply failed');
      await load(true);
    } finally {
      busy = null;
    }
  }

  async function confirmGateway() {
    if (!applyResult) return;
    if (!confirmToken.trim()) {
      toasts.error('Confirmation token is required.');
      return;
    }
    busy = 'confirm';
    try {
      await apiFetch('/api/v1/gateway/confirm', {
        method: 'POST',
        body: JSON.stringify({ revision: applyResult.revision, token: confirmToken.trim() }),
      });
      toasts.ok(`Gateway revision ${applyResult.revision} confirmed as last-known-good.`);
      applyResult = null;
      confirmToken = '';
      await load(true);
    } catch (err) {
      const e = err as any;
      toasts.error(e?.details?.helper_error || e?.message || 'Confirmation failed');
      await load(true);
    } finally {
      busy = null;
    }
  }

  async function rollback(restore = false) {
    if (!canManage) {
      toasts.error('Management authentication is required.');
      return;
    }
    busy = restore ? 'restore' : 'rollback';
    try {
      const endpoint = restore ? '/api/v1/gateway/restore-last-good' : '/api/v1/gateway/rollback';
      await apiFetch(endpoint, { method: 'POST', body: '{}' });
      toasts.ok(restore ? 'Latest confirmed last-known-good restored.' : 'Gateway rollback completed.');
      applyResult = null;
      confirmToken = '';
      await load(true);
    } catch (err) {
      const e = err as any;
      toasts.error(e?.details?.helper_error || e?.message || 'Rollback failed');
    } finally {
      busy = null;
    }
  }

  async function loadCounters() {
    busy = 'counters';
    try {
      counters = await apiFetch('/api/v1/gateway/counters');
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Unable to load counters');
    } finally {
      busy = null;
    }
  }

  async function loadConnections() {
    busy = 'connections';
    try {
      const params = new URLSearchParams();
      for (const [key, value] of Object.entries(connectionFilters)) {
        if (value !== '' && value !== null && value !== undefined) params.set(key, String(value));
      }
      connections = await apiFetch(`/api/v1/gateway/connections?${params.toString()}`);
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Unable to load connections');
    } finally {
      busy = null;
    }
  }

  async function copyConfirmationToken() {
    try {
      await navigator.clipboard.writeText(confirmToken);
      toasts.ok('Confirmation token copied to clipboard');
    } catch {
      toasts.warn('Clipboard unavailable; select and copy the token manually.');
    }
  }

  onMount(() => {
    void load();
    const tick = window.setInterval(() => (nowMs = Date.now()), 1000);
    const timer = window.setInterval(() => {
      if (!liveStatus.paused && !busy) void load(true);
    }, 5000);
    return () => {
      window.clearInterval(timer);
      window.clearInterval(tick);
    };
  });

  function switchTab(next: 'status' | 'preview' | 'counters' | 'connections') {
    tab = next;
    if (next === 'counters') void loadCounters();
    if (next === 'connections') void loadConnections();
  }
</script>

<div class="page stack">
  <div class="page-header">
    <div>
      <h2>Gateway</h2>
      <p>Opt-in stateful firewall, zones, IPv4 NAT, DPI queue integration and transactional recovery.</p>
    </div>
    <div class="page-actions">
      <button class="btn outline" type="button" onclick={() => load()} disabled={loading || !!busy}>
        <RefreshCw size={14} /> Refresh
      </button>
    </div>
  </div>

  {#if error}
    <div class="notice danger"><strong>Gateway status unavailable.</strong> {error}</div>
  {/if}

  {#if loading && !data}
    <div class="card"><span class="spinner"></span> Loading gateway state.</div>
  {:else if data}
    <div class="grid four" style="display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px">
      <div class="card">
        <div class="muted small">Configured</div>
        <div><span class="badge {data.configured.enabled ? 'accent' : 'warn'}">{data.configured.enabled ? 'enabled' : 'disabled'}</span></div>
        <div class="small muted">config revision {data.configured.config_revision}</div>
      </div>
      <div class="card">
        <div class="muted small">Effective</div>
        <div>
          {#if status?.active}
            <span class="badge ok">active</span>
          {:else}
            <span class="badge warn">inactive</span>
          {/if}
          {#if data.helper.drift}<span class="badge danger">drift</span>{/if}
        </div>
        <div class="small muted">helper revision {activeRevision} · last-good rev {status?.last_good?.revision ?? '-'}</div>
      </div>
      <div class="card">
        <div class="muted small">Pending confirmation</div>
        {#if pending}
          <div><span class="badge warn">rev {pending.revision}</span> <span class="badge plain">{Math.ceil(pendingRemaining / 1000)}s left</span></div>
          <div class="small muted">watchdog {pending.watchdog_alive ? 'armed' : 'not detected'} · expires {formatDateTime(pending.armed_until_ms)}</div>
        {:else}
          <div class="small muted">none</div>
        {/if}
      </div>
      <div class="card">
        <div class="muted small">Privileged helper</div>
        <div><span class="badge {data.helper.available ? (data.helper.ready ? 'ok' : 'warn') : 'danger'}">{data.helper.available ? (data.helper.ready ? 'ready' : 'not ready') : 'unavailable'}</span></div>
        {#if data.helper.error}<div class="small muted">{data.helper.error}</div>{/if}
      </div>
    </div>

    {#if !data.configured.enabled}
      <div class="notice info">
        Gateway mode is disabled (opt-in). Configure <code>[gateway] enabled = true</code>, zones, interface bindings, policies and NAT in the configuration, then preview and apply here.
      </div>
    {/if}
    {#if pending}
      <div class="notice warn">
        <strong>Unconfirmed gateway revision {pending.revision}.</strong> Confirm from a fresh management connection before {formatDateTime(pending.armed_until_ms)} or the detached watchdog restores the snapshot. {Math.ceil(pendingRemaining / 1000)} seconds remaining.
      </div>
    {/if}
    {#if data.helper.drift}
      <div class="notice danger"><strong>Drift detected.</strong> {status?.drill_reason || 'Owned table was externally modified.'} Apply is refused until last-known-good is restored or drift is resolved.</div>
    {/if}
    {#if data.configured.enabled && !data.helper.effective_matches_configured && status?.active}
      <div class="notice warn">Configured gateway settings differ from the confirmed effective revision. Preview and apply+confirm to activate the configured change.</div>
    {/if}

    <div class="tabs" role="tablist" aria-label="Gateway sections">
      <button type="button" class={tab === 'status' ? 'active' : ''} onclick={() => switchTab('status')}>Status &amp; zones</button>
      <button type="button" class={tab === 'preview' ? 'active' : ''} onclick={() => switchTab('preview')}>Preview, apply &amp; recovery</button>
      <button type="button" class={tab === 'counters' ? 'active' : ''} onclick={() => switchTab('counters')}>Rule counters</button>
      <button type="button" class={tab === 'connections' ? 'active' : ''} onclick={() => switchTab('connections')}>Live connections</button>
    </div>

    {#if tab === 'status'}
      <div class="grid two">
        <div class="panel">
          <div class="panel-head"><h3>Interfaces and zones</h3><span class="sub">Observed Linux link state and explicit bindings</span></div>
          <div class="panel-flush table-wrap">
            <table>
              <thead><tr><th>Interface</th><th>Zone</th><th>State</th><th>Addresses</th><th>Binding</th></tr></thead>
              <tbody>
                {#each zones?.interfaces ?? [] as iface}
                  <tr>
                    <td class="mono">{iface.name}{#if iface.wireguard} <span class="badge plain">wireguard</span>{/if}</td>
                    <td>{iface.zone}</td>
                    <td><span class="badge {iface.bound ? (iface.link_state === 'up' ? 'ok' : 'warn') : 'danger'}">{iface.link_state}</span></td>
                    <td class="mono small">{(iface.addresses ?? []).join(', ') || '-'}</td>
                    <td class="small">{iface.bound ? 'resolved' : iface.reason}</td>
                  </tr>
                {/each}
                {#each zones?.unassigned_interfaces ?? [] as iface}
                  <tr>
                    <td class="mono">{iface.name}</td>
                    <td class="muted">unassigned</td>
                    <td><span class="badge plain">{iface.operstate}</span></td>
                    <td class="mono small">{(iface.addresses ?? []).join(', ') || '-'}</td>
                    <td class="small muted">no zone privileges (denied by default)</td>
                  </tr>
                {/each}
                {#if (zones?.interfaces ?? []).length === 0 && (zones?.unassigned_interfaces ?? []).length === 0}
                  <tr><td colspan="5" class="muted">No gateway interface bindings configured.</td></tr>
                {/if}
              </tbody>
            </table>
          </div>
        </div>

        <div class="panel">
          <div class="panel-head"><h3>Forwarding readiness</h3></div>
          <div class="panel-body stack tight">
            <div class="row between">
              <span>IPv4 forwarding configured</span><span>{zones?.forwarding?.configured_ipv4 ? 'yes' : 'no'}</span>
            </div>
            <div class="row between">
              <span>Live net.ipv4.ip_forward</span><span class="mono">{zones?.forwarding?.live_ipv4_forward ? '1' : '0'}</span>
            </div>
            <div class="row between">
              <span>IPv6 forwarding configured</span><span>{zones?.forwarding?.configured_ipv6 ? 'yes' : 'no'}</span>
            </div>
            <div class="row between">
              <span>Live net.ipv6.conf.all.forwarding</span><span class="mono">{zones?.forwarding?.live_ipv6_forward ? '1' : '0'}</span>
            </div>
            <div class="row between">
              <span>Managed forwarding opt-in</span><span>{zones?.forwarding?.managed ? 'yes' : 'no'}</span>
            </div>
            <div class="small muted">{(zones?.forwarding?.reasons ?? []).join(' ') || 'No forwarding readiness issues.'}</div>
            {#if zones?.overlapping_networks?.length}
              <div class="notice danger">{(zones.overlapping_networks as string[]).join('; ')}</div>
            {/if}
          </div>
        </div>

        <div class="panel">
          <div class="panel-head"><h3>Management access preview</h3></div>
          <div class="panel-body stack tight">
            <div><span class="badge {data.management_preview?.preserved ? 'ok' : 'danger'}">{data.management_preview?.preserved ? 'management preserved' : 'review required'}</span></div>
            <div class="small">{data.management_preview?.effect}</div>
            <ul class="small muted">
              {#each data.management_preview?.rules ?? [] as rule}<li>{rule}</li>{/each}
            </ul>
          </div>
        </div>

        <div class="panel">
          <div class="panel-head"><h3>DPI queue integration</h3></div>
          <div class="panel-body stack tight">
            {#if data.queue}
              <div class="small">{data.queue.note}</div>
              <div class="row wrap">
                {#each data.queue.chains ?? [] as chain}<span class="badge plain">{chain}</span>{/each}
              </div>
              <div class="small muted">Filtering runs at priority 0 before the DPI queue chains at priority 10; DNAT is priority -100 and SNAT priority 100. An accept in an earlier base chain cannot be overridden by a later DPI allow.</div>
            {:else}
              <div class="small muted">Gateway DPI queueing is disabled; the existing standalone DPI/NFQUEUE path remains independent.</div>
            {/if}
            {#if data.enforcement?.running}
              <div class="small">NFQUEUE workers: {data.enforcement.queue_count} queue(s) {data.enforcement.queue_num}–{data.enforcement.queue_end}</div>
            {/if}
          </div>
        </div>
      </div>

      {#if blockers.length}
        <div class="notice danger">
          <strong>Blockers (apply refused):</strong>
          <ul>{#each blockers as item}<li>{item}</li>{/each}</ul>
        </div>
      {/if}
      {#if warnings.length}
        <div class="notice warn">
          <strong>Warnings</strong>
          <ul>{#each warnings as item}<li>{item}</li>{/each}</ul>
        </div>
      {/if}
      {#if data.startup}
        <div class="notice info small">Startup recovery: {data.startup.message} {#if data.startup.recovered_pending}<span class="badge warn">pending rolled back</span>{/if}{#if data.startup.reapplied_last_good}<span class="badge ok">last-known-good reapplied</span>{/if}</div>
      {/if}
    {/if}

    {#if tab === 'preview'}
      <div class="panel">
        <div class="panel-head">
          <h3>Preview and diff</h3>
          <div class="row">
            <button class="btn outline" type="button" onclick={runPreview} disabled={!!busy}>
              <RefreshCw size={14} /> {busy === 'preview' ? 'Compiling…' : 'Preview configured gateway'}
            </button>
          </div>
        </div>
        <div class="panel-body stack">
          {#if previewError}
            <div class="notice danger">{previewError}</div>
          {/if}
          {#if preview}
            <div class="row wrap">
              <span class="badge {preview.blockers?.length ? 'danger' : 'ok'}">{preview.blockers?.length ?? 0} blocker(s)</span>
              <span class="badge {preview.nft_validated ? 'ok' : 'warn'}">{preview.nft_validated ? 'nft -c validated' : 'validation requires helper'}</span>
              <span class="badge plain">base revision {preview.base_revision}</span>
              {#if preview.helper_error}<span class="badge warn">{preview.helper_error}</span>{/if}
            </div>
            {#if preview.diff?.length}
              <div>
                <div class="section-title">Diff vs effective</div>
                <ul>{#each preview.diff as line}<li class="small">{line}</li>{/each}</ul>
              </div>
            {/if}
            {#if preview.warnings?.length}
              <div class="notice warn small">
                {#each preview.warnings as warning}<div>{warning}</div>{/each}
              </div>
            {/if}
            {#if preview.blockers?.length}
              <div class="notice danger">
                <strong>Blockers</strong>
                <ul>{#each preview.blockers as item}<li>{item}</li>{/each}</ul>
              </div>
            {/if}
            {#if preview.preview?.management}
              <div class="small"><strong>Management:</strong> {preview.preview.management.effect}</div>
            {/if}
            <details>
              <summary class="small muted">Compiled nftables script (validated typed compiler output)</summary>
              <pre class="mono small" style="white-space: pre-wrap; overflow: auto; max-height: 360px">{preview.preview?.nft_script ?? ''}</pre>
            </details>
          {/if}
        </div>
      </div>

      <div class="panel">
        <div class="panel-head"><h3>Apply transaction</h3><span class="sub">Arms the independent rollback watchdog before changing rules</span></div>
        <div class="panel-body stack">
          {#if !canManage}
            <div class="notice info">Authenticate with a management token to apply, confirm, roll back or restore.</div>
          {/if}
          <div class="row wrap" style="align-items: end">
            <div class="field" style="max-width: 180px">
              <label for="gw-timeout">Confirmation window (seconds)</label>
              <input id="gw-timeout" class="input" type="number" min="10" max="900" bind:value={applyTimeout} />
            </div>
            <button class="btn primary" type="button" onclick={applyGateway} disabled={!canManage || !!busy || blockers.length > 0 || !data.configured.enabled}>
              <Shield size={14} /> {busy === 'apply' ? 'Applying…' : `Apply revision (base ${activeRevision})`}
            </button>
            <button class="btn outline" type="button" onclick={() => rollback(false)} disabled={!canManage || !!busy}>
              <RotateCcw size={14} /> Manual rollback
            </button>
            <button class="btn outline" type="button" onclick={() => rollback(true)} disabled={!canManage || !!busy}>
              <Save size={14} /> Restore last-known-good
            </button>
          </div>
          {#if applyError}
            <div class="notice danger"><strong>Apply rejected.</strong> {applyError}</div>
          {/if}
          {#if applyResult}
            <div class="notice warn stack tight">
              <div><strong>Revision {applyResult.revision} applied and waiting for explicit confirmation.</strong> Expires {formatDateTime(applyResult.expires_at_ms)} ({Math.max(0, Math.ceil((applyResult.expires_at_ms - nowMs) / 1000))}s).</div>
              <div class="small">The helper verifies a fresh management connection before accepting confirmation. A surviving existing connection or HTTP health check alone is not used as proof.</div>
              <div class="row">
                <div class="field" style="flex: 1; min-width: 260px">
                  <label for="gw-confirm-token">Single-use confirmation token (revision {applyResult.revision})</label>
                  <input id="gw-confirm-token" class="input mono" bind:value={confirmToken} autocomplete="off" spellcheck="false" />
                </div>
                <button class="btn outline" type="button" onclick={copyConfirmationToken} title="Copy token"><Copy size={14} /></button>
                <button class="btn primary" type="button" onclick={confirmGateway} disabled={!!busy || !confirmToken.trim()}>
                  <CheckCircle2 size={14} /> {busy === 'confirm' ? 'Checking connection…' : 'Confirm revision'}
                </button>
              </div>
              {#if pending && !pending.watchdog_alive}
                <div class="small"><TriangleAlert size={13} /> Watchdog process not detected; rollback/restore commands remain available.</div>
              {/if}
            </div>
          {/if}
          <div class="small muted">Emergency local recovery (works without the API/daemon): <code>sudo axion gateway-helper --emergency-recover</code>. Restore last-known-good locally: <code>sudo axion gateway-helper --restore-last-good</code>. Confirmation tokens are not written to logs or persisted in plaintext.</div>
        </div>
      </div>
    {/if}

    {#if tab === 'counters'}
      <div class="panel">
        <div class="panel-head">
          <h3>Rule hit counters</h3>
          <button class="btn outline" type="button" onclick={loadCounters} disabled={busy === 'counters'}><RefreshCw size={14} /> Refresh</button>
        </div>
        <div class="panel-body stack">
          {#if !counters}
            <div class="muted small">Loading counters…</div>
          {:else if !counters.available}
            <div class="notice warn">Counters unavailable: {counters.error || 'gateway helper unavailable'}</div>
          {:else}
            <div class="row wrap small">
              <span class="badge plain">total packets {formatNumber(counters.total_packets)}</span>
              <span class="badge plain">total bytes {formatNumber(counters.total_bytes)}</span>
              {#if counters.warning}<span class="badge warn">{counters.warning}</span>{/if}
            </div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Rule</th><th>Chain</th><th>Action</th><th>Hits</th><th>Bytes</th><th>Summary</th></tr></thead>
                <tbody>
                  {#each counters.counters ?? [] as row}
                    <tr>
                      <td class="mono small">{row.id}</td>
                      <td>{row.chain ?? '-'}</td>
                      <td>{row.action ?? '-'}</td>
                      <td class="mono">{formatNumber(row.packets)}</td>
                      <td class="mono">{formatNumber(row.bytes)}</td>
                      <td class="small muted">{row.summary ?? ''}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/if}
        </div>
      </div>
    {/if}

    {#if tab === 'connections'}
      <div class="panel">
        <div class="panel-head"><h3>Live connection table</h3><span class="sub">Read-only conntrack view (never flushed)</span></div>
        <div class="panel-body stack">
          <div class="row wrap" style="align-items: end">
            <div class="field"><label for="conn-src">Source</label><input id="conn-src" class="input" bind:value={connectionFilters.src} placeholder="IP contains" /></div>
            <div class="field"><label for="conn-dst">Destination</label><input id="conn-dst" class="input" bind:value={connectionFilters.dst} placeholder="IP contains" /></div>
            <div class="field" style="max-width: 110px"><label for="conn-port">Port</label><input id="conn-port" class="input" type="number" bind:value={connectionFilters.port} /></div>
            <div class="field" style="max-width: 130px"><label for="conn-proto">Protocol</label><input id="conn-proto" class="input" bind:value={connectionFilters.protocol} placeholder="tcp/udp" /></div>
            <div class="field" style="max-width: 160px"><label for="conn-state">State</label><input id="conn-state" class="input" bind:value={connectionFilters.state} placeholder="ESTABLISHED" /></div>
            <div class="field" style="max-width: 110px"><label for="conn-limit">Limit</label><input id="conn-limit" class="input" type="number" min="1" max="2000" bind:value={connectionFilters.limit} /></div>
            <button class="btn outline" type="button" onclick={loadConnections} disabled={busy === 'connections'}><RefreshCw size={14} /> Load</button>
          </div>
          {#if !connections}
            <div class="muted small">Loading connections…</div>
          {:else if !connections.available}
            <div class="notice warn">Conntrack unavailable: {connections.error || 'unknown error'}</div>
          {:else}
            <div class="small muted">{connections.returned} shown of {connections.total_tracked} tracked entries. {connections.note}</div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Proto</th><th>State</th><th>Source</th><th>Destination</th><th>Timeout</th><th>Packets/Bytes</th></tr></thead>
                <tbody>
                  {#each connections.connections ?? [] as row}
                    <tr>
                      <td>{row.protocol}</td>
                      <td><span class="badge plain">{row.state}</span></td>
                      <td class="mono small">{row.src}{row.src_port ? `:${row.src_port}` : ''}</td>
                      <td class="mono small">{row.dst}{row.dst_port ? `:${row.dst_port}` : ''}</td>
                      <td class="mono small">{row.timeout_seconds ?? '-'}s</td>
                      <td class="mono small">{row.packets ?? '-'} / {formatNumber(row.bytes)}</td>
                    </tr>
                  {/each}
                  {#if (connections.connections ?? []).length === 0}
                    <tr><td colspan="6" class="muted">No matching connections.</td></tr>
                  {/if}
                </tbody>
              </table>
            </div>
          {/if}
        </div>
      </div>
    {/if}
  {/if}
</div>
