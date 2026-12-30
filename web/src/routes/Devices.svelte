<script lang="ts">
  import { onMount } from 'svelte';
  import { Laptop, RefreshCw, RotateCcw, Save, ShieldAlert, UserRound } from '@lucide/svelte';
  import { apiFetch, session } from '../lib/session.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import { router } from '../lib/router.svelte';
  import { formatBytes, formatDateTime, formatNumber, timeAgo } from '../lib/format';

  interface Observation {
    ip: string;
    mac: string | null;
    interface: string;
    zone: string | null;
    evidence: string[];
    first_seen_ms: number;
    last_seen_ms: number;
    last_flow_ms: number | null;
    last_neighbor_ms: number | null;
    neighbor_state: string | null;
    confidence: string;
    confidence_score: number;
    suspended: boolean;
    suspension_reason: string | null;
  }
  interface DevicePolicy {
    id: string;
    action: string;
    armed: boolean;
    created_ms: number;
    updated_ms: number;
    updated_by: string;
  }
  interface DeviceView {
    id: string;
    name: string | null;
    group: string | null;
    zone: string | null;
    interfaces: string[];
    macs: string[];
    ips: string[];
    mac_randomized: boolean;
    observations: Observation[];
    evidence_sources: string[];
    confidence: string;
    confidence_score: number;
    first_seen_ms: number;
    last_seen_ms: number;
    status: string;
    suspended: boolean;
    suspension_reason: string | null;
    active_flows: number;
    active_upload_bytes: number;
    active_download_bytes: number;
    finalized_flows: number;
    upload_bytes: number;
    download_bytes: number;
    upload_packets: number;
    download_packets: number;
    blocked_events: number;
    hostnames: string[];
    policy: DevicePolicy | null;
    policy_preview: {
      supported: boolean;
      gateway_active: boolean;
      armed: boolean;
      effective: boolean;
      suspended: boolean;
      reason: string | null;
      scoped_rule: any;
      notes: string[];
    } | null;
    edited: boolean;
    has_undo: boolean;
    history_link: string;
    traffic_totals_note: string;
  }
  interface DeviceList {
    enabled: boolean;
    generated_ms: number;
    total: number;
    counts: Record<string, number>;
    devices: DeviceView[];
    notes: string[];
    gateway_active: boolean;
    enforcement_supported: boolean;
  }
  interface DeviceDetail {
    device: DeviceView;
    edit_history_depth: number;
    current_edit: any;
    notes: string[];
    gateway_active: boolean;
    enforcement_supported: boolean;
  }

  let listing = $state<DeviceList | null>(null);
  let detail = $state<DeviceDetail | null>(null);
  let loading = $state(true);
  let error = $state<string | null>(null);
  let busy = $state<string | null>(null);
  let filters = $state({ status: '', zone: '', group: '', q: '' });
  let selectedId = $state<string | null>(null);
  let nameInput = $state('');
  let groupInput = $state('');
  let policyAction = $state('');
  let formInitializedFor = $state<string | null>(null);

  const canManage = $derived(session.canManage);
  const selected = $derived(detail?.device ?? listing?.devices.find((d) => d.id === selectedId) ?? null);

  async function loadList(silent = false) {
    if (!silent) loading = true;
    try {
      const params = new URLSearchParams();
      for (const [key, value] of Object.entries(filters)) {
        if (value) params.set(key, value);
      }
      listing = await apiFetch<DeviceList>(`/api/v1/devices?${params.toString()}`);
      error = null;
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to load devices';
    } finally {
      loading = false;
    }
  }

  async function loadDetail(id: string, silent = false) {
    if (!silent) busy = 'detail';
    try {
      detail = await apiFetch<DeviceDetail>(`/api/v1/devices/${encodeURIComponent(id)}`);
      if (formInitializedFor !== id) {
        nameInput = detail.device.name ?? '';
        groupInput = detail.device.group ?? '';
        policyAction = detail.device.policy?.action ?? '';
        formInitializedFor = id;
      }
    } catch (err) {
      if (!silent) toasts.error(err instanceof Error ? err.message : 'Unable to load device');
    } finally {
      if (!silent) busy = null;
    }
  }

  function selectDevice(id: string) {
    selectedId = id;
    formInitializedFor = null;
    router.setQuery({ device: id });
    void loadDetail(id);
  }

  async function refresh(silent = false) {
    await loadList(silent);
    if (selectedId) await loadDetail(selectedId, true);
  }

  async function saveEdit() {
    if (!selectedId || !canManage) {
      toasts.error('Management authentication is required.');
      return;
    }
    busy = 'save';
    try {
      const body: any = {};
      if (nameInput !== (selected?.name ?? '')) body.name = nameInput;
      if (groupInput !== (selected?.group ?? '')) body.group = groupInput;
      if (policyAction && policyAction !== (selected?.policy?.action ?? '')) {
        body.policy = { action: policyAction, armed: false };
      }
      if (!policyAction && selected?.policy) body.clear_policy = true;
      const res = await apiFetch<{ device: DeviceView; edit_history_depth: number }>(
        `/api/v1/devices/${encodeURIComponent(selectedId)}`,
        { method: 'PUT', body: JSON.stringify(body) },
      );
      toasts.ok('Device edit saved; preview updated. Armed policies require a gateway apply+confirm.');
      formInitializedFor = selectedId;
      await loadDetail(selectedId, true);
      await loadList(true);
      if (res.device?.name !== undefined) nameInput = res.device.name ?? '';
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Save failed');
    } finally {
      busy = null;
    }
  }

  async function undoEdit() {
    if (!selectedId || !canManage) return;
    busy = 'undo';
    try {
      await apiFetch(`/api/v1/devices/${encodeURIComponent(selectedId)}/undo`, { method: 'POST', body: '{}' });
      toasts.ok('Previous device edit restored.');
      formInitializedFor = null;
      await loadDetail(selectedId, true);
      await loadList(true);
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Undo failed');
    } finally {
      busy = null;
    }
  }

  async function setArmed(armed: boolean) {
    if (!selectedId || !canManage) return;
    busy = armed ? 'arm' : 'disarm';
    try {
      await apiFetch(`/api/v1/devices/${encodeURIComponent(selectedId)}/policy/arm`, {
        method: 'POST',
        body: JSON.stringify({ armed }),
      });
      toasts.ok(
        armed
          ? 'Device policy armed. Run Gateway preview and apply+confirm to enforce it.'
          : 'Device policy disarmed.',
      );
      await loadDetail(selectedId, true);
      await loadList(true);
    } catch (err) {
      const e = err as any;
      toasts.error(e?.details?.helper_error || e?.message || 'Policy arm action failed');
    } finally {
      busy = null;
    }
  }

  onMount(() => {
    selectedId = router.route.query.device ?? null;
    void loadList().then(() => {
      if (selectedId) void loadDetail(selectedId);
    });
    const timer = window.setInterval(() => void refresh(true), 8000);
    return () => window.clearInterval(timer);
  });
</script>

<div class="page stack">
  <div class="page-header">
    <div>
      <h2>Devices</h2>
      <p>Passively observed inventory anchored on neighbor MAC evidence and flow context — no active scanning.</p>
    </div>
    <div class="page-actions">
      <button class="btn outline" type="button" onclick={() => refresh()} disabled={loading || !!busy}>
        <RefreshCw size={14} /> Refresh
      </button>
    </div>
  </div>

  {#if error}<div class="notice danger">{error}</div>{/if}

  {#if listing && !listing.enabled}
    <div class="notice info">
      Device collection is disabled and opt-in via <code>[devices] enabled = true</code>. Passive capture, flows and the local Linux neighbor table remain untouched while disabled.
    </div>
  {:else}
    <div class="row wrap" style="align-items: end">
      <div class="field" style="max-width: 150px">
        <label for="dev-status">Status</label>
        <select id="dev-status" class="input" bind:value={filters.status}>
          <option value="">all</option><option value="online">online</option><option value="stale">stale</option><option value="unknown">unknown</option><option value="suspended">suspended</option>
        </select>
      </div>
      <div class="field" style="max-width: 140px"><label for="dev-zone">Zone</label><input id="dev-zone" class="input" bind:value={filters.zone} /></div>
      <div class="field" style="max-width: 150px"><label for="dev-group">Group</label><input id="dev-group" class="input" bind:value={filters.group} /></div>
      <div class="field"><label for="dev-q">Search</label><input id="dev-q" class="input" bind:value={filters.q} placeholder="name, IP, MAC, ID" /></div>
      <button class="btn primary" type="button" onclick={() => loadList()} disabled={loading}>Filter</button>
      {#if listing}
        <div class="row wrap">
          <span class="badge ok">online {listing.counts.online ?? 0}</span>
          <span class="badge warn">stale {listing.counts.stale ?? 0}</span>
          <span class="badge plain">unknown {listing.counts.unknown ?? 0}</span>
          <span class="badge danger">suspended {listing.counts.suspended ?? 0}</span>
          <span class="badge {listing.gateway_active ? 'ok' : 'plain'}">gateway {listing.gateway_active ? 'active' : 'not active'}</span>
        </div>
      {/if}
    </div>

    <div class="grid main-side" style="align-items: start">
      <div class="panel">
        <div class="panel-head"><h3>Observed devices</h3><span class="sub">{listing?.total ?? 0} shown</span></div>
        <div class="panel-flush table-wrap">
          <table>
            <thead>
              <tr><th>Device</th><th>Status</th><th>Confidence</th><th>Zone</th><th>Addresses / MACs</th><th>Active</th><th>Finalized traffic</th><th>Policy</th></tr>
            </thead>
            <tbody>
              {#each listing?.devices ?? [] as device (device.id)}
                <tr style={selectedId === device.id ? 'background: var(--accent-soft)' : ''}>
                  <td>
                    <button class="btn ghost small" type="button" onclick={() => selectDevice(device.id)}>
                      <UserRound size={14} /> {device.name || device.id}
                    </button>
                    {#if device.group}<div class="small muted">group: {device.group}</div>{/if}
                    {#if device.edited}<span class="badge plain">edited</span>{/if}
                  </td>
                  <td>
                    <span class="badge {device.status === 'online' ? 'ok' : device.status === 'suspended' ? 'danger' : device.status === 'stale' ? 'warn' : 'plain'}">{device.status}</span>
                    {#if device.mac_randomized}<span class="badge plain">randomized MAC</span>{/if}
                  </td>
                  <td><span class="badge plain">{device.confidence} {device.confidence_score}</span></td>
                  <td>{#if device.zone}{device.zone}{:else}<span class="muted">unassigned</span>{/if}</td>
                  <td class="mono small">
                    <div>{device.ips.join(', ') || '-'}</div>
                    <div class="muted">{device.macs.join(', ') || 'no L2 MAC visible'}</div>
                  </td>
                  <td>{device.active_flows > 0 ? `${device.active_flows} flow(s)` : '-'}</td>
                  <td class="mono small">↑ {formatBytes(device.upload_bytes)} · ↓ {formatBytes(device.download_bytes)}<div class="muted">{device.finalized_flows} flows · {device.blocked_events} blocked</div></td>
                  <td>
                    {#if device.policy}
                      <span class="badge {device.policy.armed ? (device.policy_preview?.effective ? 'ok' : 'warn') : 'plain'}">{device.policy.action}{device.policy.armed ? ' · armed' : ''}</span>
                    {:else}
                      <span class="muted small">none</span>
                    {/if}
                  </td>
                </tr>
              {/each}
              {#if (listing?.devices ?? []).length === 0}
                <tr><td colspan="8" class="muted">No observed devices match the filters.</td></tr>
              {/if}
            </tbody>
          </table>
        </div>
        <div class="panel-body small muted">
          {#each listing?.notes ?? [] as note}<div>{note}</div>{/each}
        </div>
      </div>

      <div class="panel">
        <div class="panel-head"><h3>Device detail</h3></div>
        <div class="panel-body stack">
          {#if !selected}
            <div class="muted small">Select a device to inspect evidence, rename/group it, assign a scoped policy and preview/undo.</div>
          {:else}
            <div>
              <div class="row wrap">
                <strong>{selected.name || selected.id}</strong>
                <span class="badge {selected.status === 'online' ? 'ok' : selected.status === 'suspended' ? 'danger' : selected.status === 'stale' ? 'warn' : 'plain'}">{selected.status}</span>
                <span class="badge plain">{selected.confidence} confidence</span>
              </div>
              <div class="small muted mono">{selected.id}</div>
              {#if selected.suspended}
                <div class="notice danger small"><ShieldAlert size={14} /> <strong>Binding suspended.</strong> {selected.suspension_reason}</div>
              {/if}
              <div class="small muted">first seen {formatDateTime(selected.first_seen_ms)} · last seen {timeAgo(selected.last_seen_ms)}</div>
              <div class="row wrap small">
                {#each selected.evidence_sources as source}<span class="badge plain">{source}</span>{/each}
              </div>
            </div>

            <div class="table-wrap">
              <table>
                <thead><tr><th>Address</th><th>MAC</th><th>Interface</th><th>Neighbor / confidence</th><th>Evidence</th><th>Seen</th></tr></thead>
                <tbody>
                  {#each selected.observations as obs}
                    <tr>
                      <td class="mono small">{obs.ip}</td>
                      <td class="mono small">{obs.mac ?? '-'}</td>
                      <td>{obs.interface}</td>
                      <td class="small">{obs.neighbor_state ?? '-'} · {obs.confidence} {obs.confidence_score}</td>
                      <td class="small muted">{obs.evidence.join(', ')} {#if obs.suspended}<div class="badge danger">suspended: {obs.suspension_reason}</div>{/if}</td>
                      <td class="small muted">{timeAgo(obs.last_seen_ms)}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>

            <div class="grid two">
              <div class="card small">
                <div class="muted">Finalized traffic (counted once per flow)</div>
                <div class="mono">↑ {formatBytes(selected.upload_bytes)} ({formatNumber(selected.upload_packets)} pkts)</div>
                <div class="mono">↓ {formatBytes(selected.download_bytes)} ({formatNumber(selected.download_packets)} pkts)</div>
                <div class="muted">{selected.finalized_flows} flows · {selected.blocked_events} blocked events</div>
                <div class="muted">Active (separate): {selected.active_flows} flows · ↑ {formatBytes(selected.active_upload_bytes)} ↓ {formatBytes(selected.active_download_bytes)}</div>
              </div>
              <div class="card small">
                <div class="muted">Hostnames (Pi-hole / observed hints)</div>
                <div class="mono">{selected.hostnames.join(', ') || '-'}</div>
                <a href={`#/history?device=${encodeURIComponent(selected.id)}`}>Open filtered traffic history →</a>
                <div class="muted">{selected.traffic_totals_note}</div>
              </div>
            </div>

            <div class="stack tight">
              <h3>Rename, grouping and scoped policy</h3>
              {#if !canManage}
                <div class="notice info small">Authenticate with a management token to edit device metadata or policies.</div>
              {/if}
              <div class="row wrap" style="align-items: end">
                <div class="field"><label for="dev-name">Name</label><input id="dev-name" class="input" bind:value={nameInput} disabled={!canManage} placeholder="Friendly name" /></div>
                <div class="field"><label for="dev-grp">Group</label><input id="dev-grp" class="input" bind:value={groupInput} disabled={!canManage} placeholder="media / work / iot" /></div>
                <div class="field" style="max-width: 160px">
                  <label for="dev-policy">Scoped policy</label>
                  <select id="dev-policy" class="input" bind:value={policyAction} disabled={!canManage}>
                    <option value="">none</option>
                    <option value="drop">drop (forward)</option>
                    <option value="reject">reject (forward)</option>
                    <option value="allow">allow (forward)</option>
                  </select>
                </div>
                <button class="btn primary" type="button" onclick={saveEdit} disabled={!canManage || !!busy}>
                  <Save size={14} /> {busy === 'save' ? 'Saving…' : 'Save edit'}
                </button>
                <button class="btn outline" type="button" onclick={undoEdit} disabled={!canManage || !selected.has_undo || !!busy}>
                  <RotateCcw size={14} /> Undo edit
                </button>
              </div>

              {#if selected.policy}
                <div class="notice {selected.suspended ? 'danger' : selected.policy.armed ? 'warn' : 'info'} stack tight">
                  <div>
                    <strong>Policy {selected.policy.id}: {selected.policy.action}</strong>
                    <span class="badge {selected.policy.armed ? 'warn' : 'plain'}">{selected.policy.armed ? 'armed' : 'not armed'}</span>
                    {#if selected.policy_preview?.effective}<span class="badge ok">effective</span>{/if}
                    {#if selected.policy_preview?.supported}<span class="badge ok">supported</span>{:else}<span class="badge plain">preview only</span>{/if}
                  </div>
                  {#if selected.policy_preview?.reason}
                    <div class="small"><ShieldAlert size={13} /> {selected.policy_preview.reason}</div>
                  {/if}
                  {#if selected.policy_preview?.scoped_rule}
                    <div class="small">Scoped rule preview: <code class="mono">{selected.policy_preview.scoped_rule.id}</code> action={selected.policy_preview.scoped_rule.action} zones={JSON.stringify(selected.policy_preview.scoped_rule.src_zones)} sources={JSON.stringify(selected.policy_preview.scoped_rule.src_addresses)}</div>
                  {/if}
                  <div class="row">
                    {#if selected.policy.armed}
                      <button class="btn outline" type="button" onclick={() => setArmed(false)} disabled={!canManage || !!busy}>Disarm policy</button>
                    {:else}
                      <button class="btn primary" type="button" onclick={() => setArmed(true)} disabled={!canManage || !detail?.gateway_active || selected.suspended || !!busy} title={!detail?.gateway_active ? 'Apply and confirm the gateway first' : ''}>
                        {busy === 'arm' ? 'Arming…' : 'Arm policy'}
                      </button>
                    {/if}
                  </div>
                  <div class="small muted">
                    Armed rules are merged into the next Gateway preview/apply transaction and only enforced after that transaction is explicitly confirmed. {#if !detail?.gateway_active}Arming is disabled until the managed gateway is active and confirmed.{/if}
                  </div>
                  {#each selected.policy_preview?.notes ?? [] as note}<div class="small muted">{note}</div>{/each}
                </div>
              {/if}
              {#if detail?.edit_history_depth}
                <div class="small muted">Undo history depth: {detail.edit_history_depth} (persisted across restarts).</div>
              {/if}
            </div>
          {/if}
        </div>
      </div>
    </div>
  {/if}
</div>
