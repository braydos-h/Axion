<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import {
    Activity,
    CheckCircle2,
    Download,
    FileText,
    MemoryStick,
    RefreshCw,
    Shield,
    TriangleAlert,
  } from '@lucide/svelte';
  import { apiFetch } from '../lib/session.svelte';
  import { status } from '../lib/status.svelte';
  import { router } from '../lib/router.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import type { CaptureState, DoctorCheck, HostCapabilities, Readiness } from '../lib/types';
  import { formatBytes, formatDateTime, formatNumber, formatTime } from '../lib/format';
  import { isDegradedVisibility, readinessStateMeta } from '../lib/readiness';
  import { buildVpsProfile } from '../lib/vps';

  interface ConfigLimits {
    general?: {
      max_flows?: number;
      max_reassembly_bytes?: number;
      event_capacity?: number;
      max_fragment_bytes?: number;
      max_fragment_sets?: number;
    };
    capture?: { queue_capacity?: number };
    telemetry?: { history_seconds?: number };
  }
  interface LogEntry {
    ts_ms: number;
    level: string;
    target: string;
    message: string;
    fields: string[];
  }
  interface AuditEntry {
    id: number;
    ts_ms: number;
    actor: string;
    action: string;
    target: string;
    summary: string;
    result: string;
    remote: string | null;
  }
  interface About {
    name: string;
    version: string;
    commit: string;
    target: string;
    license: string;
    repository: string;
    releases: string;
    debug: boolean;
    mode: string;
  }
  interface DoctorPayload {
    checks: DoctorCheck[];
    interfaces: Array<{ name: string; operstate: string; ipv4: string[]; ipv6: string[] }>;
    capabilities: HostCapabilities;
    capture: CaptureState;
  }

  const tabs = [
    { id: 'diagnostics', label: 'About & diagnostics' },
    { id: 'logs', label: 'Logs' },
    { id: 'audit', label: 'Audit trail' },
  ] as const;
  type TabId = (typeof tabs)[number]['id'];

  const tab = $derived(tabs.find((item) => item.id === router.route.query.tab)?.id ?? 'diagnostics');
  let configLimits = $state<ConfigLimits | null>(null);
  let logs = $state<LogEntry[]>([]);
  let logLevel = $state('');
  let logsLoading = $state(false);
  let audit = $state<AuditEntry[]>([]);
  let auditAction = $state('');
  let auditLoading = $state(false);
  let about = $state<About | null>(null);
  let readiness = $state<Readiness | null>(null);
  let readinessError = $state<string | null>(null);
  let doctor = $state<DoctorPayload | null>(null);
  let doctorError = $state<string | null>(null);

  async function loadConfigLimits() {
    try {
      const data = await apiFetch<{ config: ConfigLimits }>('/api/v1/config');
      configLimits = data.config;
    } catch {
      configLimits = null;
    }
  }

  async function loadLogs() {
    logsLoading = true;
    try {
      const params = new URLSearchParams({ limit: '400' });
      if (logLevel) params.set('level', logLevel);
      const data = await apiFetch<{ entries: LogEntry[] }>(`/api/v1/system/logs?${params.toString()}`);
      logs = data.entries;
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Unable to load logs');
    } finally {
      logsLoading = false;
    }
  }

  async function loadAudit() {
    auditLoading = true;
    try {
      const params = new URLSearchParams({ limit: '300' });
      if (auditAction.trim()) params.set('action', auditAction.trim());
      const data = await apiFetch<{ entries: AuditEntry[] }>(`/api/v1/system/audit?${params.toString()}`);
      audit = data.entries;
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Unable to load audit trail');
    } finally {
      auditLoading = false;
    }
  }

  async function loadAbout() {
    try {
      about = await apiFetch<About>('/api/v1/system/about');
    } catch {
      about = null;
    }
  }

  async function loadReadiness() {
    try {
      readiness = await apiFetch<Readiness>('/api/v1/readiness');
      readinessError = null;
    } catch (err) {
      readinessError = err instanceof Error ? err.message : 'Unable to load readiness';
    }
  }

  async function loadDoctor() {
    try {
      doctor = await apiFetch<DoctorPayload>('/api/v1/system/doctor');
      doctorError = null;
    } catch (err) {
      doctor = null;
      doctorError = err instanceof Error ? err.message : 'Unable to load doctor checks';
    }
  }

  function switchTab(next: TabId) {
    router.setQuery({ tab: next === 'diagnostics' ? undefined : next });
  }

  function loadTab(activeTab: TabId) {
    if (activeTab === 'logs') void loadLogs();
    if (activeTab === 'audit') void loadAudit();
    if (activeTab === 'diagnostics') {
      void loadAbout();
      void loadConfigLimits();
    }
  }

  function refresh() {
    loadTab(tab);
    void loadReadiness();
    void loadDoctor();
    void status.refresh();
  }

  function onTabKey(event: KeyboardEvent, index: number) {
    let nextIndex: number | null = null;
    if (event.key === 'ArrowRight' || event.key === 'ArrowDown') nextIndex = (index + 1) % tabs.length;
    else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') nextIndex = (index - 1 + tabs.length) % tabs.length;
    else if (event.key === 'Home') nextIndex = 0;
    else if (event.key === 'End') nextIndex = tabs.length - 1;
    if (nextIndex === null) return;
    event.preventDefault();
    const next = tabs[nextIndex].id;
    switchTab(next);
    document.getElementById(`system-tab-${next}`)?.focus();
  }

  onMount(() => {
    void loadReadiness();
    void loadDoctor();
    void status.refresh();
  });

  $effect(() => {
    const activeTab = tab;
    untrack(() => loadTab(activeTab));
  });

  async function downloadDiagnostics() {
    try {
      const response = await fetch('/api/v1/system/diagnostics', { credentials: 'same-origin', cache: 'no-store' });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `axion-diagnostics-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.json`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(url), 30_000);
      toasts.ok('Redacted diagnostics bundle downloaded');
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Diagnostics download failed');
    }
  }

  const backendProfile = $derived(readiness?.small_vps_profile ?? null);
  const levelClass = (level: string) => level === 'ERROR' ? 'danger' : level === 'WARN' ? 'warn' : level === 'INFO' ? 'info' : '';

  const liveMetrics = $derived(status.data?.metrics ?? null);
  const configGeneral = $derived(configLimits?.general ?? null);
  const configCapture = $derived(configLimits?.capture ?? null);
  const configTelemetry = $derived(configLimits?.telemetry ?? null);
  const readinessMeta = $derived(readiness ? readinessStateMeta(readiness.state) : null);
  const captureStatus = $derived(doctor?.capture ?? readiness?.capture ?? status.data?.capture ?? null);
  const doctorFailures = $derived((doctor?.checks ?? []).filter((check) => check.status === 'fail').length);
  const doctorWarnings = $derived((doctor?.checks ?? []).filter((check) => check.status === 'warn').length);
  const degraded = $derived(
    isDegradedVisibility(readiness) ||
      (liveMetrics
        ? (liveMetrics.capture_drops ?? 0) +
            (liveMetrics.budget_exhaustions ?? 0) +
            (liveMetrics.parser_truncations ?? 0) +
            (liveMetrics.reassembly_truncations ?? 0) >
          0
        : false),
  );
  const vpsProfile = $derived.by(() =>
    buildVpsProfile({
      memoryBytes: liveMetrics?.memory_bytes ?? null,
      activeFlows: status.data?.active_flows ?? liveMetrics?.active_flows ?? null,
      maxFlows: typeof configGeneral?.max_flows === 'number' ? configGeneral.max_flows : null,
      maxReassemblyBytes:
        typeof configGeneral?.max_reassembly_bytes === 'number'
          ? configGeneral.max_reassembly_bytes
          : null,
      queueCapacity:
        typeof configCapture?.queue_capacity === 'number' ? configCapture.queue_capacity : null,
      eventCapacity:
        typeof configGeneral?.event_capacity === 'number' ? configGeneral.event_capacity : null,
      maxFragmentBytes:
        typeof configGeneral?.max_fragment_bytes === 'number'
          ? configGeneral.max_fragment_bytes
          : null,
      maxFragmentSets:
        typeof configGeneral?.max_fragment_sets === 'number' ? configGeneral.max_fragment_sets : null,
      historySeconds:
        typeof configTelemetry?.history_seconds === 'number' ? configTelemetry.history_seconds : null,
      captureDrops: readiness?.capture_drops ?? liveMetrics?.capture_drops ?? 0,
      budgetExhaustions: readiness?.budget_exhaustions ?? liveMetrics?.budget_exhaustions ?? 0,
      parserTruncations: readiness?.parser_truncations ?? liveMetrics?.parser_truncations ?? 0,
      reassemblyTruncations:
        readiness?.reassembly_truncations ?? liveMetrics?.reassembly_truncations ?? 0,
      flowExpirations: readiness?.flow_expirations ?? liveMetrics?.flow_expirations ?? 0,
      ambiguities: readiness?.ambiguities ?? liveMetrics?.ambiguities ?? 0,
      flowReuses: liveMetrics?.flow_reuses ?? 0,
      state: readiness?.state ?? null,
    }),
  );
</script>

<div class="page-header">
  <div>
    <h2>System</h2>
    <p>Review sensor diagnostics, system logs, and the audit trail.</p>
  </div>
  <div class="page-actions">
    <button class="btn" onclick={refresh}>
      <RefreshCw size={14} /> Refresh
    </button>
  </div>
</div>

{#if degraded}
  <div class="notice warn" style="margin-bottom: 14px" role="status">
    <TriangleAlert size={15} />
    <div class="grow">
      <strong>Degraded visibility.</strong>
      {vpsProfile.degradedReasons.length > 0 ? vpsProfile.degradedReasons.join(' · ') : 'Dropped or truncated samples reduce visibility.'}
      Classifications and rules can miss traffic. Review the small-VPS profile in <a href="#/system?tab=diagnostics">About &amp; diagnostics</a> and the data path in <a href="#/capture">Capture</a>.
    </div>
  </div>
{/if}

<div class="tabs" role="tablist" aria-label="System sections">
  {#each tabs as item, index (item.id)}
    <button
      id={`system-tab-${item.id}`}
      role="tab"
      aria-selected={tab === item.id}
      aria-controls={`system-panel-${item.id}`}
      tabindex={tab === item.id ? 0 : -1}
      class={tab === item.id ? 'active' : ''}
      onclick={() => switchTab(item.id)}
      onkeydown={(event) => onTabKey(event, index)}
    >{item.label}</button>
  {/each}
</div>

<div role="tabpanel" id={`system-panel-${tab}`} aria-labelledby={`system-tab-${tab}`} tabindex="0">
{#if tab === 'logs'}
  <section class="panel mt-16">
    <div class="panel-head">
      <div><h3>In-process log ring</h3><div class="sub">Recent structured logs captured from this Axion process; secrets are redacted before storage.</div></div>
      <div class="row">
        <select class="select small" bind:value={logLevel} onchange={() => void loadLogs()} aria-label="Minimum log level">
          <option value="">All levels</option>
          <option value="ERROR">Error and above</option>
          <option value="WARN">Warn and above</option>
          <option value="INFO">Info and above</option>
          <option value="DEBUG">Debug and above</option>
        </select>
        <button class="btn small" onclick={() => void loadLogs()}><RefreshCw size={13} /> Refresh</button>
      </div>
    </div>
    <div class="table-wrap">
      <table class="data">
        <thead><tr><th>Time</th><th>Level</th><th>Target</th><th>Message</th></tr></thead>
        <tbody>
          {#if logsLoading && logs.length === 0}
            <tr><td colspan="4" class="empty-row"><span class="spinner"></span></td></tr>
          {:else if logs.length === 0}
            <tr><td colspan="4" class="empty-row">No log entries match this filter.</td></tr>
          {:else}
            {#each logs as entry, index (`${entry.ts_ms}-${index}`)}
              <tr>
                <td class="mono muted small nowrap">{formatTime(entry.ts_ms)}</td>
                <td><span class="badge {levelClass(entry.level)}">{entry.level}</span></td>
                <td class="mono small muted">{entry.target}</td>
                <td class="small wrap-any">{entry.message}{#if entry.fields.length}<div class="faint mono" style="font-size: 11px">{entry.fields.join(' ')}</div>{/if}</td>
              </tr>
            {/each}
          {/if}
        </tbody>
      </table>
    </div>
  </section>
{:else if tab === 'audit'}
  <section class="panel mt-16">
    <div class="panel-head">
      <div><h3>Audit trail</h3><div class="sub">Management mutations with actor, target and result. Persisted to the state directory when available.</div></div>
      <div class="row">
        <input class="input small" style="width: 190px" placeholder="Filter action (e.g. config.apply)" aria-label="Filter audit action" bind:value={auditAction} onkeydown={(event) => { if (event.key === 'Enter') void loadAudit(); }} />
        <button class="btn small" onclick={() => void loadAudit()}><RefreshCw size={13} /> Load</button>
      </div>
    </div>
    <div class="table-wrap">
      <table class="data">
        <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Summary</th><th>Result</th></tr></thead>
        <tbody>
          {#if auditLoading && audit.length === 0}
            <tr><td colspan="6" class="empty-row"><span class="spinner"></span></td></tr>
          {:else if audit.length === 0}
            <tr><td colspan="6" class="empty-row">No audit records match.</td></tr>
          {:else}
            {#each audit as entry (entry.id)}
              <tr>
                <td class="mono muted small nowrap">{formatDateTime(entry.ts_ms)}</td>
                <td class="mono small">{entry.actor}{#if entry.remote}<div class="faint">{entry.remote}</div>{/if}</td>
                <td class="mono small">{entry.action}</td>
                <td class="mono small">{entry.target}</td>
                <td class="small wrap-any">{entry.summary}</td>
                <td><span class="badge {entry.result === 'ok' ? 'ok' : 'danger'}">{entry.result}</span></td>
              </tr>
            {/each}
          {/if}
        </tbody>
      </table>
    </div>
  </section>
{:else if tab === 'diagnostics'}
  <section class="panel mt-16" aria-labelledby="vps-profile-title">
    <div class="panel-head wrap-head">
      <div>
        <h3 id="vps-profile-title">Small-VPS profile &amp; memory pressure</h3>
        <div class="sub">Derived from host memory (<span class="mono">/proc/meminfo</span>) and live runtime metrics: recommended limits from available memory, RSS, flow table use, bounded buffer budgets, drops, expirations and saturation counters.</div>
      </div>
      <div class="row wrap">
        {#if readinessMeta}<span class="badge {readinessMeta.tone}">{readinessMeta.label}</span>{/if}
        <span class="badge {vpsProfile.memoryTone === 'danger' ? 'danger' : vpsProfile.memoryTone === 'warn' ? 'warn' : 'ok'}">{vpsProfile.memoryLabel}</span>
        <button class="btn small ghost" type="button" onclick={() => { void loadReadiness(); void status.refresh(); }}><RefreshCw size={13} /> Refresh</button>
      </div>
    </div>
    <div class="panel-body stack">
      {#if readinessError}
        <div class="notice warn small"><TriangleAlert size={14} /><span>Readiness unavailable: {readinessError}</span></div>
      {/if}
      {#if vpsProfile.degradedVisibility || degraded}
        <div class="notice {vpsProfile.severity === 'danger' ? 'danger' : 'warn'}" role="status">
          <TriangleAlert size={15} />
          <div class="grow">
            <strong>Degraded visibility warning.</strong>
            {#if vpsProfile.degradedReasons.length > 0}
              {vpsProfile.degradedReasons.join(' · ')}.
            {:else}
              Readiness reports degraded visibility.
            {/if}
            Saturation or dropped samples mean some traffic was not inspected; reduce load, narrow the capture scope, or raise bounded limits deliberately.
          </div>
        </div>
      {/if}
      <div class="grid three">
        <div class="card">
          <div class="kpi-label"><MemoryStick size={13} /> Current RSS</div>
          <div class="kpi-value" style="font-size: 20px">{formatBytes(liveMetrics?.memory_bytes)}</div>
          <div class="kpi-sub">
            {vpsProfile.memoryLabel} · {formatNumber(status.data?.active_flows ?? liveMetrics?.active_flows)} active flow(s)
            {#if backendProfile}
              · host {formatBytes(backendProfile.memory_available_bytes)} available / {formatBytes(backendProfile.memory_total_bytes)} total
            {/if}
          </div>
        </div>
        <div class="card">
          <div class="kpi-label"><Activity size={13} /> Flow table use</div>
          <div class="kpi-value" style="font-size: 20px">
            {vpsProfile.flowUtilization !== null ? `${(vpsProfile.flowUtilization * 100).toFixed(1)}%` : '—'}
          </div>
          <div class="kpi-sub">
            {formatNumber(status.data?.active_flows ?? liveMetrics?.active_flows)} of {configGeneral?.max_flows !== undefined ? formatNumber(configGeneral.max_flows) : '—'} configured max_flows
          </div>
        </div>
        <div class="card">
          <div class="kpi-label">Derived reassembly budget</div>
          <div class="kpi-value" style="font-size: 20px">{formatBytes(vpsProfile.reassemblyBudgetUpperBoundBytes)}</div>
          <div class="kpi-sub">worst-case upper bound (max_flows × max_reassembly_bytes × 2 directions)</div>
        </div>
      </div>
      <div class="grid two">
        <div class="card">
          <div class="kpi-label">Drops, budget &amp; expiration counters</div>
          <dl class="kv mt-8">
            <dt>Capture / fragment drops</dt><dd class="mono">{readiness?.capture_drops ?? liveMetrics?.capture_drops ?? 0} / {readiness?.fragment_drops ?? liveMetrics?.fragment_drops ?? 0}</dd>
            <dt>Budget exhaustions</dt><dd class="mono">{readiness?.budget_exhaustions ?? liveMetrics?.budget_exhaustions ?? 0}</dd>
            <dt>Parser / reassembly truncations</dt><dd class="mono">{readiness?.parser_truncations ?? liveMetrics?.parser_truncations ?? 0} / {readiness?.reassembly_truncations ?? liveMetrics?.reassembly_truncations ?? 0}</dd>
            <dt>Flow expirations / ambiguities</dt><dd class="mono">{readiness?.flow_expirations ?? liveMetrics?.flow_expirations ?? 0} / {readiness?.ambiguities ?? liveMetrics?.ambiguities ?? 0}</dd>
            <dt>Flow table reuses / finalized</dt><dd class="mono">{liveMetrics?.flow_reuses ?? 0} / {readiness?.finalized_flows ?? liveMetrics?.finalized_flows ?? 0}</dd>
            <dt>Finalized dropped / events dropped</dt><dd class="mono">{readiness?.finalized_dropped ?? 0} / {readiness?.events_dropped ?? 0}</dd>
          </dl>
        </div>
        <div class="card">
          <div class="kpi-label">Bounded limits &amp; budget note</div>
          <dl class="kv mt-8">
            <dt>max_flows</dt><dd class="mono">{configGeneral?.max_flows ?? '—'}{#if backendProfile} <span class="muted">(rec. {formatNumber(backendProfile.recommended_max_flows)})</span>{/if}</dd>
            <dt>max_reassembly_bytes</dt><dd class="mono">{configGeneral?.max_reassembly_bytes !== undefined ? formatBytes(configGeneral.max_reassembly_bytes) : '—'}{#if backendProfile} <span class="muted">(rec. {formatBytes(backendProfile.recommended_max_reassembly_bytes)})</span>{/if}</dd>
            <dt>queue_capacity</dt><dd class="mono">{configCapture?.queue_capacity ?? '—'}{#if backendProfile} <span class="muted">(rec. {formatNumber(backendProfile.recommended_queue_capacity)})</span>{/if}</dd>
            <dt>event_capacity</dt><dd class="mono">{configGeneral?.event_capacity ?? '—'}{#if backendProfile} <span class="muted">(rec. {formatNumber(backendProfile.recommended_event_capacity)})</span>{/if}</dd>
            <dt>fragment budget</dt><dd class="mono">{configGeneral?.max_fragment_sets ?? '—'} sets · {configGeneral?.max_fragment_bytes !== undefined ? formatBytes(configGeneral.max_fragment_bytes) : '—'}</dd>
            <dt>rate history</dt><dd class="mono">{configTelemetry?.history_seconds ?? '—'} s{#if backendProfile} <span class="muted">(rec. {backendProfile.recommended_history_seconds} s)</span>{/if}</dd>
          </dl>
        </div>
      </div>
      <div class="stack tight">
        {#if backendProfile}
          {#each backendProfile.notes as note}
            <div class="notice {backendProfile.memory_budget_exceeded ? 'warn' : 'info'} small"><span>{note}</span></div>
          {/each}
        {/if}
        {#each vpsProfile.notes as note}
          <div class="notice small"><span>{note}</span></div>
        {/each}
      </div>
      {#if readiness}
        <div class="small muted">
          Readiness: <span class="mono">{readiness.state}</span> · next action: {readiness.next_action}
        </div>
      {/if}
    </div>
  </section>

  <div class="grid two mt-16">
    <section class="panel">
      <div class="panel-head">
        <div>
          <h3>Capture status</h3>
          <div class="sub">Passive detection-only capture on this host</div>
        </div>
        <span class="badge {captureStatus?.running ? 'ok' : captureStatus?.last_error ? 'danger' : ''}">
          {captureStatus?.running ? 'Running' : captureStatus?.last_error ? 'Error' : 'Stopped'}
        </span>
      </div>
      <div class="panel-body stack">
        {#if captureStatus?.last_error}
          <div class="notice danger small"><TriangleAlert size={14} /><span>{captureStatus.last_error}</span></div>
        {/if}
        {#if captureStatus}
          <dl class="kv">
            <dt>Source</dt><dd class="mono">{captureStatus.source || '—'}</dd>
            <dt>Interface</dt><dd class="mono">{readiness?.interface ?? '—'}</dd>
            <dt>Backend</dt><dd class="mono">{readiness?.backend ?? status.data?.backend ?? '—'}</dd>
            <dt>Workers</dt><dd class="mono">{captureStatus.workers}</dd>
            <dt>Capture drops</dt><dd class="mono">{formatNumber(captureStatus.drops)}</dd>
            <dt>State</dt><dd>{captureStatus.finished ? 'finished' : captureStatus.running ? 'capturing' : 'stopped'}</dd>
          </dl>
        {:else}
          <p class="muted small">Capture status unavailable.</p>
        {/if}
        <div class="row wrap">
          <a class="btn small ghost" href="#/capture">Open Capture</a>
        </div>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <div>
          <h3>Doctor checks</h3>
          <div class="sub">{doctorFailures} failure(s) · {doctorWarnings} warning(s)</div>
        </div>
        <button class="btn small ghost" type="button" onclick={() => void loadDoctor()}><RefreshCw size={13} /> Recheck</button>
      </div>
      <div class="panel-body stack tight">
        {#if doctorError}
          <div class="notice warn small"><TriangleAlert size={14} /><span>{doctorError}</span></div>
        {:else if !doctor}
          <div class="skeleton" style="height: 100px"></div>
        {:else}
          {#each doctor.checks as check (check.id)}
            <div class="notice {check.status === 'fail' ? 'danger' : check.status === 'warn' ? 'warn' : check.status === 'pass' ? 'ok' : 'info'} small">
              {#if check.status === 'fail'}<TriangleAlert size={14} />{:else if check.status === 'pass'}<CheckCircle2 size={14} />{:else}<span class="dot"></span>{/if}
              <div class="grow">
                <span class="strong">{check.title}</span>
                <span class="badge {check.status === 'pass' ? 'ok' : check.status === 'fail' ? 'danger' : check.status === 'warn' ? 'warn' : 'info'}">{check.status}</span>
                <div class="muted wrap-any">{check.detail}</div>
                {#if check.fix && check.status !== 'pass'}<div class="mono small wrap-any">{check.fix}</div>{/if}
              </div>
            </div>
          {/each}
          {#if doctor.capabilities}
            <div class="small muted">
              {doctor.capabilities.is_root ? 'root' : `uid ${doctor.capabilities.uid}`} · CAP_NET_RAW {doctor.capabilities.cap_net_raw ? 'yes' : 'no'} · libpcap {doctor.capabilities.libpcap_present ? 'yes' : 'no'}
            </div>
          {/if}
        {/if}
      </div>
    </section>
  </div>

  <div class="grid two mt-16">
    <section class="panel">
      <div class="panel-head"><h3>About this build</h3></div>
      <div class="panel-body">
        {#if about}
          <dl class="kv">
            <dt>Version</dt><dd class="mono">{about.version}</dd>
            <dt>Commit</dt><dd class="mono">{about.commit}</dd>
            <dt>Target</dt><dd class="mono">{about.target}</dd>
            <dt>License</dt><dd>{about.license}</dd>
            <dt>Mode</dt><dd>{about.mode ?? status.data?.mode ?? 'detect'}</dd>
            <dt>Repository</dt><dd><a href={about.repository} target="_blank" rel="noreferrer">{about.repository}</a></dd>
            <dt>Releases</dt><dd><a href={about.releases} target="_blank" rel="noreferrer">GitHub Releases ↗</a></dd>
          </dl>
        {:else}
          <p class="muted">Build information unavailable.</p>
        {/if}
        <div class="notice info small mt-16">
          Running from {status.data?.runtime?.config_path ?? 'unknown config path'} · boot {status.data?.runtime?.boot_id ?? '—'} · policy v{status.data?.policy_version ?? '—'}.
        </div>
      </div>
    </section>
    <section class="panel">
      <div class="panel-head"><h3>Support bundle</h3></div>
      <div class="panel-body stack">
        <p class="small muted">Download a single JSON file with build info, redacted configuration, rules, metrics, capabilities, interfaces, preflight checks, recent logs and audit records. Tokens are excluded — verify before sharing publicly.</p>
        <div><button class="btn primary" onclick={() => void downloadDiagnostics()}><Download size={14} /> Download redacted diagnostics</button></div>
        <div class="notice info small"><FileText size={14} /><span>The bundle is generated locally by this Axion instance and contains no payload bytes.</span></div>
        <div class="notice warn small"><Shield size={14} /><span>Detection logs still contain addresses, SNI/DNS names and rule evidence. Treat the bundle as sensitive operational data.</span></div>
      </div>
    </section>
  </div>
{/if}
</div>

<style>
  .wrap-head { flex-wrap: wrap; }
</style>
