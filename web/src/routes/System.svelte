<script lang="ts">
  import { onMount } from 'svelte';
  import {
    Activity,
    CheckCircle2,
    Download,
    FileText,
    MemoryStick,
    RefreshCw,
    RotateCcw,
    Save,
    Settings2,
    Shield,
    TriangleAlert,
  } from '@lucide/svelte';
  import { apiFetch, session } from '../lib/session.svelte';
  import { status } from '../lib/status.svelte';
  import { router } from '../lib/router.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import Modal from '../lib/Modal.svelte';
  import type { CaptureState, DoctorCheck, HostCapabilities, Readiness, ValidationIssue } from '../lib/types';
  import { formatBytes, formatDateTime, formatNumber, formatTime } from '../lib/format';
  import { isDegradedVisibility, readinessStateMeta } from '../lib/readiness';
  import { buildVpsProfile } from '../lib/vps';
  import { detectConfigChanges } from '../lib/config';

  interface ConfigPayload {
    version: number;
    path: string;
    writable: boolean;
    state_dir: string | null;
    raw: string;
    config: Record<string, any>;
    token_configured: boolean;
    environment_overrides: string[];
  }
  interface BackupInfo {
    name: string;
    size: number;
    modified_ms: number;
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

  type TabId = 'config' | 'logs' | 'audit' | 'backups' | 'diagnostics';
  const tabs: { id: TabId; label: string }[] = [
    { id: 'config', label: 'Configuration' },
    { id: 'logs', label: 'Logs' },
    { id: 'audit', label: 'Audit trail' },
    { id: 'backups', label: 'Backups' },
    { id: 'diagnostics', label: 'About & diagnostics' },
  ];

  let tab = $state<TabId>(['config', 'logs', 'audit', 'backups', 'diagnostics'].includes(router.route.query.tab) ? (router.route.query.tab as TabId) : 'config');
  let config = $state<ConfigPayload | null>(null);
  let raw = $state('');
  let validation = $state<{ valid: boolean; issues: ValidationIssue[] } | null>(null);
  let configBusy = $state<string | null>(null);
  let configError = $state<string | null>(null);
  let confirmConfigApply = $state(false);
  let applyOutcome = $state<{ version: number; restart_required: string[]; backup: string | null } | null>(null);
  let backups = $state<BackupInfo[]>([]);
  let restoreTarget = $state<string | null>(null);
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

  async function loadConfig() {
    try {
      const data = await apiFetch<ConfigPayload>('/api/v1/config');
      config = data;
      raw = data.raw;
      validation = null;
      configError = null;
    } catch (err) {
      configError = err instanceof Error ? err.message : 'Unable to load configuration';
    }
  }

  async function loadBackups() {
    try {
      const data = await apiFetch<{ backups: BackupInfo[] }>('/api/v1/config/backups');
      backups = data.backups;
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Unable to load backups');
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
    tab = next;
    router.setQuery({ tab: next === 'config' ? undefined : next });
    if (next === 'logs') void loadLogs();
    if (next === 'audit') void loadAudit();
    if (next === 'backups') void loadBackups();
    if (next === 'diagnostics') {
      void loadAbout();
      void loadReadiness();
      void loadDoctor();
    }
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
    switchTab(tab);
    void loadConfig();
    void loadAbout();
    void loadReadiness();
    void loadDoctor();
    void status.refresh();
  });

  $effect(() => {
    const requested = router.route.query.tab;
    const next: TabId = ['config', 'logs', 'audit', 'backups', 'diagnostics'].includes(requested ?? '')
      ? (requested as TabId)
      : 'config';
    if (next === tab) return;
    tab = next;
    if (next === 'logs') void loadLogs();
    if (next === 'audit') void loadAudit();
    if (next === 'backups') void loadBackups();
    if (next === 'diagnostics') {
      void loadAbout();
      void loadReadiness();
      void loadDoctor();
    }
  });

  async function validateConfig() {
    configBusy = 'validate';
    try {
      validation = await apiFetch<{ valid: boolean; issues: ValidationIssue[] }>('/api/v1/config/validate', {
        method: 'POST',
        body: JSON.stringify({ raw }),
      });
    } catch (err) {
      configError = err instanceof Error ? err.message : 'Validation failed';
    } finally {
      configBusy = null;
    }
  }

  const configRisk = $derived(detectConfigChanges(config?.raw ?? '', raw));

  function requestApplyConfig() {
    if (!config || !!configBusy) return;
    if (!configRisk.changed) {
      void applyConfig();
      return;
    }
    confirmConfigApply = true;
  }

  async function applyConfig() {
    if (!config) return;
    confirmConfigApply = false;
    configBusy = 'apply';
    configError = null;
    try {
      const outcome = await apiFetch<{ version: number; restart_required: string[]; backup: string | null }>(
        '/api/v1/config',
        {
          method: 'PUT',
          body: JSON.stringify({ raw, expected_version: config.version }),
        },
      );
      applyOutcome = outcome;
      validation = null;
      toasts.ok(`Configuration applied at version ${outcome.version}`);
      await loadConfig();
      void status.refresh();
    } catch (err) {
      const apiErr = err as { message?: string; details?: { issues?: ValidationIssue[]; current_version?: number } };
      if (apiErr.details?.issues) {
        validation = { valid: false, issues: apiErr.details.issues };
      }
      configError = apiErr.message ?? 'Could not apply configuration';
      if (apiErr.details?.current_version) {
        await loadConfig();
      }
    } finally {
      configBusy = null;
    }
  }

  async function restoreBackup() {
    if (!restoreTarget) return;
    const name = restoreTarget;
    restoreTarget = null;
    configBusy = 'restore';
    try {
      const outcome = await apiFetch<{ version: number; restart_required: string[]; backup: string | null }>(
        `/api/v1/config/backups/${encodeURIComponent(name)}/restore`,
        { method: 'POST' },
      );
      applyOutcome = outcome;
      toasts.ok(`Restored ${name}`);
      await loadConfig();
      await loadBackups();
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Restore failed');
    } finally {
      configBusy = null;
    }
  }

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

  const canEditConfig = $derived(session.canManage && !!config?.writable);
  const backendProfile = $derived(readiness?.small_vps_profile ?? null);
  const levelClass = (level: string) => level === 'ERROR' ? 'danger' : level === 'WARN' ? 'warn' : level === 'INFO' ? 'info' : '';

  const liveMetrics = $derived(status.data?.metrics ?? null);
  const configGeneral = $derived(config?.config?.general ?? null);
  const configCapture = $derived(config?.config?.capture ?? null);
  const configTelemetry = $derived(config?.config?.telemetry ?? null);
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
    <p>Configuration, logs, audit trail, backups and a redacted support bundle. Secrets never leave the host except through your own configuration edits.</p>
  </div>
  <div class="page-actions">
    <button class="btn" onclick={() => { void loadConfig(); void loadReadiness(); void loadDoctor(); void status.refresh(); if (tab === 'logs') void loadLogs(); if (tab === 'audit') void loadAudit(); if (tab === 'backups') void loadBackups(); if (tab === 'diagnostics') { void loadAbout(); void loadReadiness(); void loadDoctor(); } }}>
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
      Classifications and rule simulations can miss traffic. Review the small-VPS profile in <a href="#/system?tab=diagnostics">About &amp; diagnostics</a> and the data path in <a href="#/capture">Capture</a>.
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
{#if tab === 'config'}
  <div class="stack mt-16">
    {#if !session.canManage}
      <div class="notice info"><TriangleAlert size={15} /><span>Configuration is read-only in this session. You can validate the loaded file; unlock management to edit, apply or restore changes.</span></div>
    {:else if config && !config.writable}
      <div class="notice warn"><TriangleAlert size={15} /><span>The configuration file is not writable by the Axion process. Edits from the console will be rejected. Make the file/directory writable to the service user or edit it on the host.</span></div>
    {/if}
    {#if configError}<div class="notice danger"><span class="grow">{configError}</span></div>{/if}
    {#if applyOutcome}
      <div class="notice {applyOutcome.restart_required.length ? 'warn' : 'ok'}">
        {#if applyOutcome.restart_required.length}
          <TriangleAlert size={15} />
          <div><strong>Applied version {applyOutcome.version}.</strong> Restart required to activate: {applyOutcome.restart_required.join(', ')}. Current policy/threshold changes are already live. {#if applyOutcome.backup}<span class="small"> Backup: <span class="mono">{applyOutcome.backup}</span>.</span>{/if}</div>
        {:else}
          <CheckCircle2 size={15} />
          <div><strong>Applied version {applyOutcome.version}.</strong> All changes were hot-applied. {#if applyOutcome.backup}<span class="small">Backup: <span class="mono">{applyOutcome.backup}</span>.</span>{/if}</div>
        {/if}
      </div>
    {/if}
    {#if validation && !validation.valid}
      <div class="notice danger">
        <TriangleAlert size={15} />
        <div>
          <strong>Validation failed ({validation.issues.length} issue(s)):</strong>
          <ul class="stack tight mt-8">
            {#each validation.issues as issue}
              <li><span class="mono">{issue.field}</span> — {issue.message}</li>
            {/each}
          </ul>
        </div>
      </div>
    {:else if validation?.valid}
      <div class="notice ok"><CheckCircle2 size={15} /> <span>Configuration is valid and compiles all rules.</span></div>
    {/if}
    <section class="panel">
      <div class="panel-head">
        <div>
          <h3>Configuration file</h3>
          <div class="sub">
            {#if config}
              <span class="mono">{config.path}</span> · version {config.version}
              · {config.token_configured ? 'management token configured' : 'no management token'}
              {#if config.state_dir} · state <span class="mono">{config.state_dir}</span>{/if}
            {/if}
          </div>
        </div>
        <div class="row wrap">
          <button class="btn small" onclick={() => void validateConfig()} disabled={!config || !!configBusy}><CheckCircle2 size={13} /> Validate</button>
          <button class="btn small" onclick={() => void loadConfig()} disabled={!config || !!configBusy}><RotateCcw size={13} /> Reload from disk</button>
          <button class="btn primary small" onclick={requestApplyConfig} disabled={!canEditConfig || !!configBusy}>
            {#if configBusy === 'apply'}<span class="spinner"></span>{:else}<Save size={13} />{/if} Apply configuration
          </button>
        </div>
      </div>
      <div class="panel-body stack">
        {#if config?.environment_overrides.length}
          <div class="notice info small"><span>Environment overrides are active and take precedence over file values: <span class="mono">{config.environment_overrides.join(', ')}</span>.</span></div>
        {/if}
        {#if config?.token_configured}
          <div class="notice info small"><span>The token value is replaced with <span class="code-inline">"__AXION_REDACTED__"</span> in this editor. Leave that placeholder unchanged to keep the current token, or type a new token to rotate it.</span></div>
        {/if}
        <textarea class="textarea code" spellcheck="false" bind:value={raw} disabled={!session.canManage} aria-label="TOML configuration"></textarea>
        <p class="hint">Raw TOML edits preserve comments and are validated with the same parser as <span class="code-inline">axion config check</span>. A backup is written before every successful apply. Policy and threshold changes hot-apply; capture, API and limit changes report as restart-required rather than silently half-applying.</p>
      </div>
    </section>
  </div>
{:else if tab === 'logs'}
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
{:else if tab === 'backups'}
  <section class="panel mt-16">
    <div class="panel-head">
      <div><h3>Configuration backups</h3><div class="sub">Every successful apply or restore saves the previous file here. Backups can contain secrets such as api.token and are stored owner-only.</div></div>
      <button class="btn small" onclick={() => void loadBackups()}><RefreshCw size={13} /> Refresh</button>
    </div>
    <div class="table-wrap">
      <table class="data">
        <thead><tr><th>Backup</th><th class="right">Size</th><th>Created</th><th></th></tr></thead>
        <tbody>
          {#if backups.length === 0}
            <tr><td colspan="4" class="empty-row">No backups yet. Applying a configuration change creates one when a state directory is available.</td></tr>
          {:else}
            {#each backups as backup (backup.name)}
              <tr>
                <td class="mono small">{backup.name}</td>
                <td class="num">{formatBytes(backup.size)}</td>
                <td class="mono muted small">{formatDateTime(backup.modified_ms)}</td>
                <td class="right"><button class="btn small" onclick={() => (restoreTarget = backup.name)} disabled={!canEditConfig || !!configBusy}><RotateCcw size={13} /> Restore</button></td>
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

{#if confirmConfigApply && config}
  <Modal title="Apply raw configuration?" onclose={() => (confirmConfigApply = false)}>
    <div class="stack">
      {#if configRisk.warnings.length > 0}
        <div class="notice warn" role="alert">
          <TriangleAlert size={15} />
          <div class="grow">
            <strong>Review data-path impact.</strong>
            <ul class="stack tight mt-8">
              {#each configRisk.warnings as warning}<li>{warning}</li>{/each}
            </ul>
          </div>
        </div>
      {:else}
        <p>Apply the edited TOML configuration?</p>
      {/if}
      {#if configRisk.sections.length > 0}
        <p class="small muted">Changed sections: <span class="mono">{configRisk.sections.join(', ')}</span></p>
      {/if}
      <p class="small muted">A backup is written before applying. Policy and threshold changes hot-apply; capture, API or limit changes are reported as restart-required.</p>
      <div class="row between">
        <button class="btn" onclick={() => (confirmConfigApply = false)} disabled={!!configBusy}>Cancel</button>
        <button class="btn primary" onclick={() => void applyConfig()} disabled={!!configBusy}>
          {#if configBusy === 'apply'}<span class="spinner"></span>{/if}
          Confirm and apply
        </button>
      </div>
    </div>
  </Modal>
{/if}

{#if restoreTarget}
  <Modal title="Restore configuration backup?" onclose={() => (restoreTarget = null)}>
    <div class="stack">
      <p>Restore <span class="mono">{restoreTarget}</span> into the configuration file? The current file is backed up first and the restored file is validated before it is applied.</p>
      <div class="row between">
        <button class="btn" onclick={() => (restoreTarget = null)} disabled={!!configBusy}>Cancel</button>
        <button class="btn primary" onclick={() => void restoreBackup()} disabled={!!configBusy}>Restore backup</button>
      </div>
    </div>
  </Modal>
{/if}

<style>
  .wrap-head { flex-wrap: wrap; }
</style>
