<script lang="ts">
  import { onMount } from 'svelte';
  import {
    CheckCircle2,
    Download,
    FileText,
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
  import type { ValidationIssue } from '../lib/types';
  import { formatBytes, formatDateTime, formatTime } from '../lib/format';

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
    mode?: string;
    demo_only?: boolean;
    outbound_update_check?: boolean;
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

  function switchTab(next: TabId) {
    tab = next;
    router.setQuery({ tab: next === 'config' ? undefined : next });
    if (next === 'logs') void loadLogs();
    if (next === 'audit') void loadAudit();
    if (next === 'backups') void loadBackups();
    if (next === 'diagnostics') void loadAbout();
  }

  onMount(() => {
    switchTab(tab);
    void loadConfig();
    void loadAbout();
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
    if (next === 'diagnostics') void loadAbout();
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

  async function applyConfig() {
    if (!config) return;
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
  const levelClass = (level: string) => level === 'ERROR' ? 'danger' : level === 'WARN' ? 'warn' : level === 'INFO' ? 'info' : '';
</script>

<div class="page-header">
  <div>
    <h2>System</h2>
    <p>Configuration, logs, audit trail, backups and a redacted support bundle. Secrets never leave the host except through your own configuration edits.</p>
  </div>
  <div class="page-actions">
    <button class="btn" onclick={() => { void loadConfig(); if (tab === 'logs') void loadLogs(); if (tab === 'audit') void loadAudit(); if (tab === 'backups') void loadBackups(); if (tab === 'diagnostics') void loadAbout(); }}>
      <RefreshCw size={14} /> Refresh
    </button>
  </div>
</div>

<div class="tabs" role="tablist" aria-label="System sections">
  {#each tabs as item (item.id)}
    <button role="tab" aria-selected={tab === item.id} class={tab === item.id ? 'active' : ''} onclick={() => switchTab(item.id)}>{item.label}</button>
  {/each}
</div>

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
          <button class="btn primary small" onclick={() => void applyConfig()} disabled={!canEditConfig || !!configBusy}>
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
        <p class="hint">Raw TOML edits preserve comments and are validated with the same parser as <span class="code-inline">axion config check</span>. A backup is written before every successful apply. Capture, firewall/queue, API and limit changes report as restart-required rather than silently half-applying.</p>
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
            <dt>Mode</dt><dd>{about.mode ?? status.data?.mode ?? '—'}{about.demo_only ? ' (demo-only)' : ''}</dd>
            <dt>Repository</dt><dd><a href={about.repository} target="_blank" rel="noreferrer">{about.repository}</a></dd>
            <dt>Releases</dt><dd><a href={about.releases} target="_blank" rel="noreferrer">GitHub Releases ↗</a></dd>
            <dt>Update check</dt><dd>Manual only — no automatic outbound call</dd>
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
        <p class="small muted">Download a single JSON file with build info, redacted configuration, rules, metrics, capabilities, interfaces, preflight checks, recent logs and audit records. Tokens and webhook secrets are excluded — verify before sharing publicly.</p>
        <div><button class="btn primary" onclick={() => void downloadDiagnostics()}><Download size={14} /> Download redacted diagnostics</button></div>
        <div class="notice info small"><FileText size={14} /><span>The bundle is generated locally by this Axion instance and contains no payload bytes.</span></div>
        <div class="notice warn small"><Shield size={14} /><span>Detection logs still contain addresses, SNI/DNS names and rule evidence. Treat the bundle as sensitive operational data.</span></div>
      </div>
    </section>
  </div>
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
