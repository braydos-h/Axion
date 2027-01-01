<script lang="ts">
  import { untrack } from 'svelte';
  import { CheckCircle2, LogOut, Moon, RotateCcw, Save, Sun, TriangleAlert } from '@lucide/svelte';
  import { detectConfigChanges } from '../lib/config';
  import { displayModes, type DisplayMode } from '../lib/display';
  import { display } from '../lib/display.svelte';
  import Modal from '../lib/Modal.svelte';
  import { router } from '../lib/router.svelte';
  import { apiFetch, session, theme } from '../lib/session.svelte';
  import { status } from '../lib/status.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import type { ValidationIssue } from '../lib/types';

  interface ConfigPayload {
    version: number;
    path: string;
    writable: boolean;
    state_dir: string | null;
    raw: string;
    token_configured: boolean;
    environment_overrides: string[];
  }

  const tabs = [
    { id: 'preferences', label: 'Preferences' },
    { id: 'config', label: 'Configuration' },
  ] as const;
  type TabId = (typeof tabs)[number]['id'];

  const tab = $derived(router.route.query.tab === 'config' ? 'config' : 'preferences');
  let config = $state<ConfigPayload | null>(null);
  let raw = $state('');
  let validation = $state<{ valid: boolean; issues: ValidationIssue[] } | null>(null);
  let configBusy = $state<string | null>(null);
  let configError = $state<string | null>(null);
  let confirmConfigApply = $state(false);
  let applyOutcome = $state<{ version: number; restart_required: string[]; backup: string | null } | null>(null);
  let configLoading = $state(false);

  async function loadConfig() {
    if (configLoading) return;
    configLoading = true;
    try {
      const data = await apiFetch<ConfigPayload>('/api/v1/config');
      config = data;
      raw = data.raw;
      validation = null;
      configError = null;
    } catch (err) {
      configError = err instanceof Error ? err.message : 'Unable to load configuration';
    } finally {
      configLoading = false;
    }
  }

  function switchTab(next: TabId) {
    router.setQuery({ tab: next === 'preferences' ? undefined : next });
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
    document.getElementById(`settings-tab-${next}`)?.focus();
  }

  $effect(() => {
    if (tab === 'config') {
      untrack(() => {
        if (!config) void loadConfig();
      });
    }
  });

  async function signOut() {
    await session.logout();
    status.stop();
    window.location.reload();
  }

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

  const canEditConfig = $derived(session.canManage && !!config?.writable);
</script>

<div class="page-header">
  <div>
    <h2>Settings</h2>
    <p>Manage browser preferences and the Axion configuration file.</p>
  </div>
</div>

<div class="tabs" role="tablist" aria-label="Settings sections">
  {#each tabs as item, index (item.id)}
    <button
      id={`settings-tab-${item.id}`}
      role="tab"
      aria-selected={tab === item.id}
      aria-controls={`settings-panel-${item.id}`}
      tabindex={tab === item.id ? 0 : -1}
      class={tab === item.id ? 'active' : ''}
      onclick={() => switchTab(item.id)}
      onkeydown={(event) => onTabKey(event, index)}
    >{item.label}</button>
  {/each}
</div>

<div role="tabpanel" id={`settings-panel-${tab}`} aria-labelledby={`settings-tab-${tab}`} tabindex="0">
{#if tab === 'config'}
  <div class="stack mt-16">
    {#if !session.canManage}
      <div class="notice info"><TriangleAlert size={15} /><span>Configuration is read-only in this session. You can validate the loaded file; unlock management to edit or apply changes.</span></div>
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
          <button class="btn small" onclick={() => void validateConfig()} disabled={!config || configLoading || !!configBusy}><CheckCircle2 size={13} /> Validate</button>
          <button class="btn small" onclick={() => void loadConfig()} disabled={configLoading || !!configBusy}><RotateCcw size={13} /> Reload from disk</button>
          <button class="btn primary small" onclick={requestApplyConfig} disabled={!canEditConfig || configLoading || !!configBusy}>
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
        <textarea class="textarea code" spellcheck="false" bind:value={raw} disabled={!session.canManage || configLoading} aria-label="TOML configuration"></textarea>
        <p class="hint">Raw TOML edits preserve comments and are validated with the same parser as <span class="code-inline">axion config check</span>. An automatic backup is written before every successful apply. Policy and threshold changes hot-apply; capture, API and limit changes report as restart-required rather than silently half-applying.</p>
      </div>
    </section>
  </div>
{:else}
  <div class="stack mt-16">
    <section class="panel">
      <div class="panel-head">
        <h3>Appearance</h3>
        <button class="btn small" type="button" onclick={() => theme.toggle()}>
          {#if theme.current === 'dark'}<Sun size={14} /> Switch to light theme{:else}<Moon size={14} /> Switch to dark theme{/if}
        </button>
      </div>
    </section>
    <section class="panel">
      <div class="panel-head"><h3>Layout</h3></div>
      <div class="panel-body row wrap">
        <label for="display-mode" class="small strong">Display mode</label>
        <select id="display-mode" class="select" value={display.mode} onchange={(event) => display.setMode(event.currentTarget.value as DisplayMode)}>
          {#each displayModes as mode}
            <option value={mode}>{mode[0].toUpperCase() + mode.slice(1)}</option>
          {/each}
        </select>
        <button class="btn small" type="button" onclick={() => display.reset()}>Reset layout defaults</button>
      </div>
    </section>
    {#if session.authenticated}
      <section class="panel">
        <div class="panel-head">
          <h3>Session</h3>
          <button class="btn small" type="button" onclick={signOut}><LogOut size={14} /> Sign out</button>
        </div>
      </section>
    {/if}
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
      <p class="small muted">An automatic backup is written before applying. Policy and threshold changes hot-apply; capture, API or limit changes are reported as restart-required.</p>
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
