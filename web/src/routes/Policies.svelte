<script lang="ts">
  import { onMount } from 'svelte';
  import {
    ArrowUpRight,
    CheckCircle2,
    RefreshCw,
    RotateCcw,
    Save,
    TriangleAlert,
  } from '@lucide/svelte';
  import { apiFetch, session } from '../lib/session.svelte';
  import { router } from '../lib/router.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import Modal from '../lib/Modal.svelte';
  import type { Catalog, ValidationIssue } from '../lib/types';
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

  let server = $state<ConfigPayload | null>(null);
  let catalog = $state<Catalog | null>(null);
  let raw = $state('');
  let loading = $state(true);
  let error = $state<string | null>(null);
  let validation = $state<{ valid: boolean; issues: ValidationIssue[] } | null>(null);
  let busy = $state<string | null>(null);
  let confirmApply = $state(false);
  let confirmRefresh = $state(false);
  let applyError = $state<string | null>(null);
  let lastOutcome = $state<{ version: number; restart_required: string[]; backup: string | null } | null>(null);

  const dirty = $derived(server !== null && raw !== server.raw);
  const risk = $derived(detectConfigChanges(server?.raw ?? '', raw));
  const proxyCoverage = $derived(catalog?.proxy_coverage ?? []);
  const findingScopeNote = $derived(
    catalog?.match_semantics?.finding_scoped ??
      'When protocols or categories are set, one finding must satisfy the protocol selector, category selector and min/max confidence together.',
  );

  async function load(silent = false) {
    if (!silent) loading = true;
    try {
      const [configPayload, catalogPayload] = await Promise.all([
        apiFetch<ConfigPayload>('/api/v1/config'),
        apiFetch<Catalog>('/api/v1/catalog'),
      ]);
      server = configPayload;
      catalog = catalogPayload;
      raw = configPayload.raw;
      validation = null;
      applyError = null;
      error = null;
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to load policy configuration';
    } finally {
      loading = false;
    }
  }

  function requestRefresh() {
    if (dirty) {
      confirmRefresh = true;
      return;
    }
    confirmRefresh = false;
    void load();
  }

  onMount(() => {
    void load();
    const beforeUnload = (event: BeforeUnloadEvent) => {
      if (dirty) {
        event.preventDefault();
        event.returnValue = '';
      }
    };
    window.addEventListener('beforeunload', beforeUnload);
    return () => window.removeEventListener('beforeunload', beforeUnload);
  });

  function resetDraft() {
    if (server) raw = server.raw;
    validation = null;
    applyError = null;
  }

  function issueText(issues: ValidationIssue[]): string {
    return issues.map((issue) => `${issue.field || 'config'}: ${issue.message}`).join(' · ');
  }

  async function validateConfig() {
    busy = 'validate';
    try {
      validation = await apiFetch<{ valid: boolean; issues: ValidationIssue[] }>('/api/v1/config/validate', {
        method: 'POST',
        body: JSON.stringify({ raw }),
      });
      if (validation.valid) toasts.ok('TOML is valid and all rules compile');
      else toasts.error(`Validation found ${validation.issues.length} issue(s)`);
    } catch (err) {
      const apiErr = err as { message?: string; details?: { issues?: ValidationIssue[] } };
      if (apiErr.details?.issues) {
        validation = { valid: false, issues: apiErr.details.issues };
      }
      error = apiErr.message ?? 'Validation failed';
    } finally {
      busy = null;
    }
  }

  function requestApply() {
    if (!server || busy) return;
    applyError = null;
    if (!dirty) return;
    confirmApply = true;
  }

  async function applyConfig() {
    if (!server || busy) return;
    busy = 'apply';
    applyError = null;
    try {
      const outcome = await apiFetch<{ version: number; restart_required: string[]; backup: string | null }>(
        '/api/v1/config',
        {
          method: 'PUT',
          body: JSON.stringify({ raw, expected_version: server.version }),
        },
      );
      lastOutcome = outcome;
      confirmApply = false;
      validation = null;
      toasts.ok(`Policy configuration applied at version ${outcome.version}`);
      await load(true);
    } catch (err) {
      const apiErr = err as { message?: string; details?: { issues?: ValidationIssue[]; current_version?: number } };
      if (apiErr.details?.issues) {
        validation = { valid: false, issues: apiErr.details.issues };
      }
      applyError = apiErr.message ?? 'Could not apply configuration';
      toasts.error(applyError);
      if (apiErr.details?.current_version) await load(true);
    } finally {
      busy = null;
    }
  }
</script>

<div class="page-header">
  <div>
    <h2>Policies</h2>
    <p>Edit label-only rules and policy directly as TOML, validate syntax and rule compilation, then apply atomically. Rules assign allow, log or monitor labels and never alter packets.</p>
  </div>
  <div class="page-actions">
    {#if server}<span class="badge plain">config v{server.version}</span>{/if}
    <button class="btn" onclick={requestRefresh} disabled={loading || !!busy}><RefreshCw size={14} /> Refresh</button>
    <button class="btn ghost" onclick={() => router.navigate('system', { tab: 'config' })}><ArrowUpRight size={14} /> System configuration</button>
  </div>
</div>

{#if error}
  <div class="notice danger" style="margin-bottom: 14px"><span class="grow">{error}</span><button class="btn small" onclick={() => void load()}>Retry</button></div>
{/if}

{#if lastOutcome}
  <div class="notice {lastOutcome.restart_required.length ? 'warn' : 'ok'}" style="margin-bottom: 14px">
    {#if lastOutcome.restart_required.length}
      <TriangleAlert size={15} />
      <div><strong>Applied version {lastOutcome.version}.</strong> Restart required to activate: {lastOutcome.restart_required.join(', ')}. Policy, rule and threshold changes are already live.</div>
    {:else}
      <CheckCircle2 size={15} />
      <div><strong>Applied version {lastOutcome.version}.</strong> All changes were hot-applied.</div>
    {/if}
  </div>
{/if}

{#if loading && !server}
  <div class="panel"><div class="panel-body stack"><div class="skeleton" style="height: 34px"></div><div class="skeleton" style="height: 220px"></div></div></div>
{:else if server}
  {#if !session.canManage}
    <div class="notice info" style="margin-bottom: 14px"><TriangleAlert size={15} /><span>Policy editing is read-only in this session. You can validate the loaded TOML; unlock management to apply changes.</span></div>
  {:else if !server.writable}
    <div class="notice warn" style="margin-bottom: 14px"><TriangleAlert size={15} /><span>The configuration file is not writable by the Axion process. Changes from the console will be rejected. Make the file/directory writable to the service user or edit it on the host.</span></div>
  {/if}

  {#if validation && !validation.valid}
    <div class="notice danger" style="margin-bottom: 14px" role="alert">
      <TriangleAlert size={15} />
      <div>
        <strong>TOML validation failed ({validation.issues.length} issue(s)):</strong>
        <ul class="stack tight mt-8">
          {#each validation.issues as issue}
            <li><span class="mono">{issue.field || 'config'}</span> — {issue.message}</li>
          {/each}
        </ul>
      </div>
    </div>
  {:else if validation?.valid}
    <div class="notice ok" style="margin-bottom: 14px"><CheckCircle2 size={15} /><span>TOML is valid and all rules compile.</span></div>
  {/if}

  <section class="panel">
    <div class="panel-head wrap-head">
      <div>
        <h3>Policy and rules TOML</h3>
        <div class="sub">
          {server.path} · version {server.version}
          · {server.token_configured ? 'management token configured' : 'no management token'}
        </div>
      </div>
      <div class="row wrap">
        <button class="btn small" onclick={resetDraft} disabled={!dirty || !!busy}><RotateCcw size={13} /> Reset</button>
        <button class="btn small" onclick={() => void validateConfig()} disabled={!!busy}><CheckCircle2 size={13} /> Validate</button>
        <button class="btn primary small" onclick={requestApply} disabled={!dirty || !!busy || !session.canManage || !server.writable}>
          {#if busy === 'apply'}<span class="spinner"></span>{:else}<Save size={13} />{/if} Apply configuration
        </button>
      </div>
    </div>
    <div class="panel-body stack">
      {#if dirty}<div class="notice warn small"><TriangleAlert size={13} /><span>Unsaved changes. Validate before applying; invalid TOML or rules leave the active policy untouched.</span></div>{/if}
      {#if server.environment_overrides.length}
        <div class="notice info small"><span>Environment overrides are active and take precedence over file values: <span class="mono">{server.environment_overrides.join(', ')}</span>.</span></div>
      {/if}
      {#if server.token_configured}
        <div class="notice info small"><span>The token value is replaced with <span class="code-inline">"__AXION_REDACTED__"</span>. Leave that placeholder unchanged to keep the current token, or type a new token to rotate it.</span></div>
      {/if}
      <textarea class="textarea code" spellcheck="false" bind:value={raw} disabled={!session.canManage} aria-label="Policy and rules TOML"></textarea>
      <p class="hint">Rules live in <span class="code-inline">[[rules]]</span>; shared settings use <span class="code-inline">[policy]</span>, <span class="code-inline">general.monitor_confidence</span> and <span class="code-inline">detection.enabled</span>. Validation uses the same parser and rule compiler as the engine. An automatic backup is written before every successful apply; invalid candidates keep the active policy. Policy, rules and thresholds hot-apply; capture, API and limit changes report as restart-required.</p>
    </div>
  </section>

  <section class="panel mt-16" aria-labelledby="detection-scope-title">
    <div class="panel-head wrap-head">
      <div>
        <h3 id="detection-scope-title">Detection scope &amp; proxy coverage</h3>
        <div class="sub">Detected protocol, suspected encrypted traffic and rule labels are distinct. Capture is passive and never alters traffic. {findingScopeNote}</div>
      </div>
    </div>
    <div class="panel-body stack">
      <div class="row wrap small">
        <span class="pill">Detected protocol = deterministic decoded handshake</span>
        <span class="pill heuristic">Suspected encrypted traffic = weak ambiguous heuristic</span>
        <span class="pill">Rule labels = allow / log / monitor (detection only)</span>
      </div>
      {#if proxyCoverage.length === 0}
        <p class="hint">Reload the catalog to view the V2Ray/Xray and Shadowsocks coverage matrix. Deterministic recognition is available for observable plaintext headers only; encrypted VMess, TLS-concealed VLESS/Trojan and Shadowsocks remain opaque.</p>
      {:else}
        <details class="disclosure" open>
          <summary>Proxy coverage matrix ({proxyCoverage.length} variants)</summary>
          <div class="disclosure-content table-wrap">
            <table class="data">
              <thead>
                <tr><th>Platform</th><th>Variant</th><th>Transport</th><th>Deterministic recognition</th><th>Suspected / ambiguous signal</th><th>Unsupported / limitation</th></tr>
              </thead>
              <tbody>
                {#each proxyCoverage as entry}
                  <tr>
                    <td class="mono small">{entry.platform}</td>
                    <td class="small"><strong>{entry.variant}</strong></td>
                    <td class="mono small">{entry.transport}</td>
                    <td class="small">{entry.deterministic_recognition}</td>
                    <td class="small">{entry.suspected_signal}</td>
                    <td class="small muted">{entry.unsupported}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        </details>
      {/if}
      <p class="hint">
        Real Xray/Shadowsocks traffic is encrypted at the proxy layer: passive analysis honestly reports the outer transport/TLS metadata and an ambiguous <span class="code-inline">opaque-encrypted-stream</span> observation where applicable. Rules only assign detection labels and never alter traffic. Complete rules and schema reference: <a href="https://github.com/braydos-h/Axion/blob/main/docs/RULES.md" target="_blank" rel="noreferrer">docs/RULES.md</a>.
      </p>
    </div>
  </section>
{/if}

{#if confirmRefresh}
  <Modal title="Discard unsaved TOML changes?" onclose={() => (confirmRefresh = false)}>
    <div class="stack">
      <p>The policy TOML has unsaved edits. Refreshing reloads the active configuration from disk and discards those edits.</p>
      <div class="row between">
        <button class="btn" type="button" onclick={() => (confirmRefresh = false)}>Keep editing</button>
        <button class="btn danger" type="button" onclick={() => { confirmRefresh = false; void load(); }}>Discard and refresh</button>
      </div>
    </div>
  </Modal>
{/if}

{#if confirmApply && server}
  <Modal title="Apply policy configuration?" onclose={() => (!!busy ? undefined : (confirmApply = false))}>
    <div class="stack">
      {#if risk.warnings.length > 0}
        <div class="notice warn" role="alert">
          <TriangleAlert size={15} />
          <div class="grow">
            <strong>Review data-path impact.</strong>
            <ul class="stack tight mt-8">
              {#each risk.warnings as warning}<li>{warning}</li>{/each}
            </ul>
          </div>
        </div>
      {:else}
        <p>Apply the edited policy TOML?</p>
      {/if}
      {#if risk.sections.length > 0}
        <p class="small muted">Changed sections: <span class="mono">{risk.sections.join(', ')}</span></p>
      {/if}
      {#if validation && !validation.valid}
        <div class="notice danger" role="alert"><TriangleAlert size={14} /><span>{issueText(validation.issues)}</span></div>
      {/if}
      {#if applyError}
        <div class="notice danger" role="alert"><TriangleAlert size={14} /><span>{applyError}</span></div>
      {/if}
      <p class="small muted">The configuration is validated and compiled before writing. An automatic backup is written first and the previous policy stays active if anything fails. Capture, API or limit changes are reported as restart-required.</p>
      <div class="row between">
        <button class="btn" onclick={() => (confirmApply = false)} disabled={!!busy}>Cancel</button>
        <button class="btn primary" onclick={() => void applyConfig()} disabled={!!busy}>
          {#if busy === 'apply'}<span class="spinner"></span>{/if} Apply configuration
        </button>
      </div>
    </div>
  </Modal>
{/if}

<style>
  .wrap-head {
    flex-wrap: wrap;
  }
</style>
