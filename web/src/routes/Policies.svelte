<script lang="ts">
  import { onMount } from 'svelte';
  import {
    ArrowUpRight,
    Check,
    Copy,
    FlaskConical,
    Pencil,
    Plus,
    RefreshCw,
    RotateCcw,
    ShieldAlert,
    Trash2,
    TriangleAlert,
    Zap,
  } from '@lucide/svelte';
  import { apiFetch, session } from '../lib/session.svelte';
  import { router } from '../lib/router.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import Modal from '../lib/Modal.svelte';
  import RuleEditor from '../lib/RuleEditor.svelte';
  import EmptyState from '../lib/EmptyState.svelte';
  import TraceStepList from '../lib/TraceStepList.svelte';
  import type {
    Action,
    Catalog,
    Finding,
    PolicyConfig,
    Rule,
    RulesPayload,
    TraceStep,
  } from '../lib/types';
  import {
    formatBytes,
    formatDateTime,
    percent,
  } from '../lib/format';
  import { fingerprintMatchers, fingerprintMatcherLabels, reorderRules } from '../lib/rules';
  import { decisionQuestion } from '../lib/findings';
  import { groupSimulation } from '../lib/policies';

  interface LintWarning {
    rule: string;
    severity: string;
    message: string;
  }

  interface SimItem {
    flow: {
      id: number;
      client: string;
      server: string;
      protocol: string;
      transport?: string;
      protocols: string[];
      findings?: Finding[];
      sni: string | null;
      confidence: number;
      bytes: number;
      current_action: string;
    };
    current: { action: Action; matched_rule: string | null; reason: string; log: boolean };
    candidate: { action: Action; matched_rule: string | null; reason: string; log: boolean };
    changed: boolean;
    rule_changed: boolean;
    candidate_trace: TraceStep[];
    current_trace: TraceStep[];
  }

  interface SimResult {
    source: string;
    evaluated: number;
    changed: number;
    rule_changed: number;
    truncated: boolean;
    items: SimItem[];
    lint: LintWarning[];
    candidate: {
      rule_count: number;
      allow_overrides: boolean;
      monitor_confidence: number;
    };
    what_this_does_not_prove: string[];
  }

  interface BackupInfo {
    name: string;
    size: number;
    modified_ms: number;
  }

  let server = $state<RulesPayload | null>(null);
  let catalog = $state<Catalog | null>(null);
  let draftRules = $state<Rule[]>([]);
  let allowOverrides = $state(true);
  let allowlist = $state('');
  let monitor = $state(0.5);
  let detectionEnabled = $state(true);
  let baseline = $state('');
  let loading = $state(true);
  let error = $state<string | null>(null);
  let saving = $state(false);
  let simulating = $state(false);
  let editor = $state<{ rule: Rule; isNew: boolean } | null>(null);
  let confirmApply = $state(false);
  let confirmRefresh = $state(false);
  let applyError = $state<string | null>(null);
  let sim = $state<SimResult | null>(null);
  let simSource = $state<'recent_flows' | 'fixture' | 'pcap_job'>(
    router.route.query.job ? 'pcap_job' : 'recent_flows',
  );
  let simSample = $state('benign-tls');
  let simJob = $state(router.route.query.job ?? '');
  let simOnlyChanged = $state(true);
  let selectedSim = $state<SimItem | null>(null);
  let lintWarnings = $state<LintWarning[]>([]);
  let simKey = $state('');
  let lintKey = $state('');
  let lastOutcome = $state<RulesPayload['outcome'] | null>(null);
  let backups = $state<BackupInfo[]>([]);
  let backupsError = $state<string | null>(null);
  let rollbackBusy = $state(false);
  let rollbackCandidate = $state<BackupInfo | null>(null);

  function cleanRule(rule: Rule): Rule {
    return {
      name: rule.name,
      description: rule.description ?? null,
      enabled: rule.enabled,
      priority: rule.priority,
      action: rule.action,
      log: rule.log,
      expires_ms: rule.expires_ms ?? null,
      match: {
        src_cidrs: [...(rule.match?.src_cidrs ?? [])],
        dst_cidrs: [...(rule.match?.dst_cidrs ?? [])],
        ports: [...(rule.match?.ports ?? [])],
        src_ports: [...(rule.match?.src_ports ?? [])],
        transports: [...(rule.match?.transports ?? [])],
        protocols: [...(rule.match?.protocols ?? [])],
        categories: [...(rule.match?.categories ?? [])],
        sni: [...(rule.match?.sni ?? [])],
        dns: [...(rule.match?.dns ?? [])],
        ...Object.fromEntries(fingerprintMatchers.flatMap((key) => {
          const values = rule.match?.[key];
          return values?.length ? [[key, [...values]]] : [];
        })),
        direction: rule.match?.direction ?? 'either',
        min_confidence: rule.match?.min_confidence ?? 0,
        max_confidence: rule.match?.max_confidence ?? null,
        min_bytes: rule.match?.min_bytes ?? null,
        min_duration_ms: rule.match?.min_duration_ms ?? null,
      },
    };
  }

  function policyFromDraft(): PolicyConfig {
    return {
      allow_overrides: allowOverrides,
      allowlist_cidrs: allowlist.split(/[\n,]/).map((s) => s.trim()).filter(Boolean),
    };
  }

  function serializeDraft() {
    return JSON.stringify({
      rules: draftRules.map(cleanRule),
      policy: policyFromDraft(),
      thresholds: { monitor_confidence: monitor, detection_enabled: detectionEnabled },
    });
  }

  const draftKey = $derived(serializeDraft());
  const dirty = $derived(server !== null && draftKey !== baseline);
  const simSourceKey = $derived(JSON.stringify({ source: simSource, sample: simSource === 'fixture' ? simSample : null, job: simSource === 'pcap_job' ? simJob.trim() : null }));
  const simFullKey = $derived(`${draftKey}|${simSourceKey}`);
  const simStale = $derived(sim !== null && simKey !== simFullKey);
  const lintStale = $derived(lintWarnings.length > 0 && lintKey !== draftKey);
  const preview = $derived(sim ? groupSimulation(sim.items) : null);
  const latestBackup = $derived(
    [...backups].sort((a, b) => b.modified_ms - a.modified_ms)[0] ?? null,
  );

  function applyServer(payload: RulesPayload) {
    server = payload;
    draftRules = payload.rules.map((rule) => cleanRule(rule));
    allowOverrides = payload.policy.allow_overrides;
    allowlist = payload.policy.allowlist_cidrs.join('\n');
    monitor = Number(payload.thresholds.monitor_confidence.toFixed(4));
    detectionEnabled = payload.thresholds.detection_enabled;
    baseline = serializeDraft();
  }

  function errorText(err: unknown, fallback: string): string {
    const apiErr = err as { message?: string; details?: { issues?: { field?: string; message?: string }[] } };
    if (Array.isArray(apiErr.details?.issues) && apiErr.details.issues.length) {
      return apiErr.details.issues.map((issue) => `${issue.field ?? 'field'}: ${issue.message ?? 'invalid'}`).join(' · ');
    }
    return err instanceof Error ? err.message : fallback;
  }

  async function load(silent = false) {
    if (!silent) loading = true;
    try {
      const [rulesPayload, catalogPayload] = await Promise.all([
        apiFetch<RulesPayload>('/api/v1/rules'),
        apiFetch<Catalog>('/api/v1/catalog'),
      ]);
      catalog = catalogPayload;
      applyServer(rulesPayload);
      error = null;
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to load policy';
    } finally {
      loading = false;
    }
  }

  async function loadBackups() {
    try {
      const response = await apiFetch<{ backups: BackupInfo[] }>('/api/v1/config/backups');
      backups = response.backups ?? [];
      backupsError = null;
    } catch (err) {
      backups = [];
      backupsError = err instanceof Error ? err.message : 'Unable to load configuration backups';
    }
  }

  function reloadAll() {
    confirmRefresh = false;
    void load();
    void loadBackups();
  }

  function requestRefresh() {
    if (dirty) {
      confirmRefresh = true;
      return;
    }
    reloadAll();
  }

  onMount(() => {
    void load();
    void loadBackups();
    const beforeUnload = (event: BeforeUnloadEvent) => {
      if (dirty) {
        event.preventDefault();
        event.returnValue = '';
      }
    };
    window.addEventListener('beforeunload', beforeUnload);
    return () => {
      window.removeEventListener('beforeunload', beforeUnload);
    };
  });

  function resetDraft() {
    if (server) applyServer(server);
    sim = null;
    lintWarnings = [];
    simKey = '';
    lintKey = '';
  }

  function newRule(): Rule {
    const existing = new Set(draftRules.map((rule) => rule.name));
    let index = 1;
    while (existing.has(`new-rule-${index}`)) index++;
    return {
      name: `new-rule-${index}`,
      description: null,
      enabled: true,
      priority: 100,
      action: 'monitor',
      log: true,
      match: {
        src_cidrs: [],
        dst_cidrs: [],
        ports: [],
        src_ports: [],
        transports: [],
        protocols: [],
        categories: [],
        sni: [],
        dns: [],
        direction: 'either',
        min_confidence: 0,
        max_confidence: null,
        min_bytes: null,
        min_duration_ms: null,
      },
    };
  }

  function addOpaqueMonitorRule() {
    let index = 1;
    let name = 'monitor-opaque-encrypted-streams';
    while (draftRules.some((rule) => rule.name === name)) {
      index++;
      name = `monitor-opaque-encrypted-streams-${index}`;
    }
    const rule = newRule();
    rule.name = name;
    rule.description = 'Experimental weak selector: monitor opaque encrypted TCP/UDP streams';
    rule.action = 'monitor';
    rule.log = true;
    rule.priority = 20;
    rule.match.protocols = ['opaque-encrypted-stream'];
    rule.match.categories = ['obfuscation'];
    rule.match.min_confidence = 0.15;
    rule.match.min_bytes = 512;
    draftRules = [...draftRules, rule];
    editor = { rule, isNew: false };
    toasts.ok(`Added draft monitor rule ${name}; simulate before applying`);
  }

  function addRule() {
    editor = { rule: newRule(), isNew: true };
  }

  function editRule(rule: Rule) {
    editor = { rule: cleanRule(rule), isNew: false };
  }

  function saveEditor(updated: Rule) {
    if (!editor) return;
    const originalName = editor.rule.name;
    const exists = draftRules.some(
      (rule) => rule.name === updated.name && (editor!.isNew || rule.name !== originalName),
    );
    if (exists) {
      toasts.error(`A rule named ${updated.name} already exists in the draft.`);
      return;
    }
    if (editor.isNew) {
      draftRules = [...draftRules, cleanRule(updated)];
    } else {
      draftRules = draftRules.map((rule) =>
        rule.name === originalName ? cleanRule(updated) : rule,
      );
    }
    editor = null;
  }

  function duplicateRule(rule: Rule) {
    let suffix = 1;
    let name = `${rule.name}-copy`;
    while (draftRules.some((item) => item.name === name)) {
      suffix++;
      name = `${rule.name}-copy-${suffix}`;
    }
    const copy = cleanRule(rule);
    copy.name = name;
    draftRules = [...draftRules, copy];
  }

  function removeRule(name: string) {
    draftRules = draftRules.filter((rule) => rule.name !== name);
  }

  function toggleRule(name: string) {
    draftRules = draftRules.map((rule) => (rule.name === name ? { ...rule, enabled: !rule.enabled } : rule));
  }

  function moveRule(name: string, direction: number) {
    draftRules = reorderRules(draftRules, name, direction);
  }

  function matchSummary(rule: Rule): string[] {
    const m = rule.match;
    const parts: string[] = [];
    if (m.src_cidrs.length) parts.push(`src ${m.src_cidrs.join(', ')}`);
    if (m.dst_cidrs.length) parts.push(`dst ${m.dst_cidrs.join(', ')}`);
    if (m.ports.length) parts.push(`ports ${m.ports.join(', ')}`);
    if (m.src_ports.length) parts.push(`sport ${m.src_ports.join(', ')}`);
    if (m.transports.length) parts.push(m.transports.join('/'));
    if (m.protocols.length) parts.push(m.protocols.join(', '));
    if (m.categories.length) parts.push(m.categories.join(', '));
    if (m.sni.length) parts.push(`sni ${m.sni.join(', ')}`);
    if (m.dns.length) parts.push(`dns ${m.dns.join(', ')}`);
    for (const key of fingerprintMatchers) {
      const values = m[key];
      if (values?.length) parts.push(`${fingerprintMatcherLabels[key]} ${values.join(', ')}`);
    }
    if (m.direction !== 'either') parts.push(m.direction);
    if (m.min_confidence > 0) parts.push(`conf ≥ ${Number(m.min_confidence.toFixed(2))}`);
    if (m.max_confidence !== null) parts.push(`conf ≤ ${Number(m.max_confidence.toFixed(2))}`);
    if (m.min_bytes !== null) parts.push(`bytes ≥ ${m.min_bytes}`);
    if (m.min_duration_ms !== null) parts.push(`ms ≥ ${m.min_duration_ms}`);
    return parts;
  }

  function simSourceLabel(source: string): string {
    switch (source) {
      case 'fixture':
        return 'fixture (synthetic sample capture)';
      case 'pcap_job':
        return 'PCAP Lab job';
      case 'recent_flows':
        return 'recent observed flows';
      default:
        return source;
    }
  }

  async function simulate() {
    simulating = true;
    sim = null;
    selectedSim = null;
    try {
      const result = await apiFetch<SimResult>('/api/v1/rules/simulate', {
        method: 'POST',
        body: JSON.stringify({
          rules: draftRules.map(cleanRule),
          policy: policyFromDraft(),
          monitor_confidence: monitor,
          detection_enabled: detectionEnabled,
          source: simSource,
          sample_id: simSource === 'fixture' ? simSample : undefined,
          job_id: simSource === 'pcap_job' ? simJob.trim() : undefined,
          limit: 200,
        }),
      });
      sim = result;
      simKey = simFullKey;
      lintWarnings = result.lint;
      lintKey = draftKey;
    } catch (err) {
      toasts.error(errorText(err, 'Simulation failed'));
    } finally {
      simulating = false;
    }
  }

  async function runLint() {
    try {
      const result = await apiFetch<{ warnings: LintWarning[] }>(
        '/api/v1/rules/lint',
        { method: 'POST', body: JSON.stringify({ rules: draftRules.map(cleanRule), allow_overrides: allowOverrides }) },
      );
      lintWarnings = result.warnings;
      lintKey = draftKey;
      toasts.ok(result.warnings.length ? `${result.warnings.length} lint warning(s)` : 'No lint warnings');
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Lint failed');
    }
  }

  async function applyDraft() {
    if (!server) return;
    saving = true;
    applyError = null;
    try {
      const result = await apiFetch<RulesPayload>('/api/v1/rules', {
        method: 'PUT',
        body: JSON.stringify({
          rules: draftRules.map(cleanRule),
          policy: policyFromDraft(),
          monitor_confidence: monitor,
          detection_enabled: detectionEnabled,
          expected_version: server.version,
        }),
      });
      lastOutcome = result.outcome ?? null;
      applyServer(result);
      confirmApply = false;
      sim = null;
      await loadBackups();
      toasts.ok(`Policy applied atomically at version ${result.version}`);
    } catch (err) {
      applyError = errorText(err, 'Could not apply policy');
      toasts.error(applyError);
    } finally {
      saving = false;
    }
  }

  async function restoreLastBackup() {
    if (!rollbackCandidate || rollbackBusy) return;
    const name = rollbackCandidate.name;
    rollbackBusy = true;
    try {
      const outcome = await apiFetch<{ version: number; restart_required: string[]; backup: string | null }>(
        `/api/v1/config/backups/${encodeURIComponent(name)}/restore`,
        { method: 'POST' },
      );
      lastOutcome = { version: outcome.version, restart_required: outcome.restart_required, backup: outcome.backup };
      rollbackCandidate = null;
      toasts.ok(`Restored configuration backup ${name}`);
      await Promise.all([load(true), loadBackups()]);
    } catch (err) {
      toasts.error(errorText(err, 'Restore failed'));
    } finally {
      rollbackBusy = false;
    }
  }

  const sortedRules = $derived([...draftRules].sort((a, b) => b.priority - a.priority));
  const serverByName = $derived(new Map((server?.rules ?? []).map((rule) => [rule.name, rule])));
  const visibleSimItems = $derived(
    (sim?.items ?? []).filter((item) => !simOnlyChanged || item.changed || item.rule_changed),
  );
  const actionCounts = $derived.by(() => {
    const counts: Record<string, number> = {};
    for (const rule of draftRules) counts[rule.action] = (counts[rule.action] ?? 0) + 1;
    return counts;
  });
  const actionSummary = $derived(
    Object.entries(actionCounts).map(([action, count]) => `${count} ${action}`).join(' · ') || 'no rules',
  );
  const findingScopeNote = $derived(
    catalog?.match_semantics?.finding_scoped ??
      'When protocols or categories are set, one finding must satisfy the protocol selector, category selector and min/max confidence together.',
  );
  const proxyCoverage = $derived(catalog?.proxy_coverage ?? []);
</script>

<div class="page-header">
  <div>
    <h2>Policies</h2>
    <p>Build label-only rules, simulate the draft against observed traffic or a capture, then apply atomically. Rules assign allow, log or monitor detection labels and never alter packets.</p>
  </div>
  <div class="page-actions">
    {#if server}<span class="badge plain">policy v{server.version}</span>{/if}
    <button class="btn" onclick={requestRefresh}><RefreshCw size={14} /> Refresh</button>
    <button class="btn ghost" onclick={() => router.navigate('system', { tab: 'config' })}><ArrowUpRight size={14} /> Raw config</button>
  </div>
</div>

{#if error}
  <div class="notice danger" style="margin-bottom: 14px"><span class="grow">{error}</span><button class="btn small" onclick={() => void load()}>Retry</button></div>
{/if}

{#if lastOutcome && lastOutcome.restart_required.length > 0}
  <div class="notice warn" style="margin-bottom: 14px">
    <TriangleAlert size={15} />
    <div class="grow">
      <strong>Policy applied.</strong> Restart required to apply: {lastOutcome.restart_required.join(', ')}. Restart Axion for API or limit changes.
    </div>
  </div>
{/if}

{#if loading && !server}
  <div class="panel"><div class="panel-body stack"><div class="skeleton" style="height: 34px"></div><div class="skeleton" style="height: 220px"></div></div></div>
{:else if server}
  <section class="panel">
    <div class="panel-head wrap-head">
      <div class="row wrap">
        <h3>Draft</h3>
        {#if dirty}<span class="badge warn"><span class="dirty-dot"></span> Unsaved changes</span>{:else}<span class="badge ok"><Check size={11} /> Matches active policy</span>{/if}
        <span class="muted small">{draftRules.length} rules · {actionSummary}</span>
      </div>
      <div class="row wrap">
        <button class="btn small" onclick={resetDraft} disabled={!dirty || saving}><RotateCcw size={13} /> Reset</button>
        <button class="btn small" onclick={() => void runLint()} disabled={saving} title="Validate draft rules without writing anything"><ShieldAlert size={13} /> Lint</button>
        <button class="btn small" onclick={() => void simulate()} disabled={simulating} title="Evaluate the draft in isolation without writing anything">
          {#if simulating}<span class="spinner"></span>{:else}<FlaskConical size={13} />{/if} Simulate
        </button>
        <button
          class="btn small outline"
          type="button"
          onclick={() => { if (latestBackup) rollbackCandidate = latestBackup; }}
          disabled={!latestBackup || rollbackBusy || !session.canManage}
          title={latestBackup ? `Restore latest backup ${latestBackup.name} (${formatDateTime(latestBackup.modified_ms)})` : backupsError ?? 'No configuration backups available yet'}
        >
          <RotateCcw size={13} /> Rollback backup
        </button>
        <a class="btn small ghost" href="#/system?tab=backups">All backups</a>
        <button class="btn primary small" onclick={() => (confirmApply = true)} disabled={!dirty || saving || !session.canManage}>
          <Zap size={13} /> Apply draft
        </button>
      </div>
    </div>
    {#if backupsError}
      <div class="panel-body" style="padding-bottom: 0"><div class="notice warn small"><TriangleAlert size={14} /><span>Backups unavailable: {backupsError}</span></div></div>
    {/if}
  </section>

  <section class="panel mt-16" aria-labelledby="detection-scope-title">
    <div class="panel-head wrap-head">
      <div>
        <h3 id="detection-scope-title">Detection scope &amp; proxy coverage</h3>
        <div class="sub">Detected protocol, suspected encrypted traffic and rule labels are distinct. Rules assign allow, log or monitor labels; capture is passive and never alters traffic.</div>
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
      <div class="row wrap">
        <button class="btn small outline" type="button" onclick={addOpaqueMonitorRule}>
          <Plus size={12} /> Add monitor rule for opaque encrypted streams
        </button>
        <span class="small muted">Experimental selector: starts as monitor; simulate before applying.</span>
      </div>
      <p class="hint">
        Real Xray/Shadowsocks traffic is encrypted at the proxy layer: passive analysis honestly reports the outer transport/TLS metadata and an ambiguous <span class="code-inline">opaque-encrypted-stream</span> observation where applicable. Rules only assign detection labels and never alter traffic.
      </p>
    </div>
  </section>

  <div class="grid side-main mt-16">
    <section class="panel">
      <div class="panel-head"><h3>Policy settings</h3></div>
      <div class="panel-body stack">
        <label class="checkbox">
          <input type="checkbox" bind:checked={allowOverrides} />
          allow_overrides — evaluate ALLOW rules first
        </label>
        <div class="field">
          <label for="policy-allowlist">Global allowlist CIDRs</label>
          <textarea id="policy-allowlist" class="textarea mono" style="min-height: 76px" bind:value={allowlist} placeholder="10.0.0.0/8"></textarea>
        </div>
        <hr />
        <div class="form-grid">
          <div class="field">
            <label for="policy-monitor">Monitor threshold</label>
            <input id="policy-monitor" class="input" type="number" min="0" max="1" step="0.01" bind:value={monitor} />
          </div>
        </div>
        <label class="checkbox">
          <input type="checkbox" bind:checked={detectionEnabled} />
          Detection heuristics and built-in monitor threshold enabled
        </label>
        <p class="hint">Rules assign label-only allow/log/monitor actions. Unmatched traffic defaults to allow with no event. When detection is enabled, proxy findings at or above the monitor threshold produce a built-in monitor label. {findingScopeNote}</p>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <div>
          <h3>Rule order</h3>
          <div class="sub">Highest priority first · ALLOW rules run before others when allow_overrides is on</div>
        </div>
        <button class="btn primary small" onclick={addRule}><Plus size={13} /> Add rule</button>
      </div>
      <div class="table-wrap">
        <table class="data">
          <thead>
            <tr><th>On</th><th>Rule</th><th>Action</th><th class="right">Hits</th><th class="right">Actions</th></tr>
          </thead>
          <tbody>
            {#if sortedRules.length === 0}
              <tr><td colspan="5" class="empty-row"><EmptyState title="No rules" message="This policy uses only the default allow and built-in monitor threshold. Add a rule to match protocols, hosts, ports or categories." /></td></tr>
            {:else}
              {#each sortedRules as rule (rule.name)}
                {@const active = serverByName.get(rule.name)}
                <tr>
                  <td><input type="checkbox" checked={rule.enabled} onchange={() => toggleRule(rule.name)} aria-label={`Enable ${rule.name}`} /></td>
                  <td>
                    <div class="row wrap">
                      <span class="badge plain">P{rule.priority}</span>
                      <span class="strong">{rule.name}</span>
                      {#if !rule.enabled}<span class="badge">disabled</span>{/if}
                    </div>
                    {#if rule.description}<div class="muted small mt-4">{rule.description}</div>{/if}
                    {#if rule.expires_ms}
                      <div class="small mt-4">
                        {#if rule.expires_ms <= Date.now()}
                          <span class="badge warn">expired</span>
                        {:else}
                          <span class="badge info">time-limited</span>
                        {/if}
                        <span class="muted">until {formatDateTime(rule.expires_ms)}</span>
                      </div>
                    {/if}
                    <div class="mt-8">
                      {#if matchSummary(rule).length === 0}
                        <span class="pill heuristic">matches all traffic</span>
                      {:else}
                        {#each matchSummary(rule).slice(0, 6) as part}<span class="pill">{part}</span>{/each}
                        {#if matchSummary(rule).length > 6}<span class="faint small">+{matchSummary(rule).length - 6}</span>{/if}
                      {/if}
                    </div>
                  </td>
                  <td><span class="pill {rule.action}">{rule.action}</span></td>
                  <td class="num" title={active?.last_hit_ms ? `Last matched ${formatDateTime(active.last_hit_ms)}` : 'No matches since policy load'}>
                    {active?.hits ?? 0}
                  </td>
                  <td>
                    <div class="row rule-actions" style="justify-content: flex-end">
                      <button class="btn ghost icon small" title="Move up" aria-label={`Move ${rule.name} up`} onclick={() => moveRule(rule.name, 1)}>↑</button>
                      <button class="btn ghost icon small" title="Move down" aria-label={`Move ${rule.name} down`} onclick={() => moveRule(rule.name, -1)}>↓</button>
                      <button class="btn ghost icon small" title="Edit rule" aria-label={`Edit ${rule.name}`} onclick={() => editRule(rule)}><Pencil size={13} /></button>
                      <button class="btn ghost icon small" title="Duplicate rule" aria-label={`Duplicate ${rule.name}`} onclick={() => duplicateRule(rule)}><Copy size={13} /></button>
                      <button class="btn ghost icon small" title="Delete rule" aria-label={`Delete ${rule.name}`} onclick={() => removeRule(rule.name)}><Trash2 size={13} /></button>
                    </div>
                  </td>
                </tr>
              {/each}
            {/if}
          </tbody>
        </table>
      </div>
    </section>
  </div>

  {#if lintWarnings.length > 0}
    <section class="panel mt-16">
      <div class="panel-head">
        <h3>Lint warnings</h3>
        <span class="muted small">{lintWarnings.length}{#if lintStale} · draft changed{/if}</span>
      </div>
      <div class="panel-body stack tight">
        {#if lintStale}
          <div class="notice info"><TriangleAlert size={14} /><span>Draft changed since lint ran. Run Lint again for current warnings.</span></div>
        {/if}
        {#each lintWarnings as warning, index (warning.rule + index)}
          <div class="notice {warning.severity === 'warning' ? 'warn' : 'info'}">
            <TriangleAlert size={14} />
            <span><span class="mono">{warning.rule}</span> - {warning.message}</span>
          </div>
        {/each}
      </div>
    </section>
  {/if}

  <section class="panel mt-16">
    <div class="panel-head wrap-head">
      <div>
        <h3>Simulate before applying</h3>
        <div class="sub">Run the draft over retained flows, an embedded fixture or a completed PCAP Lab job. Nothing is written; compare label changes before applying.</div>
      </div>
      <button class="btn primary small" onclick={() => void simulate()} disabled={simulating}>
        {#if simulating}<span class="spinner"></span>{/if} Run simulation
      </button>
    </div>
    <div class="panel-body">
      <div class="form-grid">
        <div class="field">
          <label for="sim-source">Traffic source</label>
          <select id="sim-source" class="select" bind:value={simSource}>
            <option value="recent_flows">Recent observed flows</option>
            <option value="fixture">Embedded sample capture (synthetic)</option>
            <option value="pcap_job">PCAP Lab job</option>
          </select>
        </div>
        {#if simSource === 'fixture'}
          <div class="field">
            <label for="sim-sample">Sample capture</label>
            <select id="sim-sample" class="select" bind:value={simSample}>
              <option value="benign-tls">Normal HTTPS</option>
              <option value="benign-http">Normal HTTP</option>
              <option value="benign-dns">Normal DNS</option>
              <option value="fragmented-dns">Fragmented DNS</option>
              <option value="proxy-socks5">SOCKS5 proxy</option>
              <option value="proxy-http-connect">HTTP CONNECT proxy</option>
              <option value="proxy-vless">Plaintext VLESS</option>
              <option value="proxy-trojan">Plaintext Trojan</option>
            </select>
          </div>
        {:else if simSource === 'pcap_job'}
          <div class="field">
            <label for="sim-job">Completed PCAP job ID</label>
            <input id="sim-job" class="input mono" bind:value={simJob} placeholder="Paste an ID from PCAP Lab" />
          </div>
        {:else}
          <div class="field">
            <span class="label">Window</span>
            <div class="hint" style="padding-top: 8px">Up to 200 currently retained flows. This is a sample, not a prediction.</div>
          </div>
        {/if}
      </div>
      {#if sim}
        {#if simStale}
          <div class="notice warn mt-16">
            <TriangleAlert size={14} />
            <span>Draft changed since this simulation ran. Run simulation again to compare the current draft.</span>
          </div>
        {/if}
        <div class="notice info mt-16">
          Evaluated <strong>{sim.evaluated}</strong> flows · <strong>{sim.changed}</strong> label changes · <strong>{sim.rule_changed}</strong> rule changes
          {#if sim.truncated}<span> · showing the first 200</span>{/if}
          {#if sim.changed > 0}<span> · nothing has been applied yet</span>{/if}
        </div>
        {#if preview && preview.affectedCount > 0}
          <div class="sim-groups mt-12">
            <div class="card">
              <div class="kpi-label">By label change</div>
              {#if preview.actionChanges.length === 0}
                <p class="small muted mt-8">No label changes.</p>
              {:else}
                <div class="stack tight mt-8">
                  {#each preview.actionChanges as group (group.key)}
                    <div class="group-row">
                      <span class="pill {group.items[0]?.candidate.action ?? ''}">{group.label}</span>
                      <span class="small mono">{group.count} flow{group.count === 1 ? '' : 's'}</span>
                    </div>
                  {/each}
                </div>
              {/if}
            </div>
            <div class="card">
              <div class="kpi-label">By rule change</div>
              {#if preview.ruleChanges.length === 0}
                <p class="small muted mt-8">No rule changes.</p>
              {:else}
                <div class="stack tight mt-8">
                  {#each preview.ruleChanges.slice(0, 8) as group (group.key)}
                    <div class="group-row">
                      <span class="mono small">{group.label}</span>
                      <span class="small mono">{group.count} flow{group.count === 1 ? '' : 's'}</span>
                    </div>
                  {/each}
                  {#if preview.ruleChanges.length > 8}<span class="small muted">+{preview.ruleChanges.length - 8} more rule changes</span>{/if}
                </div>
              {/if}
            </div>
            <div class="card">
              <div class="kpi-label">By service</div>
              {#if preview.services.length === 0}
                <p class="small muted mt-8">No affected services.</p>
              {:else}
                <div class="stack tight mt-8">
                  {#each preview.services.slice(0, 8) as group (group.key)}
                    <div class="group-row">
                      <span class="mono small wrap-any">{group.label}</span>
                      <span class="small mono">{group.count} flow{group.count === 1 ? '' : 's'}</span>
                    </div>
                  {/each}
                  {#if preview.services.length > 8}<span class="small muted">+{preview.services.length - 8} more services</span>{/if}
                </div>
              {/if}
            </div>
          </div>
        {/if}
        <div class="row between mt-12 wrap">
          <label class="checkbox"><input type="checkbox" bind:checked={simOnlyChanged} /> Show only changed labels or rules</label>
          <span class="muted small">Source: {simSourceLabel(sim.source)}</span>
        </div>
        {#if visibleSimItems.length === 0}
          <div class="empty-state" style="padding: 22px">
            <p>{sim.items.length === 0 ? 'No flows were available to evaluate.' : 'The draft produces the same labels as the active policy for these flows.'}</p>
          </div>
        {:else}
          <div class="table-wrap mt-12" style="border: 1px solid var(--line); border-radius: 8px">
            <table class="data">
              <thead><tr><th>Flow</th><th>Signals</th><th>Active label</th><th>Draft label</th><th>Changed</th></tr></thead>
              <tbody>
                {#each visibleSimItems.slice(0, 60) as item (item.flow.id + '-' + (item.candidate.matched_rule ?? 'default'))}
                  <tr
                    class="clickable"
                    tabindex="0"
                    role="button"
                    aria-label={`Open simulation detail for flow ${item.flow.id}`}
                    onclick={() => (selectedSim = item)}
                    onkeydown={(event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); selectedSim = item; } }}
                  >
                    <td><div class="mono small">{item.flow.client} → {item.flow.server}</div><div class="muted small">#{item.flow.id} · {item.flow.protocol}</div></td>
                    <td>
                      {#each item.flow.protocols.slice(0, 3) as protocol}<span class="pill">{protocol}</span>{/each}
                      {#if item.flow.sni}<div class="mono small muted">{item.flow.sni}</div>{/if}
                      {#if item.flow.findings?.length}
                        {@const strongest = item.flow.findings[0]}
                        <div class="small muted mt-4">
                          {strongest.protocol} · confidence {percent(strongest.confidence)} · {strongest.evidence?.[0] ?? strongest.category}
                        </div>
                      {/if}
                    </td>
                    <td><span class="pill {item.current.action}">{item.current.action}</span><div class="mono small muted">{item.current.matched_rule ?? 'default'}</div></td>
                    <td><span class="pill {item.candidate.action}">{item.candidate.action}</span><div class="mono small muted">{item.candidate.matched_rule ?? 'default'}</div></td>
                    <td>
                      {#if item.changed}<span class="badge warn">label</span>{/if}
                      {#if item.rule_changed && !item.changed}<span class="badge info">rule</span>{/if}
                      {#if !item.changed && !item.rule_changed}<span class="muted">-</span>{/if}
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
          {#if visibleSimItems.length > 60}
            <div class="notice info small mt-8" role="status">
              <span>Showing the first 60 of {visibleSimItems.length} affected flows. Grouped counts above cover all {visibleSimItems.length}; narrow the draft or source to inspect specific flows.</span>
            </div>
          {/if}
        {/if}
        <details class="mt-12">
          <summary class="muted small" style="cursor: pointer">What this does not prove</summary>
          <ul class="stack tight small muted mt-8">
            {#each sim.what_this_does_not_prove as item}<li>{item}</li>{/each}
          </ul>
        </details>
      {:else}
        <p class="muted small mt-16">Choose a source and run a simulation. The draft is evaluated in isolation with the same compiled rule engine used for live traffic, then grouped by label change, rule change and service.</p>
      {/if}
    </div>
  </section>
{/if}

{#if confirmRefresh}
  <Modal title="Discard unsaved draft changes?" onclose={() => (confirmRefresh = false)}>
    <div class="stack">
      <p>The policy draft has unsaved edits. Refreshing reloads the active policy from the server and discards those edits.</p>
      <div class="row between">
        <button class="btn" type="button" onclick={() => (confirmRefresh = false)}>Keep editing</button>
        <button class="btn danger" type="button" onclick={reloadAll}>Discard and refresh</button>
      </div>
    </div>
  </Modal>
{/if}

{#if editor}
  <RuleEditor rule={editor.rule} isNew={editor.isNew} {catalog} onsave={saveEditor} onclose={() => (editor = null)} />
{/if}

{#if selectedSim}
  <Modal title={`Simulation detail · ${decisionQuestion(selectedSim.candidate.action)}`} onclose={() => (selectedSim = null)} width="wide">
    <div class="row wrap between">
      <div class="mono small">{selectedSim.flow.client} → {selectedSim.flow.server}</div>
      <div class="row">
        <span class="pill {selectedSim.current.action}">active: {selectedSim.current.action}</span>
        <span class="pill {selectedSim.candidate.action}">draft: {selectedSim.candidate.action}</span>
      </div>
    </div>
    <p class="muted small mt-8">Draft: {selectedSim.candidate.reason}</p>
    <div class="row wrap mt-8">
      <span class="small muted">Transport: <span class="mono">{selectedSim.flow.transport ?? selectedSim.flow.protocol}</span> · confidence {percent(selectedSim.flow.confidence)}</span>
    </div>
    {#if selectedSim.flow.findings?.length}
      <div class="section-title">Findings and evidence</div>
      <div class="stack tight">
        {#each selectedSim.flow.findings as finding}
          <div class="card">
            <div class="row wrap">
              <span class="pill">{finding.protocol}</span>
              <span class="badge plain">{finding.category}</span>
              <span class="mono small">confidence {percent(finding.confidence)}</span>
              {#if finding.evidence_strength}<span class="small muted">{finding.evidence_strength}</span>{/if}
            </div>
            {#if finding.evidence?.length}
              <ul class="stack tight small mt-4">
                {#each finding.evidence as item}<li>{item}</li>{/each}
              </ul>
            {/if}
            {#if finding.limitation}<p class="hint mt-4">{finding.limitation}</p>{/if}
          </div>
        {/each}
      </div>
    {/if}
    <div class="section-title">Draft trace</div>
    <TraceStepList steps={selectedSim.candidate_trace} />
  </Modal>
{/if}

{#if confirmApply && server}
  <Modal title="Apply draft policy" onclose={() => (confirmApply = false)}>
    <div class="stack">
      <p>Apply this draft atomically? The configuration file is backed up, the draft is validated and compiled, and the previous policy stays active if anything fails.</p>
      <div class="card">
        <dl class="kv">
          <dt>Rule count</dt><dd>{draftRules.length}</dd>
          <dt>Actions</dt><dd>{Object.entries(actionCounts).map(([action, count]) => `${count} ${action}`).join(' · ') || 'none'}</dd>
          <dt>Allow overrides</dt><dd>{allowOverrides ? 'enabled' : 'disabled'}</dd>
          <dt>Thresholds</dt><dd>monitor {monitor} · detection {detectionEnabled ? 'enabled' : 'disabled'}</dd>
        </dl>
      </div>
      {#if !sim || simStale}
        <div class="notice warn"><TriangleAlert size={14} /><span>This draft has not been simulated (or changed since the last simulation). Run Simulate to compare label changes before applying.</span></div>
      {/if}
      {#if applyError}
        <div class="notice danger" role="alert"><TriangleAlert size={14} /><span>{applyError}</span></div>
      {/if}
      <div class="row between">
        <button class="btn" onclick={() => (confirmApply = false)} disabled={saving}>Cancel</button>
        <button class="btn primary" onclick={() => void applyDraft()} disabled={saving}>
          {#if saving}<span class="spinner"></span>{/if} Apply policy
        </button>
      </div>
    </div>
  </Modal>
{/if}

{#if rollbackCandidate}
  <Modal title="Rollback to last configuration backup?" onclose={() => (rollbackBusy ? undefined : (rollbackCandidate = null))}>
    <div class="stack">
      <p>
        Restore <span class="mono">{rollbackCandidate.name}</span>
        ({formatBytes(rollbackCandidate.size)}, {formatDateTime(rollbackCandidate.modified_ms)})?
        The current configuration is backed up first and the restored file is validated before it is applied.
      </p>
      <div class="notice warn small">
        <TriangleAlert size={14} />
        <span>This restores the whole config file — rules, thresholds, API token state and policy settings together. Use System → Backups to pick an older backup.</span>
      </div>
      <div class="row between">
        <button class="btn" type="button" onclick={() => (rollbackCandidate = null)} disabled={rollbackBusy}>Cancel</button>
        <button class="btn primary" type="button" onclick={() => void restoreLastBackup()} disabled={rollbackBusy}>
          {#if rollbackBusy}<span class="spinner"></span>{/if}
          Restore backup
        </button>
      </div>
    </div>
  </Modal>
{/if}

<style>
  .wrap-head {
    flex-wrap: wrap;
  }
  .sim-groups {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 12px;
  }
  .group-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .mt-4 { margin-top: 4px; }
  @media (max-width: 1180px) {
    .sim-groups { grid-template-columns: minmax(0, 1fr); }
  }
</style>
