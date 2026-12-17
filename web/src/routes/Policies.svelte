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
  import type {
    Action,
    Catalog,
    MatchConfig,
    PolicyConfig,
    Rule,
    RulesPayload,
    Rule as RuleType,
    TraceStep,
  } from '../lib/types';
  import { actionTone, formatDateTime, percent, titleCase } from '../lib/format';

  interface SimItem {
    flow: {
      id: number;
      client: string;
      server: string;
      protocol: string;
      protocols: string[];
      sni: string | null;
      confidence: number;
      bytes: number;
      current_action: string;
      current_blocked: boolean;
    };
    current: { action: string; matched_rule: string | null; reason: string; log: boolean };
    candidate: { action: string; matched_rule: string | null; reason: string; log: boolean };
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
    lint: { rule: string; severity: string; message: string }[];
    candidate: {
      rule_count: number;
      allow_overrides: boolean;
      default_action: string;
      auto_block_confidence: number;
      monitor_confidence: number;
    };
    what_this_does_not_prove: string[];
  }

  let server = $state<RulesPayload | null>(null);
  let catalog = $state<Catalog | null>(null);
  let draftRules = $state<Rule[]>([]);
  let defaultAction = $state<Action>('allow');
  let allowOverrides = $state(true);
  let allowlist = $state('');
  let blocklist = $state('');
  let autoBlock = $state(0.92);
  let monitor = $state(0.5);
  let detectionEnabled = $state(true);
  let baseline = $state('');
  let loading = $state(true);
  let error = $state<string | null>(null);
  let saving = $state(false);
  let simulating = $state(false);
  let editor = $state<{ rule: Rule; isNew: boolean } | null>(null);
  let confirmApply = $state(false);
  let sim = $state<SimResult | null>(null);
  let simSource = $state<'recent_flows' | 'fixture' | 'pcap_job'>('recent_flows');
  let simSample = $state('benign-tls');
  let simJob = $state('');
  let simOnlyChanged = $state(true);
  let selectedSim = $state<SimItem | null>(null);
  let lintWarnings = $state<{ rule: string; severity: string; message: string }[]>([]);
  let lastOutcome = $state<RulesPayload['outcome'] | null>(null);

  function cleanRule(rule: Rule): Rule {
    return {
      name: rule.name,
      description: rule.description ?? null,
      enabled: rule.enabled,
      priority: rule.priority,
      action: rule.action,
      log: rule.log,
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
        direction: rule.match?.direction ?? 'either',
        min_confidence: rule.match?.min_confidence ?? 0,
        max_confidence: rule.match?.max_confidence ?? null,
        min_bytes: rule.match?.min_bytes ?? null,
        min_duration_ms: rule.match?.min_duration_ms ?? null,
      },
    };
  }

  function serializeDraft() {
    return JSON.stringify({
      rules: draftRules.map(cleanRule),
      policy: {
        default_action: defaultAction,
        allow_overrides: allowOverrides,
        allowlist_cidrs: allowlist.split(/[\n,]/).map((s) => s.trim()).filter(Boolean),
        blocklist_cidrs: blocklist.split(/[\n,]/).map((s) => s.trim()).filter(Boolean),
      },
      thresholds: { auto_block_confidence: autoBlock, monitor_confidence: monitor, detection_enabled: detectionEnabled },
    });
  }

  const dirty = $derived(server !== null && serializeDraft() !== baseline);

  function applyServer(payload: RulesPayload) {
    server = payload;
    draftRules = payload.rules.map((rule) => cleanRule(rule));
    defaultAction = payload.policy.default_action;
    allowOverrides = payload.policy.allow_overrides;
    allowlist = payload.policy.allowlist_cidrs.join('\n');
    blocklist = payload.policy.blocklist_cidrs.join('\n');
    autoBlock = payload.thresholds.auto_block_confidence;
    monitor = payload.thresholds.monitor_confidence;
    detectionEnabled = payload.thresholds.detection_enabled;
    baseline = JSON.stringify({
      rules: draftRules,
      policy: {
        default_action: defaultAction,
        allow_overrides: allowOverrides,
        allowlist_cidrs: payload.policy.allowlist_cidrs,
        blocklist_cidrs: payload.policy.blocklist_cidrs,
      },
      thresholds: { auto_block_confidence: autoBlock, monitor_confidence: monitor, detection_enabled: detectionEnabled },
    });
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

  onMount(() => void load());

  function resetDraft() {
    if (server) applyServer(server);
    sim = null;
    lintWarnings = [];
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

  function addRule() {
    const rule = newRule();
    draftRules = [...draftRules, rule];
    editor = { rule, isNew: true };
  }

  function editRule(rule: Rule) {
    editor = { rule: cleanRule(rule), isNew: false };
  }

  function saveEditor(updated: Rule) {
    if (!editor) return;
    const exists = draftRules.some((rule) => rule.name === updated.name && rule.name !== editor!.rule.name);
    if (exists) {
      toasts.error(`A rule named ${updated.name} already exists in the draft.`);
      return;
    }
    if (editor.isNew) {
      draftRules = draftRules.map((rule) => (rule.name === editor!.rule.name ? updated : rule));
    } else {
      draftRules = draftRules.map((rule) => (rule === editor!.rule || rule.name === editor!.rule.name ? updated : rule));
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
    const sorted = [...draftRules].sort((a, b) => b.priority - a.priority);
    const index = sorted.findIndex((rule) => rule.name === name);
    const target = index + direction;
    if (index < 0 || target < 0 || target >= sorted.length) return;
    const priorities = sorted.map((rule) => rule.priority);
    // Swap the priority values only when adjacent priorities differ; otherwise
    // nudge them so the intended order takes effect.
    const [a, b] = [sorted[index], sorted[target]];
    if (a.priority === b.priority) {
      a.priority += direction;
    } else {
      [a.priority, b.priority] = [b.priority, a.priority];
    }
    draftRules = draftRules.map((rule) => ({ ...rule }));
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
    if (m.direction !== 'either') parts.push(m.direction);
    if (m.min_confidence > 0) parts.push(`conf ≥ ${m.min_confidence}`);
    if (m.max_confidence !== null) parts.push(`conf ≤ ${m.max_confidence}`);
    if (m.min_bytes !== null) parts.push(`bytes ≥ ${m.min_bytes}`);
    if (m.min_duration_ms !== null) parts.push(`ms ≥ ${m.min_duration_ms}`);
    return parts;
  }

  function policyFromDraft(): PolicyConfig {
    return {
      default_action: defaultAction,
      allow_overrides: allowOverrides,
      allowlist_cidrs: allowlist.split(/[\n,]/).map((s) => s.trim()).filter(Boolean),
      blocklist_cidrs: blocklist.split(/[\n,]/).map((s) => s.trim()).filter(Boolean),
    };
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
          auto_block_confidence: autoBlock,
          monitor_confidence: monitor,
          source: simSource,
          sample_id: simSource === 'fixture' ? simSample : undefined,
          job_id: simSource === 'pcap_job' ? simJob.trim() : undefined,
          limit: 200,
        }),
      });
      sim = result;
      lintWarnings = result.lint;
    } catch (err) {
      const apiErr = err as { message?: string; details?: { issues?: unknown[] } };
      const details = apiErr.details?.issues;
      if (Array.isArray(details) && details.length) {
        toasts.error(details.map((issue: any) => `${issue.field}: ${issue.message}`).join(' · '));
      } else {
        toasts.error(err instanceof Error ? err.message : 'Simulation failed');
      }
    } finally {
      simulating = false;
    }
  }

  async function runLint() {
    try {
      const result = await apiFetch<{ warnings: { rule: string; severity: string; message: string }[] }>(
        '/api/v1/rules/lint',
        { method: 'POST', body: JSON.stringify({ rules: draftRules.map(cleanRule), allow_overrides: allowOverrides }) },
      );
      lintWarnings = result.warnings;
      toasts.ok(result.warnings.length ? `${result.warnings.length} lint warning(s)` : 'No lint warnings');
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Lint failed');
    }
  }

  async function applyDraft() {
    if (!server) return;
    saving = true;
    try {
      const result = await apiFetch<RulesPayload>('/api/v1/rules', {
        method: 'PUT',
        body: JSON.stringify({
          rules: draftRules.map(cleanRule),
          policy: policyFromDraft(),
          auto_block_confidence: autoBlock,
          monitor_confidence: monitor,
          detection_enabled: detectionEnabled,
          expected_version: server.version,
        }),
      });
      lastOutcome = result.outcome ?? null;
      applyServer(result);
      confirmApply = false;
      sim = null;
      toasts.ok(`Policy applied atomically at version ${result.version}`);
    } catch (err) {
      const apiErr = err as { message?: string; details?: { issues?: unknown[]; current_version?: number } };
      if (Array.isArray(apiErr.details?.issues)) {
        toasts.error(apiErr.details.issues.map((issue: any) => `${issue.field}: ${issue.message}`).join(' · '));
      } else {
        toasts.error(err instanceof Error ? err.message : 'Could not apply policy');
      }
    } finally {
      saving = false;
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
  const blockedRules = $derived(draftRules.filter((rule) => rule.action === 'drop' || rule.action === 'reject').length);
</script>

<div class="page-header">
  <div>
    <h2>Policies</h2>
    <p>Build rules, simulate the draft against observed traffic or a fixture, then apply atomically. Invalid drafts are rejected and the live policy stays in place.</p>
  </div>
  <div class="page-actions">
    {#if server}<span class="badge plain">policy v{server.version}</span>{/if}
    <button class="btn" onclick={() => void load()}><RefreshCw size={14} /> Refresh</button>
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
      <strong>Policy applied.</strong> Restart required to apply: {lastOutcome.restart_required.join(', ')}. Use Capture &amp; Enforcement for the data path, and restart Axion for API or limit changes.
    </div>
  </div>
{/if}

{#if loading && !server}
  <div class="panel"><div class="panel-body stack"><div class="skeleton" style="height: 34px"></div><div class="skeleton" style="height: 220px"></div></div></div>
{:else if server}
  <section class="panel">
    <div class="panel-head">
      <div class="row wrap">
        <h3>Draft</h3>
        {#if dirty}<span class="badge warn"><span class="dirty-dot"></span> Unsaved changes</span>{:else}<span class="badge ok"><Check size={11} /> Matches active policy</span>{/if}
        <span class="muted small">{draftRules.length} rules · {blockedRules} blocking · default {defaultAction}</span>
      </div>
      <div class="row wrap">
        <button class="btn small" onclick={resetDraft} disabled={!dirty || saving}><RotateCcw size={13} /> Reset</button>
        <button class="btn small" onclick={() => void runLint()} disabled={!session.canManage || saving}><ShieldAlert size={13} /> Lint</button>
        <button class="btn small" onclick={() => void simulate()} disabled={simulating || !session.canManage} title={!session.canManage ? 'Unlock management to simulate' : ''}>
          {#if simulating}<span class="spinner"></span>{:else}<FlaskConical size={13} />{/if} Simulate
        </button>
        <button class="btn primary small" onclick={() => (confirmApply = true)} disabled={!dirty || saving || !session.canManage}>
          <Zap size={13} /> Apply draft
        </button>
      </div>
    </div>
    {#if !session.canManage}
      <div class="panel-body"><div class="notice info"><TriangleAlert size={14} /> Policy editing and simulation require an unlocked management session.</div></div>
    {/if}
  </section>

  <div class="grid side-main mt-16">
    <section class="panel">
      <div class="panel-head"><h3>Policy settings</h3></div>
      <div class="panel-body stack">
        <div class="field">
          <label for="policy-default">Default action when nothing matches</label>
          <select id="policy-default" class="select" bind:value={defaultAction}>
            <option value="allow">allow</option>
            <option value="monitor">monitor</option>
            <option value="log">log</option>
            <option value="drop">drop</option>
          </select>
        </div>
        <label class="checkbox">
          <input type="checkbox" bind:checked={allowOverrides} />
          allow_overrides — evaluate ALLOW rules first
        </label>
        <div class="field">
          <label for="policy-allowlist">Global allowlist CIDRs</label>
          <textarea id="policy-allowlist" class="textarea mono" style="min-height: 76px" bind:value={allowlist} placeholder="10.0.0.0/8"></textarea>
        </div>
        <div class="field">
          <label for="policy-blocklist">Global blocklist CIDRs</label>
          <textarea id="policy-blocklist" class="textarea mono" style="min-height: 76px" bind:value={blocklist} placeholder="203.0.113.0/24"></textarea>
        </div>
        <hr />
        <div class="form-grid">
          <div class="field">
            <label for="policy-auto">Auto-block threshold</label>
            <input id="policy-auto" class="input" type="number" min="0" max="1" step="0.01" bind:value={autoBlock} />
          </div>
          <div class="field">
            <label for="policy-monitor">Monitor threshold</label>
            <input id="policy-monitor" class="input" type="number" min="0" max="1" step="0.01" bind:value={monitor} />
          </div>
        </div>
        <label class="checkbox">
          <input type="checkbox" bind:checked={detectionEnabled} />
          Detection heuristics and built-in thresholds enabled
        </label>
        <p class="hint">Only direct decoded proxy evidence can auto-block at the auto-block threshold. Transport and obfuscation heuristics never auto-block on their own.</p>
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
            <tr><th>On</th><th>Priority</th><th>Rule</th><th>Action</th><th>Match</th><th class="right">Hits</th><th class="right">Actions</th></tr>
          </thead>
          <tbody>
            {#if sortedRules.length === 0}
              <tr><td colspan="7" class="empty-row"><EmptyState title="No rules" message="This policy uses only thresholds and the default action. Add a rule to match protocols, hosts, ports or categories." /></td></tr>
            {:else}
              {#each sortedRules as rule (rule.name)}
                {@const active = serverByName.get(rule.name)}
                <tr>
                  <td><input type="checkbox" checked={rule.enabled} onchange={() => toggleRule(rule.name)} aria-label={`Enable ${rule.name}`} /></td>
                  <td class="num">{rule.priority}</td>
                  <td>
                    <div class="strong">{rule.name}</div>
                    {#if rule.description}<div class="muted small">{rule.description}</div>{/if}
                    {#if !rule.enabled}<span class="badge">disabled</span>{/if}
                  </td>
                  <td><span class="pill {rule.action}">{rule.action}</span></td>
                  <td>
                    {#if matchSummary(rule).length === 0}
                      <span class="pill heuristic">matches all traffic</span>
                    {:else}
                      {#each matchSummary(rule).slice(0, 4) as part}<span class="pill">{part}</span>{/each}
                      {#if matchSummary(rule).length > 4}<span class="faint small">+{matchSummary(rule).length - 4}</span>{/if}
                    {/if}
                  </td>
                  <td class="num" title={active?.last_hit_ms ? `Last matched ${formatDateTime(active.last_hit_ms)}` : 'No matches since policy load'}>
                    {active?.hits ?? 0}
                  </td>
                  <td>
                    <div class="row" style="justify-content: flex-end">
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
      <div class="panel-head"><h3>Lint warnings</h3><span class="muted small">{lintWarnings.length}</span></div>
      <div class="panel-body stack tight">
        {#each lintWarnings as warning, index (warning.rule + index)}
          <div class="notice {warning.severity === 'warning' ? 'warn' : 'info'}">
            <TriangleAlert size={14} />
            <span><span class="mono">{warning.rule}</span> — {warning.message}</span>
          </div>
        {/each}
      </div>
    </section>
  {/if}

  <section class="panel mt-16">
    <div class="panel-head">
      <div>
        <h3>Stimulate before applying</h3>
        <div class="sub">Run the draft over retained flows, an embedded fixture or a completed PCAP Lab job. Nothing is written.</div>
      </div>
      <button class="btn primary small" onclick={() => void simulate()} disabled={simulating || !session.canManage}>
        {#if simulating}<span class="spinner"></span>{/if} Run simulation
      </button>
    </div>
    <div class="panel-body">
      <div class="form-grid">
        <div class="field">
          <label for="sim-source">Traffic source</label>
          <select id="sim-source" class="select" bind:value={simSource}>
            <option value="recent_flows">Recent observed flows</option>
            <option value="fixture">Embedded sample capture</option>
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
        <div class="notice info mt-16">
          Evaluated <strong>{sim.evaluated}</strong> flows · <strong>{sim.changed}</strong> action changes · <strong>{sim.rule_changed}</strong> rule changes
          {#if sim.truncated}<span> · showing the first 200</span>{/if}
          {#if sim.changed > 0}<span> · nothing has been applied yet</span>{/if}
        </div>
        <div class="row between mt-12">
          <label class="checkbox"><input type="checkbox" bind:checked={simOnlyChanged} /> Show only changed verdicts or rules</label>
          <span class="muted small">Source: {sim.source}</span>
        </div>
        {#if visibleSimItems.length === 0}
          <div class="empty-state" style="padding: 22px">
            <p>{sim.items.length === 0 ? 'No flows were available to evaluate.' : 'The draft produces the same decisions as the active policy for these flows.'}</p>
          </div>
        {:else}
          <div class="table-wrap mt-12" style="border: 1px solid var(--line); border-radius: 8px">
            <table class="data">
              <thead><tr><th>Flow</th><th>Signals</th><th>Active policy</th><th>Draft policy</th><th>Changed</th></tr></thead>
              <tbody>
                {#each visibleSimItems.slice(0, 60) as item (item.flow.id + '-' + item.candidate.matched_rule)}
                  <tr class="clickable" onclick={() => (selectedSim = item)}>
                    <td><div class="mono small">{item.flow.client} → {item.flow.server}</div><div class="muted small">#{item.flow.id} · {item.flow.protocol}</div></td>
                    <td>
                      {#each item.flow.protocols.slice(0, 3) as protocol}<span class="pill">{protocol}</span>{/each}
                      {#if item.flow.sni}<div class="mono small muted">{item.flow.sni}</div>{/if}
                    </td>
                    <td><span class="pill {item.current.action}">{item.current.action}</span><div class="mono small muted">{item.current.matched_rule ?? 'default'}</div></td>
                    <td><span class="pill {item.candidate.action}">{item.candidate.action}</span><div class="mono small muted">{item.candidate.matched_rule ?? 'default'}</div></td>
                    <td>{#if item.changed}<span class="badge warn">action</span>{/if}{#if item.rule_changed && !item.changed}<span class="badge info">rule</span>{/if}{#if !item.changed && !item.rule_changed}<span class="muted">—</span>{/if}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
        <details class="mt-12">
          <summary class="muted small" style="cursor: pointer">What this does not prove</summary>
          <ul class="stack tight small muted mt-8">
            {#each sim.what_this_does_not_prove as item}<li>{item}</li>{/each}
          </ul>
        </details>
      {:else}
        <p class="muted small mt-16">Choose a source and run a simulation. The draft is evaluated in isolation with the same compiled rule engine used for live traffic.</p>
      {/if}
    </div>
  </section>
{/if}

{#if editor}
  <RuleEditor rule={editor.rule} isNew={editor.isNew} {catalog} onsave={saveEditor} onclose={() => (editor = null)} />
{/if}

{#if selectedSim}
  <Modal title="Simulation detail" onclose={() => (selectedSim = null)} width="wide">
    <div class="row wrap between">
      <div class="mono small">{selectedSim.flow.client} → {selectedSim.flow.server}</div>
      <div class="row">
        <span class="pill {selectedSim.current.action}">active: {selectedSim.current.action}</span>
        <span class="pill {selectedSim.candidate.action}">draft: {selectedSim.candidate.action}</span>
      </div>
    </div>
    <p class="muted small mt-8">Draft: {selectedSim.candidate.reason}</p>
    <div class="section-title">Draft trace</div>
    {#each selectedSim.candidate_trace as step, index (step.rule + index)}
      <div class="trace-step {step.matched ? 'matched' : 'skipped'}">
        <span class="step-index">{index + 1}</span>
        <div><div class="step-rule">{step.rule}</div><div class="step-reason">{step.reason} · priority {step.priority}</div></div>
        <span class="pill {step.action}">{step.action}{step.matched ? ' · matched' : ''}</span>
      </div>
    {/each}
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
          <dt>Default action</dt><dd>{defaultAction}</dd>
          <dt>Allow overrides</dt><dd>{allowOverrides ? 'enabled' : 'disabled'}</dd>
          <dt>Thresholds</dt><dd>auto-block {autoBlock} · monitor {monitor}</dd>
        </dl>
      </div>
      {#if server && blockedRules > 0}
        <div class="notice warn"><TriangleAlert size={14} /><span>This draft contains {blockedRules} blocking rule(s). If enforcement is active and not dry-run, matching traffic will be dropped as soon as the policy swaps.</span></div>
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
