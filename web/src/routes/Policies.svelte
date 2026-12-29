<script lang="ts">
  import { onMount } from 'svelte';
  import {
    ArrowUpRight,
    Check,
    Copy,
    Flag,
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
    AuditEntry,
    Catalog,
    EndpointPolicy,
    EndpointPolicyListResponse,
    Finding,
    MatchConfig,
    PolicyConfig,
    Rule,
    RulesPayload,
    Rule as RuleType,
    StatusData,
    TraceStep,
  } from '../lib/types';
  import { addFeedback, feedbackCounts, loadFeedback } from '../lib/feedback';
  import {
    actionTone,
    formatBytes,
    formatDateTime,
    percent,
    titleCase,
  } from '../lib/format';
  import { fingerprintMatchers, fingerprintMatcherLabels, reorderRules } from '../lib/rules';
  import { decisionQuestion } from '../lib/findings';
  import {
    ENDPOINT_POLICY_PRESETS,
    applyEndpointPolicyPreset,
    defaultEndpointPolicyForm,
    endpointPolicyExpiryLabel,
    endpointPolicyStateLabel,
    endpointPolicyStateTone,
    endpointPolicyToInput,
    endpointTransportLabel,
    groupSimulation,
    parseEndpointPolicyForm,
    type EndpointPolicyFormValues,
  } from '../lib/policies';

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
      transport?: string;
      findings?: Finding[];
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
      endpoint_policy_count?: number;
      allow_overrides: boolean;
      default_action: string;
      auto_block_confidence: number;
      monitor_confidence: number;
    };
    what_this_does_not_prove: string[];
  }

  interface EndpointPreview {
    evaluated: number;
    changed: number;
    collateral: number;
    items: SimItem[];
  }

  interface BackupInfo {
    name: string;
    size: number;
    modified_ms: number;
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
  let lintWarnings = $state<{ rule: string; severity: string; message: string }[]>([]);
  let simKey = $state('');
  let lintKey = $state('');
  let lastOutcome = $state<RulesPayload['outcome'] | null>(null);

  let endpointPolicies = $state<EndpointPolicy[]>([]);
  let endpointSemantics = $state('');
  let endpointNowMs = $state(Date.now());
  let endpointFetchedAt = $state(Date.now());
  let clock = $state(Date.now());
  let endpointLoading = $state(false);
  let endpointError = $state<string | null>(null);
  let endpointBusy = $state<string | null>(null);
  let showEnroll = $state(false);
  let epForm = $state<EndpointPolicyFormValues>(defaultEndpointPolicyForm());
  let epErrors = $state<string[]>([]);
  let epSubmitError = $state<string | null>(null);
  let deleteEndpointId = $state<string | null>(null);

  let statusData = $state<StatusData | null>(null);
  let statusError = $state<string | null>(null);
  let auditEntries = $state<AuditEntry[]>([]);
  let auditError = $state<string | null>(null);
  let epPreview = $state<EndpointPreview | null>(null);
  let epPreviewBusy = $state(false);
  let epPreviewError = $state<string | null>(null);
  let localFeedback = $state(loadFeedback());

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

  const draftKey = $derived(serializeDraft());
  const dirty = $derived(server !== null && draftKey !== baseline);
  const simSourceKey = $derived(JSON.stringify({ source: simSource, sample: simSource === 'fixture' ? simSample : null, job: simSource === 'pcap_job' ? simJob.trim() : null }));
  const simFullKey = $derived(`${draftKey}|${simSourceKey}`);
  const simStale = $derived(sim !== null && simKey !== simFullKey);
  const lintStale = $derived(lintWarnings.length > 0 && lintKey !== draftKey);
  const preview = $derived(sim ? groupSimulation(sim.items) : null);
  const serverNowMs = $derived(clock + (endpointNowMs - endpointFetchedAt));
  const latestBackup = $derived(
    [...backups].sort((a, b) => b.modified_ms - a.modified_ms)[0] ?? null,
  );

  function applyServer(payload: RulesPayload) {
    server = payload;
    draftRules = payload.rules.map((rule) => cleanRule(rule));
    defaultAction = payload.policy.default_action;
    allowOverrides = payload.policy.allow_overrides;
    allowlist = payload.policy.allowlist_cidrs.join('\n');
    blocklist = payload.policy.blocklist_cidrs.join('\n');
    autoBlock = Number(payload.thresholds.auto_block_confidence.toFixed(4));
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

  async function loadEndpointPolicies(silent = false) {
    if (!silent) endpointLoading = true;
    try {
      const response = await apiFetch<EndpointPolicyListResponse>('/api/v1/endpoint-policies');
      endpointPolicies = response.policies ?? [];
      endpointNowMs = response.now_ms ?? Date.now();
      endpointFetchedAt = Date.now();
      endpointSemantics = response.semantics ?? '';
      endpointError = null;
    } catch (err) {
      endpointError = err instanceof Error ? err.message : 'Unable to load endpoint policies';
    } finally {
      endpointLoading = false;
    }
  }

  async function loadStatus() {
    try {
      statusData = await apiFetch<StatusData>('/api/v1/overview');
      statusError = null;
    } catch (err) {
      statusError = err instanceof Error ? err.message : 'Unable to load enforcement status';
    }
  }

  async function loadAudit() {
    try {
      const response = await apiFetch<{ entries: AuditEntry[] }>('/api/v1/system/audit?limit=200');
      auditEntries = (response.entries ?? [])
        .filter(
          (entry) =>
            entry.action.startsWith('endpoint_policy') || entry.action === 'config.apply',
        )
        .slice(0, 12);
      auditError = null;
    } catch (err) {
      auditEntries = [];
      auditError = err instanceof Error ? err.message : 'Unable to load endpoint audit history';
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
    void loadEndpointPolicies();
    void loadBackups();
    void loadStatus();
    void loadAudit();
    localFeedback = loadFeedback();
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
    void loadEndpointPolicies();
    void loadBackups();
    void loadStatus();
    void loadAudit();
    const timer = window.setInterval(() => (clock = Date.now()), 15000);
    const beforeUnload = (event: BeforeUnloadEvent) => {
      if (dirty) {
        event.preventDefault();
        event.returnValue = '';
      }
    };
    window.addEventListener('beforeunload', beforeUnload);
    return () => {
      window.clearInterval(timer);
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

  function addOpaqueMonitorRule() {
    let index = 1;
    let name = 'monitor-opaque-encrypted-streams';
    while (draftRules.some((rule) => rule.name === name)) {
      index++;
      name = `monitor-opaque-encrypted-streams-${index}`;
    }
    const rule = newRule();
    rule.name = name;
    rule.description = 'Experimental weak selector: monitor opaque encrypted TCP/UDP streams (never auto-block)';
    rule.action = 'monitor';
    rule.log = true;
    rule.priority = 20;
    rule.match.protocols = ['opaque-encrypted-stream'];
    rule.match.categories = ['obfuscation'];
    rule.match.min_confidence = 0.15;
    rule.match.min_bytes = 512;
    draftRules = [...draftRules, rule];
    editor = { rule, isNew: false };
    toasts.ok(`Added draft monitor rule ${name}; simulate and review collateral before applying`);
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

  function policyFromDraft(): PolicyConfig {
    return {
      default_action: defaultAction,
      allow_overrides: allowOverrides,
      allowlist_cidrs: allowlist.split(/[\n,]/).map((s) => s.trim()).filter(Boolean),
      blocklist_cidrs: blocklist.split(/[\n,]/).map((s) => s.trim()).filter(Boolean),
    };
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
          auto_block_confidence: autoBlock,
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
      const result = await apiFetch<{ warnings: { rule: string; severity: string; message: string }[] }>(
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
      await loadBackups();
      toasts.ok(`Policy applied atomically at version ${result.version}`);
    } catch (err) {
      applyError = errorText(err, 'Could not apply policy');
      toasts.error(applyError);
    } finally {
      saving = false;
    }
  }

  function enrollWithPreset(presetId: string) {
    epForm = applyEndpointPolicyPreset(defaultEndpointPolicyForm(), presetId);
    epErrors = [];
    epSubmitError = null;
    epPreviewError = null;
    epPreview = null;
    showEnroll = true;
  }

  function applyPreset(presetId: string) {
    epForm = applyEndpointPolicyPreset(epForm, presetId);
    epPreview = null;
    epPreviewError = null;
  }

  function toggleEndpointTransport(transport: 'tcp' | 'udp') {
    const current = epForm.transports ?? [];
    epForm = {
      ...epForm,
      transports: current.includes(transport)
        ? current.filter((item) => item !== transport)
        : [...current, transport],
    };
    epPreview = null;
    epPreviewError = null;
  }

  async function previewEndpointPolicy() {
    if (endpointBusy || epPreviewBusy) return;
    epSubmitError = null;
    epPreviewError = null;
    const parsed = parseEndpointPolicyForm(epForm, serverNowMs);
    epErrors = parsed.errors;
    if (!parsed.policy) return;
    epPreviewBusy = true;
    try {
      const candidatePolicies = [
        ...endpointPolicies.map(endpointPolicyToInput),
        parsed.policy,
      ];
      const result = await apiFetch<SimResult>('/api/v1/rules/simulate', {
        method: 'POST',
        body: JSON.stringify({
          endpoint_policies: candidatePolicies,
          source: 'recent_flows',
          limit: 200,
        }),
      });
      const items = (result.items ?? []).filter(
        (item) => item.changed || item.rule_changed,
      );
      const collateral = items.filter(
        (item) =>
          item.changed &&
          ['drop', 'reject'].includes(item.candidate.action) &&
          !['drop', 'reject'].includes(item.current.action),
      ).length;
      epPreview = {
        evaluated: result.evaluated,
        changed: result.changed,
        collateral,
        items: items.slice(0, 8),
      };
    } catch (err) {
      epPreviewError = errorText(err, 'Could not preview endpoint policy');
    } finally {
      epPreviewBusy = false;
    }
  }

  async function enrollEndpointPolicy() {
    if (endpointBusy) return;
    epSubmitError = null;
    const parsed = parseEndpointPolicyForm(epForm, serverNowMs);
    epErrors = parsed.errors;
    if (!parsed.policy) return;
    endpointBusy = 'enroll';
    try {
      await apiFetch('/api/v1/endpoint-policies', {
        method: 'POST',
        body: JSON.stringify(parsed.policy),
      });
      toasts.ok(`Endpoint policy ${parsed.policy.id} enrolled — no protocol-detection credit`);
      epForm = defaultEndpointPolicyForm();
      epErrors = [];
      epPreview = null;
      showEnroll = false;
      await Promise.all([
        loadEndpointPolicies(true),
        loadBackups(),
        loadStatus(),
        loadAudit(),
      ]);
    } catch (err) {
      epSubmitError = errorText(err, 'Could not enroll endpoint policy');
    } finally {
      endpointBusy = null;
    }
  }

  async function toggleEndpointPolicy(policy: EndpointPolicy) {
    if (endpointBusy) return;
    endpointBusy = `toggle:${policy.id}`;
    try {
      const input = endpointPolicyToInput({ ...policy, enabled: !policy.enabled });
      await apiFetch(`/api/v1/endpoint-policies/${encodeURIComponent(policy.id)}`, {
        method: 'PUT',
        body: JSON.stringify(input),
      });
      toasts.ok(`Endpoint policy ${policy.id} ${input.enabled ? 'enabled' : 'disabled'}`);
      await Promise.all([
        loadEndpointPolicies(true),
        loadBackups(),
        loadStatus(),
        loadAudit(),
      ]);
    } catch (err) {
      toasts.error(errorText(err, 'Could not update endpoint policy'));
    } finally {
      endpointBusy = null;
    }
  }

  async function deleteEndpointPolicy() {
    if (!deleteEndpointId || endpointBusy) return;
    const id = deleteEndpointId;
    deleteEndpointId = null;
    endpointBusy = `delete:${id}`;
    try {
      await apiFetch(`/api/v1/endpoint-policies/${encodeURIComponent(id)}`, { method: 'DELETE' });
      toasts.ok(`Endpoint policy ${id} removed (rollback)`);
      await Promise.all([
        loadEndpointPolicies(true),
        loadBackups(),
        loadStatus(),
        loadAudit(),
      ]);
    } catch (err) {
      toasts.error(errorText(err, 'Could not remove endpoint policy'));
    } finally {
      endpointBusy = null;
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
      await Promise.all([
        load(true),
        loadEndpointPolicies(true),
        loadBackups(),
        loadStatus(),
        loadAudit(),
      ]);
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
  const blockedRules = $derived(draftRules.filter((rule) => rule.action === 'drop' || rule.action === 'reject').length);
  const findingScopeNote = $derived(
    catalog?.match_semantics?.finding_scoped ??
      'When protocols or categories are set, one finding must satisfy the protocol selector, category selector and min/max confidence together.',
  );
  const proxyCoverage = $derived(catalog?.proxy_coverage ?? []);
  const enforcementActive = $derived(
    statusData?.enforcement_active ?? endpointPolicies.some((policy) => policy.enforcement_active),
  );
  const pendingFeedback = $derived(feedbackCounts(localFeedback).pending_review);

  function flagSimulationFalsePositive(item: SimItem) {
    const result = addFeedback({
      kind: 'flow',
      flowId: item.flow.id,
      protocols: item.flow.protocols,
      summary: `${item.flow.protocols.join(', ') || item.flow.protocol} · ${item.flow.client} → ${item.flow.server}`,
      note: 'Flagged from Policy Studio simulation preview (local only)',
    });
    localFeedback = result.items;
    if (result.added) {
      toasts.warn('Stored local false-positive note (browser only; not sent to the server).');
    } else {
      toasts.warn('This flow is already flagged locally.');
    }
  }
</script>

<div class="page-header">
  <div>
    <h2>Policies</h2>
    <p>Build rules, simulate the draft against observed traffic or a fixture, inspect grouped collateral impact, then apply atomically. Enroll known V2Ray/Xray/Shadowsocks endpoints as explicit endpoint policies with TCP/UDP scope, expiry, preview, counters and rollback.</p>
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
      <strong>Policy applied.</strong> Restart required to apply: {lastOutcome.restart_required.join(', ')}. Use Capture &amp; Enforcement for the data path, and restart Axion for API or limit changes.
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
        <span class="muted small">{draftRules.length} rules · {blockedRules} blocking · default {defaultAction}</span>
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

  <section class="panel mt-16" aria-labelledby="proxy-enforcement-status-title">
    <div class="panel-head wrap-head">
      <div>
        <h3 id="proxy-enforcement-status-title">V2Ray / Xray / Shadowsocks detection &amp; enforcement status</h3>
        <div class="sub">Detected protocol, suspected encrypted traffic and operator-enrolled endpoints are distinct. Endpoint policies earn no protocol-detection credit.</div>
      </div>
      <div class="row wrap">
        {#if statusData}
          <span class="badge {enforcementActive ? 'danger' : statusData.mode === 'enforce' && statusData.dry_run ? 'warn' : 'ok'}">
            {statusData.mode === 'enforce' ? (statusData.dry_run ? 'dry-run (simulated drops only)' : enforcementActive ? 'enforcement armed' : 'enforce configured, not active') : 'monitor (no drops)'}
          </span>
          {#if statusData.dry_run && statusData.mode === 'enforce'}<span class="badge info">simulated / dry-run drops</span>{/if}
        {/if}
        {#if pendingFeedback > 0}
          <button class="btn small ghost" type="button" onclick={() => router.navigate('detections')}>
            <Flag size={12} /> {pendingFeedback} local FP note{pendingFeedback === 1 ? '' : 's'}
          </button>
        {/if}
      </div>
    </div>
    <div class="panel-body stack">
      {#if statusError}
        <div class="notice warn small"><TriangleAlert size={14} /><span>Status unavailable: {statusError}</span></div>
      {/if}
      <div class="row wrap small">
        <span class="pill">Detected protocol = deterministic decoded handshake</span>
        <span class="pill heuristic">Suspected encrypted traffic = weak ambiguous heuristic (never auto-block)</span>
        <span class="pill">Operator-enrolled endpoint = explicit policy (no protocol credit)</span>
        <span class="badge danger">blocked_flows = actual enforced drop</span>
        <span class="badge info">would_block_flows = monitor / dry-run simulation</span>
      </div>
      {#if proxyCoverage.length === 0}
        <p class="hint">Reload the catalog to view the V2Ray/Xray and Shadowsocks coverage matrix. Deterministic recognition is available for observable plaintext headers only; encrypted VMess, TLS-concealed VLESS/Trojan and Shadowsocks remain opaque.</p>
      {:else}
        <details class="disclosure" open>
          <summary>Proxy coverage matrix ({proxyCoverage.length} variants)</summary>
          <div class="disclosure-content table-wrap">
            <table class="data">
              <thead>
                <tr><th>Platform</th><th>Variant</th><th>Transport</th><th>Deterministic recognition</th><th>Suspected / ambiguous signal</th><th>Endpoint-policy enforcement</th><th>Unsupported / limitation</th></tr>
              </thead>
              <tbody>
                {#each proxyCoverage as entry}
                  <tr>
                    <td class="mono small">{entry.platform}</td>
                    <td class="small"><strong>{entry.variant}</strong></td>
                    <td class="mono small">{entry.transport}</td>
                    <td class="small">{entry.deterministic_recognition}</td>
                    <td class="small">{entry.suspected_signal}</td>
                    <td class="small">{entry.endpoint_policy_enforcement}</td>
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
        <span class="small muted">Experimental selector: starts as monitor, validates with draft simulation/collateral preview before any apply.</span>
      </div>
      <p class="hint">
        Real Xray/Shadowsocks traffic is encrypted at the proxy layer: passive analysis honestly reports the outer transport/TLS metadata and an ambiguous <span class="code-inline">opaque-encrypted-stream</span> observation where applicable. Use verified endpoint policies below for deterministic enforcement of known proxy endpoints (or a restricted outbound allowlist policy if unknown endpoints must also be denied). Do not enable blanket blocking from weak suspicion by default.
      </p>
    </div>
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
            <option value="reject">reject</option>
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
        <p class="hint">Only direct decoded proxy evidence can auto-block at the auto-block threshold. Transport and obfuscation heuristics never auto-block on their own. {findingScopeNote}</p>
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
              <tr><td colspan="5" class="empty-row"><EmptyState title="No rules" message="This policy uses only thresholds and the default action. Add a rule to match protocols, hosts, ports or categories." /></td></tr>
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
                        {#if rule.expires_ms <= serverNowMs}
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

  <section class="panel mt-16" aria-labelledby="endpoint-policies-title">
    <div class="panel-head wrap-head">
      <div>
        <h3 id="endpoint-policies-title">Endpoint policies</h3>
        <div class="sub">Explicit operator-supplied destination deny with scope, owner, source and optional expiry. Enroll or roll back immediately.</div>
      </div>
      <div class="row wrap">
        {#if endpointLoading}<span class="spinner"></span>{/if}
        <button class="btn small ghost" type="button" onclick={() => void loadEndpointPolicies()} disabled={endpointLoading}>
          <RefreshCw size={13} /> Refresh
        </button>
        {#each ENDPOINT_POLICY_PRESETS as preset (preset.id)}
          <button
            class="btn small outline"
            type="button"
            onclick={() => enrollWithPreset(preset.id)}
            disabled={!session.canManage}
            title={`Prefill an enrollment form for a ${preset.label}; nothing is applied until you save`}
          >
            {preset.label} preset
          </button>
        {/each}
        <button
          class="btn primary small"
          type="button"
          onclick={() => { showEnroll = !showEnroll; epErrors = []; epSubmitError = null; epPreview = null; epPreviewError = null; }}
          disabled={!session.canManage}
        >
          <Plus size={13} /> {showEnroll ? 'Close form' : 'Enroll endpoint policy'}
        </button>
      </div>
    </div>
    <div class="panel-body stack">
      <div class="notice info small">
        <ShieldAlert size={14} />
        <span><strong>No protocol-detection credit:</strong> endpoint policies kill/deny traffic by destination CIDR/port, scoped by source, owner, scope and optional expiry. They appear in Decision Trace as <span class="mono">endpoint:&lt;id&gt;</span> with source <span class="mono">endpoint_policy</span> and never create protocol findings. {endpointSemantics}</span>
      </div>
      <p class="hint">
        Time-limited exceptions: rules accept optional <span class="code-inline">expires_ms</span> (configured in the Rule editor), and endpoint policies have their own expiry below. Enrolling, toggling or rolling back writes configuration immediately (not part of the rule draft), is validated and backed up atomically, and is recorded in the audit history. Previewing an enrollment runs the real policy simulator against retained flows first; nothing is applied by a preview.
      </p>
      {#if !session.canManage}
        <div class="notice info small"><TriangleAlert size={14} /><span>Endpoint policy enrollment and rollback require an authenticated management session.</span></div>
      {/if}
      {#if endpointError}
        <div class="notice danger small"><TriangleAlert size={14} /><span class="grow">{endpointError}</span><button class="btn small" onclick={() => void loadEndpointPolicies()}>Retry</button></div>
      {/if}

      {#if showEnroll}
        <form class="card stack" onsubmit={(event) => { event.preventDefault(); void enrollEndpointPolicy(); }} aria-label="Enroll endpoint policy">
          {#if epErrors.length > 0}
            <div class="notice danger" role="alert">
              <TriangleAlert size={15} />
              <div><strong>Check the form:</strong><ul class="stack tight mt-4">{#each epErrors as issue}<li>{issue}</li>{/each}</ul></div>
            </div>
          {/if}
          {#if epSubmitError}
            <div class="notice danger" role="alert"><TriangleAlert size={15} /><span>{epSubmitError}</span></div>
          {/if}
          <div class="row wrap">
            <span class="small muted">Presets:</span>
            {#each ENDPOINT_POLICY_PRESETS as preset (preset.id)}
              <button class="btn small ghost" type="button" onclick={() => applyPreset(preset.id)}>{preset.label}</button>
            {/each}
          </div>
          <div class="form-grid">
            <div class="field">
              <label for="ep-id">Policy ID</label>
              <input id="ep-id" class="input mono" bind:value={epForm.id} placeholder="lab-endpoint-1" spellcheck="false" />
              <span class="hint">1-64 ASCII letters, digits, '-', '_' or '.'. Shown as endpoint:&lt;id&gt; in traces.</span>
            </div>
            <div class="field">
              <label for="ep-description">Description</label>
              <input id="ep-description" class="input" bind:value={epForm.description} placeholder="Deny verified isolated lab endpoint" />
            </div>
            <div class="field">
              <label for="ep-action">Action</label>
              <select id="ep-action" class="select" bind:value={epForm.action}>
                <option value="drop">drop — deny packets</option>
                <option value="reject">reject — enforced as DROP by NFQUEUE</option>
              </select>
            </div>
            <div class="field">
              <label for="ep-owner">Owner</label>
              <input id="ep-owner" class="input" bind:value={epForm.owner} placeholder="lab-owner" />
            </div>
            <div class="field span-2">
              <label for="ep-dst-cidrs">Destination CIDRs</label>
              <input id="ep-dst-cidrs" class="input mono" bind:value={epForm.dstCidrs} placeholder="203.0.113.10/32, 2001:db8::1/128" spellcheck="false" />
              <span class="hint">Exact endpoints or ranges. Bare IPs are normalised to /32 or /128. At least one destination CIDR is required.</span>
            </div>
            <div class="field">
              <label for="ep-dst-ports">Destination ports <span class="faint">(optional)</span></label>
              <input id="ep-dst-ports" class="input mono" bind:value={epForm.dstPorts} placeholder="443, 8443 (empty = all ports)" spellcheck="false" />
            </div>
            <div class="field">
              <span class="label">Transport scope <span class="faint">(empty = any)</span></span>
              <div class="row wrap" style="gap: 14px; padding-top: 6px">
                <label class="checkbox">
                  <input
                    type="checkbox"
                    checked={epForm.transports.includes('tcp')}
                    onchange={() => toggleEndpointTransport('tcp')}
                  />
                  TCP
                </label>
                <label class="checkbox">
                  <input
                    type="checkbox"
                    checked={epForm.transports.includes('udp')}
                    onchange={() => toggleEndpointTransport('udp')}
                  />
                  UDP
                </label>
                <span class="small muted">
                  {endpointTransportLabel(epForm.transports)}
                </span>
              </div>
              <span class="hint">Applies to IPv4 and IPv6 flows. Uncheck both to mean any transport (legacy-compatible).</span>
            </div>
            <div class="field">
              <label for="ep-src-cidrs">Source scope CIDRs <span class="faint">(optional)</span></label>
              <input id="ep-src-cidrs" class="input mono" bind:value={epForm.srcCidrs} placeholder="10.0.0.0/8 (empty = any client)" spellcheck="false" />
            </div>
            <div class="field">
              <label for="ep-source">Source</label>
              <input id="ep-source" class="input mono" bind:value={epForm.source} placeholder="operator" />
            </div>
            <div class="field">
              <label for="ep-scope">Scope</label>
              <input id="ep-scope" class="input mono" bind:value={epForm.scope} placeholder="dedicated-endpoint" />
            </div>
            <div class="field span-2">
              <label for="ep-reason">Reason</label>
              <input id="ep-reason" class="input" bind:value={epForm.reason} placeholder="Why this endpoint is denied and for how long" />
            </div>
            <div class="field span-2">
              <div class="row wrap" style="gap: 12px">
                <label class="checkbox">
                  <input type="checkbox" bind:checked={epForm.expiryEnabled} />
                  Time-limited (expires from now)
                </label>
                {#if epForm.expiryEnabled}
                  <input
                    class="input"
                    type="number"
                    min="1"
                    step="1"
                    style="width: 110px"
                    bind:value={epForm.expiryAmount}
                    aria-label="Expiry duration"
                  />
                  <select class="select" style="width: 130px" bind:value={epForm.expiryUnit} aria-label="Expiry unit">
                    <option value="seconds">seconds</option>
                    <option value="minutes">minutes</option>
                  </select>
                {/if}
              </div>
              <span class="hint">
                {#if epForm.expiryEnabled}
                  Computed from the server clock as <span class="code-inline">expires_ms</span>; expired policies stop applying and show as Expired until rolled back.
                {:else}
                  No expiry (<span class="code-inline">expires_ms = null</span>). Prefer a time limit for lab exceptions.
                {/if}
              </span>
            </div>
          </div>
          {#if epPreviewError}
            <div class="notice danger" role="alert"><TriangleAlert size={15} /><span>{epPreviewError}</span></div>
          {/if}
          {#if epPreview}
            <div class="card stack" aria-label="Endpoint policy preview">
              <div class="row wrap between">
                <strong>Preview (simulated / dry-run only — nothing applied)</strong>
                <span class="badge info">simulated impact</span>
              </div>
              <div class="notice info small">
                <span>
                  Evaluated <strong>{epPreview.evaluated}</strong> retained flows · <strong>{epPreview.changed}</strong> action changes · <strong>{epPreview.collateral}</strong> currently non-blocking flow(s) would become drop/reject.
                  {#if epPreview.collateral > 0} Review the collateral rows before enrolling. {/if}
                </span>
              </div>
              {#if epPreview.items.length > 0}
                <div class="table-wrap">
                  <table class="data">
                    <thead><tr><th>Flow</th><th>Transport</th><th>Findings / confidence</th><th>Current</th><th>Candidate</th></tr></thead>
                    <tbody>
                      {#each epPreview.items as item (item.flow.id)}
                        <tr>
                          <td class="mono small">{item.flow.client} → {item.flow.server}</td>
                          <td class="mono small">{item.flow.transport ?? item.flow.protocol}</td>
                          <td class="small">
                            {#each (item.flow.findings ?? []).slice(0, 2) as finding}
                              <div><span class="pill">{finding.protocol}</span> <span class="mono">{percent(finding.confidence)}</span></div>
                            {:else}
                              <span class="muted">{item.flow.protocols.join(', ') || 'no finding'}</span>
                            {/each}
                          </td>
                          <td><span class="pill {item.current.action}">{item.current.action}</span></td>
                          <td>
                            <span class="pill {item.candidate.action}">{item.candidate.action}</span>
                            <div class="mono small muted">{item.candidate.matched_rule ?? 'default'}</div>
                          </td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                </div>
              {/if}
            </div>
          {/if}
          <div class="row wrap between">
            <button class="btn" type="button" onclick={() => { showEnroll = false; epErrors = []; epSubmitError = null; epPreview = null; epPreviewError = null; }} disabled={endpointBusy === 'enroll'}>Cancel</button>
            <div class="row wrap">
              <button class="btn" type="button" onclick={() => void previewEndpointPolicy()} disabled={epPreviewBusy || endpointBusy === 'enroll'}>
                {#if epPreviewBusy}<span class="spinner"></span>{/if} Preview on retained flows
              </button>
              <button class="btn primary" type="submit" disabled={endpointBusy === 'enroll' || !session.canManage}>
                {#if endpointBusy === 'enroll'}<span class="spinner"></span>{/if}
                {endpointBusy === 'enroll' ? 'Enrolling…' : 'Enroll endpoint policy'}
              </button>
            </div>
          </div>
        </form>
      {/if}

      {#if endpointPolicies.length === 0}
        <EmptyState
          title="No endpoint policies"
          message="Enroll a verified dedicated endpoint to deny it by destination, with owner, scope and optional expiry. Remove it any time with Rollback."
        />
      {:else}
        <div class="table-wrap" style="border: 1px solid var(--line); border-radius: 8px">
          <table class="data">
            <thead>
              <tr><th>Policy</th><th>Action &amp; state</th><th>Destination &amp; transport</th><th>Source scope</th><th>Flows / drops</th><th>Expiry</th><th>Provenance</th><th class="right">Actions</th></tr>
            </thead>
            <tbody>
              {#each endpointPolicies as policy (policy.id)}
                <tr>
                  <td>
                    <div class="strong mono">{policy.id}</div>
                    {#if policy.description}<div class="small muted">{policy.description}</div>{/if}
                    {#if policy.reason}<div class="small">{policy.reason}</div>{/if}
                    <div class="mt-4"><span class="badge plain">operator-enrolled endpoint · no protocol credit</span></div>
                  </td>
                  <td>
                    <span class="pill {policy.action}">{policy.action}</span>
                    <div class="mt-4"><span class="badge {endpointPolicyStateTone(policy.state)}">{endpointPolicyStateLabel(policy.state)}</span></div>
                  </td>
                  <td class="mono small wrap-any">
                    {policy.dst_cidrs.join(', ')}
                    <div class="muted">ports: {policy.dst_ports.length > 0 ? policy.dst_ports.join(', ') : 'all'}</div>
                    <div class="muted">transport: {endpointTransportLabel(policy.transports)}</div>
                  </td>
                  <td class="mono small wrap-any">{policy.src_cidrs.length > 0 ? policy.src_cidrs.join(', ') : 'any client'}</td>
                  <td class="small">
                    <div>matched flows <strong class="mono">{policy.matched_flows ?? 0}</strong> · packet hits <strong class="mono">{policy.hits ?? 0}</strong></div>
                    <div class="mt-4">
                      <span class="badge {((policy.blocked_flows ?? 0) > 0) ? 'danger' : 'plain'}">actual enforced drops {policy.blocked_flows ?? 0}</span>
                    </div>
                    <div class="mt-4">
                      <span class="badge info">simulated / dry-run {policy.would_block_flows ?? 0}</span>
                    </div>
                    {#if policy.last_hit_ms}
                      <div class="muted mono mt-4">last hit {formatDateTime(policy.last_hit_ms)}</div>
                    {/if}
                  </td>
                  <td>
                    <div class="small strong">{endpointPolicyExpiryLabel(policy.expires_ms, serverNowMs)}</div>
                    {#if policy.expires_ms !== null}
                      <div class="mono small muted">{formatDateTime(policy.expires_ms)}</div>
                    {/if}
                  </td>
                  <td class="small">
                    owner <span class="mono">{policy.owner}</span> · scope <span class="mono">{policy.scope}</span><br />
                    source <span class="mono">{policy.source}</span>
                    <div class="muted">created {formatDateTime(policy.created_ms)}</div>
                  </td>
                  <td>
                    <div class="row wrap rule-actions" style="justify-content: flex-end">
                      <button
                        class="btn small ghost"
                        type="button"
                        onclick={() => void toggleEndpointPolicy(policy)}
                        disabled={!session.canManage || !!endpointBusy}
                        title={policy.enabled ? 'Disable policy without deleting it' : 'Re-enable policy'}
                      >
                        {endpointBusy === `toggle:${policy.id}` ? 'Saving…' : policy.enabled ? 'Disable' : 'Enable'}
                      </button>
                      <button
                        class="btn small danger"
                        type="button"
                        onclick={() => (deleteEndpointId = policy.id)}
                        disabled={!session.canManage || !!endpointBusy}
                        title="Remove endpoint policy and roll back the deny"
                      >
                        <RotateCcw size={12} /> Rollback
                      </button>
                    </div>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}

      <details class="disclosure" aria-label="Endpoint policy audit history">
        <summary>Audit history &amp; rollback ({auditEntries.length})</summary>
        <div class="disclosure-content">
          {#if auditError}
            <div class="notice warn small"><TriangleAlert size={14} /><span>{auditError}</span></div>
          {:else if auditEntries.length === 0}
            <p class="small muted">No endpoint-policy or config-apply audit entries yet. Enroll, update, rollback or restore a backup (above) to create auditable history.</p>
          {:else}
            <div class="table-wrap">
              <table class="data">
                <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Summary</th></tr></thead>
                <tbody>
                  {#each auditEntries as entry (entry.id)}
                    <tr>
                      <td class="mono small nowrap">{formatDateTime(entry.ts_ms)}</td>
                      <td class="mono small">{entry.actor}</td>
                      <td class="mono small">{entry.action}</td>
                      <td class="mono small">{entry.target}</td>
                      <td class="small wrap-any">{entry.summary}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/if}
          <div class="row wrap mt-8">
            <span class="hint">Rollback options: remove an enrolled policy with <strong>Rollback</strong> above (immediate), or restore the latest configuration backup with <strong>Rollback backup</strong> in the draft toolbar.</span>
            <button class="btn small ghost" type="button" onclick={() => router.navigate('system', { tab: 'audit' })}>Full audit trail <ArrowUpRight size={12} /></button>
          </div>
        </div>
      </details>
    </div>
  </section>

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
            <span><span class="mono">{warning.rule}</span> — {warning.message}</span>
          </div>
        {/each}
      </div>
    </section>
  {/if}

  <section class="panel mt-16">
    <div class="panel-head wrap-head">
      <div>
        <h3>Simulate before applying</h3>
        <div class="sub">Run the draft over retained flows, an embedded fixture or a completed PCAP Lab job. Nothing is written; grouped impact and collateral warnings appear first.</div>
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
          Evaluated <strong>{sim.evaluated}</strong> flows · <strong>{sim.changed}</strong> action changes · <strong>{sim.rule_changed}</strong> rule changes
          {#if sim.truncated}<span> · showing the first 200</span>{/if}
          {#if sim.changed > 0}<span> · nothing has been applied yet</span>{/if}
        </div>
        {#if preview && preview.collateralCount > 0}
          <div class="notice danger mt-12" role="alert">
            <TriangleAlert size={15} />
            <div class="grow">
              <strong>Likely collateral damage:</strong> {preview.collateralCount} currently non-blocking flow(s)
              ({preview.allowedToBlockingCount} currently allowed) would become drop/reject under this draft.
              Review the affected services and flows before applying.
            </div>
          </div>
        {/if}
        {#if preview && preview.affectedCount > 0}
          <div class="sim-groups mt-12">
            <div class="card">
              <div class="kpi-label">By action change</div>
              {#if preview.actionChanges.length === 0}
                <p class="small muted mt-8">No action changes.</p>
              {:else}
                <div class="stack tight mt-8">
                  {#each preview.actionChanges as group (group.key)}
                    <div class="group-row">
                      <span class="pill {group.blocking ? 'drop' : 'allow'}">{group.label}</span>
                      <span class="small mono">{group.count} flow{group.count === 1 ? '' : 's'}</span>
                      {#if group.collateral}<span class="badge danger">collateral</span>{/if}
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
                      {#if group.collateral}<span class="badge danger">collateral</span>{/if}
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
                      {#if group.collateral}<span class="badge danger">collateral</span>{/if}
                    </div>
                  {/each}
                  {#if preview.services.length > 8}<span class="small muted">+{preview.services.length - 8} more services</span>{/if}
                </div>
              {/if}
            </div>
          </div>
        {/if}
        <div class="row between mt-12 wrap">
          <label class="checkbox"><input type="checkbox" bind:checked={simOnlyChanged} /> Show only changed verdicts or rules</label>
          <span class="muted small">Source: {simSourceLabel(sim.source)}</span>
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
                      {#if item.changed}<span class="badge warn">action</span>{/if}
                      {#if item.rule_changed && !item.changed}<span class="badge info">rule</span>{/if}
                      {#if item.changed && item.candidate.action === 'drop' || item.changed && item.candidate.action === 'reject'}
                        {#if item.current.action !== 'drop' && item.current.action !== 'reject'}<span class="badge danger" style="margin-left: 4px">collateral</span>{/if}
                      {/if}
                      {#if !item.changed && !item.rule_changed}<span class="muted">—</span>{/if}
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
          {#if visibleSimItems.length > 60}
            <div class="notice info small mt-8" role="status">
              <span>Showing the first 60 of {visibleSimItems.length} affected flows. Grouped impact above covers all {visibleSimItems.length}; narrow the draft or source to inspect specific flows.</span>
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
        <p class="muted small mt-16">Choose a source and run a simulation. The draft is evaluated in isolation with the same compiled rule engine used for live traffic, then grouped by action change, rule change and service.</p>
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
      <button class="btn small ghost" type="button" onclick={() => { if (selectedSim) flagSimulationFalsePositive(selectedSim); }}>
        <Flag size={12} /> Flag local false positive
      </button>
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
          <dt>Default action</dt><dd>{defaultAction}</dd>
          <dt>Allow overrides</dt><dd>{allowOverrides ? 'enabled' : 'disabled'}</dd>
          <dt>Thresholds</dt><dd>auto-block {autoBlock} · monitor {monitor}</dd>
        </dl>
      </div>
      {#if !sim || simStale}
        <div class="notice warn"><TriangleAlert size={14} /><span>This draft has not been simulated (or changed since the last simulation). Run Simulate to preview grouped impact before applying.</span></div>
      {:else if preview && preview.collateralCount > 0}
        <div class="notice danger"><TriangleAlert size={14} /><span><strong>Likely collateral damage:</strong> {preview.collateralCount} currently non-blocking flow(s) ({preview.allowedToBlockingCount} allowed) would become drop/reject under this draft in the simulated window.</span></div>
      {/if}
      {#if server && blockedRules > 0}
        <div class="notice warn"><TriangleAlert size={14} /><span>This draft contains {blockedRules} blocking rule(s). If enforcement is active and not dry-run, matching traffic will be dropped as soon as the policy swaps.</span></div>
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

{#if deleteEndpointId}
  <Modal title="Rollback endpoint policy?" onclose={() => (deleteEndpointId = null)}>
    <div class="stack">
      <p>Remove <span class="mono">{deleteEndpointId}</span> from the configuration? This rolls back the destination deny immediately; the write is validated and audited. Protocol rules are unaffected.</p>
      <div class="row between">
        <button class="btn" type="button" onclick={() => (deleteEndpointId = null)} disabled={!!endpointBusy}>Cancel</button>
        <button class="btn danger" type="button" onclick={() => void deleteEndpointPolicy()} disabled={!!endpointBusy}>
          {#if endpointBusy?.startsWith('delete:')}<span class="spinner"></span>{/if}
          Remove and roll back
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
        <span>This restores the whole config file — rules, thresholds, API token state and endpoint policies together. Use System → Backups to pick an older backup.</span>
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
