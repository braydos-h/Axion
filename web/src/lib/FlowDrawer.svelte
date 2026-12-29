<script lang="ts">
  import { Copy, Filter, Flag, Printer, TriangleAlert } from '@lucide/svelte';
  import Drawer from './Drawer.svelte';
  import Disclosure from './Disclosure.svelte';
  import DisclosureControls from './DisclosureControls.svelte';
  import FingerprintFields from './FingerprintFields.svelte';
  import { display } from './display.svelte';
  import { tick } from 'svelte';
  import FindingList from './FindingList.svelte';
  import TraceStepList from './TraceStepList.svelte';
  import { apiFetch } from './session.svelte';
  import { toasts } from './toasts.svelte';
  import { router } from './router.svelte';
  import { correlationLabel, correlationTone } from './integrations';
  import type { Catalog, FlowDetail, ProtocolRegistryEntry } from './types';
  import {
    decisionQuestion,
    decisionSourceLabel,
  } from './findings';
  import { addFeedback, loadFeedback } from './feedback';
  import {
    actionTone,
    formatBytes,
    formatDateTime,
    formatDurationMs,
    formatNumber,
    percent,
    titleCase,
  } from './format';

  let { flowId, onclose }: { flowId: number; onclose: () => void } = $props();
  let detail = $state<FlowDetail | null>(null);
  let catalog = $state<Catalog | null>(null);
  let loading = $state(true);
  let error = $state<string | null>(null);
  let printing = $state(false);
  let feedbackItems = $state(loadFeedback());

  async function load() {
    loading = true;
    error = null;
    const [detailResult, catalogResult] = await Promise.allSettled([
      apiFetch<FlowDetail>(`/api/v1/flows/${flowId}`),
      apiFetch<Catalog>('/api/v1/catalog'),
    ]);
    if (detailResult.status === 'fulfilled') {
      detail = detailResult.value;
    } else {
      const err = detailResult.reason;
      error = err instanceof Error ? err.message : 'Unable to load flow';
    }
    if (catalogResult.status === 'fulfilled') {
      catalog = catalogResult.value;
    }
    loading = false;
  }

  $effect(() => {
    if (flowId) void load();
  });

  const flow = $derived(detail?.flow);
  const trace = $derived(detail?.trace);
  const decision = $derived(trace?.decision);
  const correlations = $derived(detail?.dns_correlations ?? flow?.dns_correlations ?? []);
  const findings = $derived(flow?.findings ?? []);
  const transitions = $derived(flow?.action_transitions ?? []);
  const registry = $derived<ProtocolRegistryEntry[]>(catalog?.protocol_registry ?? []);
  const strongestFinding = $derived.by(() => {
    if (findings.length === 0) return null;
    if (matchedProtocol) {
      const matched = findings.find((finding) => finding.protocol === matchedProtocol);
      if (matched) return matched;
    }
    return [...findings].sort((a, b) => b.confidence - a.confidence)[0];
  });
  const stageTimeline = $derived(
    [...findings].sort((a, b) => {
      const at = a.time_first_seen_ms ?? Number.MAX_SAFE_INTEGER;
      const bt = b.time_first_seen_ms ?? Number.MAX_SAFE_INTEGER;
      return at - bt || b.confidence - a.confidence;
    }),
  );
  const matchedProtocol = $derived.by(() => {
    if (decision?.matched_protocol) return decision.matched_protocol;
    const step = trace?.steps.find((entry) => entry.matched && entry.finding_protocol);
    return step?.finding_protocol ?? null;
  });
  const matchedSource = $derived(
    trace?.steps.find((entry) => entry.matched)?.source ?? null,
  );
  const decisionRule = $derived(
    decisionSourceLabel(decision?.matched_rule, decision?.reason, matchedSource),
  );
  const clientShare = $derived(
    flow && flow.total_bytes > 0 ? flow.client_bytes / flow.total_bytes : 0,
  );
  const maxBucket = $derived(flow ? Math.max(1, ...flow.packet_sizes) : 1);
  const bucketLabels = ['≤63', '64–127', '128–255', '256–511', '512–1023', '1024–1499', '1500–8999', '9000+'];
  const feedbackFlagged = $derived(feedbackItems.some((item) => item.key === `flow:${flowId}`));

  function elapsed(ms: number | null | undefined): string {
    if (!flow || ms === null || ms === undefined) return '—';
    return `+${formatDurationMs(Math.max(0, ms - flow.started_ms))}`;
  }

  async function copyJson() {
    if (!detail) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(detail, null, 2));
      toasts.ok('Flow detail copied as JSON');
    } catch {
      toasts.error('Clipboard is unavailable in this browser');
    }
  }

  function filterLike() {
    if (!flow) return;
    const query: Record<string, string | number> = {};
    if (flow.sni) query.q = flow.sni;
    else if (flow.client_ip) query.ip = flow.client_ip;
    if (flow.detected_protocols[0]) query.protocol = flow.detected_protocols[0];
    router.navigate('flows', query);
  }

  function flagFalsePositive() {
    if (!flow) return;
    const result = addFeedback({
      kind: 'flow',
      flowId: flow.id,
      protocols: flow.detected_protocols ?? [],
      summary: `${flow.client} → ${flow.server} · ${flow.protocol}${flow.sni ? ` · ${flow.sni}` : ''}`,
    });
    feedbackItems = result.items;
    if (result.added) toasts.ok('Flagged locally for review — pending review (this browser only)');
    else toasts.warn('This flow is already flagged locally.');
  }

  async function printReport() {
    printing = true;
    await tick();
    try {
      window.print();
    } finally {
      printing = false;
    }
  }
</script>

<Drawer title={`Flow #${flowId}`} subtitle={flow ? `${flow.client} → ${flow.server}` : 'Loading flow…'} onclose={onclose} width="wide">
  {#if loading}
    <div class="stack"><div class="skeleton" style="height: 34px"></div><div class="skeleton" style="height: 120px"></div><div class="skeleton" style="height: 180px"></div></div>
  {:else if error}
    <div class="notice danger"><TriangleAlert size={15} /><div class="grow">{error}</div><button class="btn small" onclick={() => void load()}>Retry</button></div>
  {:else if detail && flow}
    <div class="row wrap between no-print">
      <div class="row wrap">
        <span class="pill {flow.action}" style="font-size: 12px; padding: 3px 9px">{titleCase(flow.action)}</span>
        {#if flow.blocked}<span class="badge danger">enforced drop</span>{:else if ['drop', 'reject'].includes(flow.action)}<span class="badge warn">not enforced</span>{/if}
        {#if flow.incomplete}<span class="badge warn">incomplete stream</span>{/if}
        {#if flow.closed}<span class="badge">closed</span>{/if}
        <span class="badge plain">{detail.provenance.mode}{detail.provenance.dry_run ? ' · dry run' : ''}</span>
      </div>
      <div class="row wrap">
        <button class="btn small ghost" type="button" onclick={flagFalsePositive} disabled={feedbackFlagged} title="Store local feedback in this browser only; it is not sent to the server">
          <Flag size={13} /> {feedbackFlagged ? 'Flagged (pending review)' : 'Flag false positive (local)'}
        </button>
        <button class="btn small ghost" onclick={filterLike}><Filter size={13} /> Filter like this</button>
        <button class="btn small ghost" onclick={copyJson}><Copy size={13} /> Copy JSON</button>
        <button class="btn small ghost" onclick={() => void printReport()}><Printer size={13} /> Print</button>
      </div>
    </div>

    {#if decision}
      <div class="notice mt-12 {actionTone(decision.action) === 'danger' ? 'danger' : actionTone(decision.action) === 'ok' ? 'ok' : 'warn'}">
        <div class="grow">
          <div class="row wrap" style="gap: 6px">
            <strong>{decisionQuestion(decision.action)}</strong>
            <span class="pill {decision.action}">{titleCase(decision.action)}</span>
          </div>
          <div class="mt-4">{decision.reason}.</div>
          <div class="small mt-4">
            Matched rule / policy source: <span class="mono">{decisionRule}</span>
            {#if decision.matched_protocol}
              · matched finding <span class="pill">{decision.matched_protocol}</span>
              {#if decision.matched_confidence !== null && decision.matched_confidence !== undefined}
                <span class="mono">at {percent(decision.matched_confidence, 1)} ({Number(decision.matched_confidence).toFixed(2)})</span>
              {/if}
            {/if}
          </div>
          {#if (decision.reason_codes ?? []).length > 0}
            <div class="row wrap mt-8">
              {#each decision.reason_codes ?? [] as code}
                <span class="pill heuristic">{code}</span>
              {/each}
            </div>
          {/if}
          {#if ['drop', 'reject'].includes(decision.action) && !flow.blocked}
            <div class="small mt-4">This is the policy outcome; packets were not dropped unless enforcement is active and not dry-run.</div>
          {/if}
        </div>
      </div>
    {/if}

    {#if detail.rule_context_error}
      <div class="notice warn mt-8" role="status">Rule trace unavailable: {detail.rule_context_error}</div>
    {/if}
    {#if detail.provenance.enforcement_active}
      <div class="notice danger mt-8">Enforcement is active and not in dry-run: this policy outcome is being applied to packets.</div>
    {:else if detail.provenance.dry_run}
      <div class="notice warn mt-8">Dry-run: policy outcomes were evaluated but packets were accepted.</div>
    {:else}
      <div class="notice mt-8">Monitor/observation context: a drop outcome is a policy verdict, not an enforced packet drop.</div>
    {/if}

    <div class="section-title">Flow summary</div>
    <div class="card">
      <dl class="kv">
        <dt>Transport</dt><dd class="mono">{flow.protocol}</dd>
        <dt>Detected protocols</dt><dd>{#each flow.detected_protocols as protocol}<span class="pill">{protocol}</span>{:else}<span class="muted">none</span>{/each}</dd>
        <dt>Flow confidence</dt><dd class="mono">{percent(flow.confidence, 1)}</dd>
        <dt>Duration</dt><dd class="mono">{formatDurationMs(flow.duration_ms)}</dd>
        <dt>First seen</dt><dd class="mono">{formatDateTime(flow.started_ms)}</dd>
        <dt>Last seen</dt><dd class="mono">{formatDateTime(flow.last_seen_ms)}</dd>
        <dt>Matched rule</dt><dd class="mono">{flow.matched_rule ?? 'none (policy default / allowlist)'}</dd>
      </dl>
    </div>

    <div class="section-title">What this does not prove</div>
    <ul class="evidence-limits stack tight small muted">
      {#each detail.what_this_does_not_prove as item}
        <li>{item}</li>
      {/each}
    </ul>

    <div class="mt-12"><DisclosureControls scope="flow" label="Flow detail sections" /></div>

    <Disclosure scope="flow" section="findings" title="Detection findings" print={printing}>
      <FindingList {findings} {registry} {matchedProtocol} startedMs={flow.started_ms} />
    </Disclosure>

    <Disclosure scope="flow" section="transport" title="Transport statistics" print={printing}>
      <div class="card">
        <div class="row between small muted"><span>Client → server</span><span>{formatBytes(flow.client_bytes)} / {formatBytes(flow.total_bytes)}</span></div>
        <div class="bar-track mt-8" style="height: 9px">
          <div class="bar-fill" style="width: {clientShare * 100}%; background: var(--chart-1)"></div>
        </div>
        <div class="row between mt-12 small">
          <span><span class="mono">{formatNumber(flow.client_packets)}</span> client packets</span>
          <span><span class="mono">{formatNumber(flow.server_packets)}</span> server packets</span>
        </div>
        <div class="row between mt-8 small muted"><span>Client</span><span class="mono">{flow.client}</span></div>
        <div class="row between mt-8 small muted"><span>Server</span><span class="mono">{flow.server}</span></div>
      </div>
      {#if (flow.datagrams_retained ?? 0) > 0 || (flow.datagrams_dropped ?? 0) > 0 || (flow.datagrams_truncated ?? 0) > 0 || flow.protocol === 'udp'}
        <div class="small muted">
          UDP retention: {flow.datagrams_retained ?? 0} datagram(s) retained · {flow.datagrams_dropped ?? 0} dropped · {flow.datagrams_truncated ?? 0} truncated (bounded per-direction window).
        </div>
      {/if}
    </Disclosure>

    <Disclosure scope="flow" section="application" title="Application protocol metadata" print={printing}>
      <div class="card">
        <dl class="kv">
          {#if flow.http_method}<dt>HTTP</dt><dd class="mono">{flow.http_method} {flow.http_target ?? ''}{flow.http_host ? ` · Host ${flow.http_host}` : ''}</dd>{/if}
          {#if flow.dns_names.length}<dt>DNS names</dt><dd class="mono wrap-any">{flow.dns_names.join(', ')}{flow.dns_qtype ? ` (${flow.dns_qtype})` : ''}</dd>{/if}
          {#if flow.sni}<dt>SNI</dt><dd class="mono wrap-any">{flow.sni}</dd>{/if}
          {#if flow.alpn.length}<dt>ALPN</dt><dd class="mono wrap-any">{flow.alpn.join(', ')}</dd>{/if}
          {#if flow.dns_queries?.length}<dt>DNS queries</dt><dd class="mono wrap-any">{flow.dns_queries.join(', ')}</dd>{/if}
          {#if flow.dns_answer_ips?.length}<dt>DNS answer addresses</dt><dd class="mono wrap-any">{flow.dns_answer_ips.join(', ')}</dd>{/if}
          {#if Object.keys(flow.categories).length > 0}
            <dt>Category heuristics</dt>
            <dd>
              {#each Object.entries(flow.categories).filter(([, score]) => score > 0) as [name, score]}
                <span class="pill {['proxy_transport', 'obfuscation'].includes(name) ? 'heuristic' : ''}">{name} {score.toFixed(2)}</span>
              {/each}
              <div class="hint mt-4">Ranking aids over observed signals; protocol findings above carry their own evidence and confidence.</div>
            </dd>
          {/if}
          {#if Object.keys(flow.categories).length === 0 && !flow.sni && !flow.http_method && !flow.alpn.length && flow.dns_names.length === 0}
            <dt>Metadata</dt><dd class="muted">No application metadata was observable for this flow.</dd>
          {/if}
        </dl>
      </div>

      {#if correlations.length > 0}
        <div class="section-title">DNS correlation evidence</div>
        <div class="notice info small">
          <span>{detail.dns_correlation_note || 'DNS correlation is supporting evidence only and never triggers automatic traffic blocking.'}</span>
        </div>
        <div class="stack tight mt-8">
          {#each correlations as item (`${item.flow_id}-${item.domain}`)}
            <div class="card">
              <div class="row wrap between">
                <div class="row wrap">
                  <span class="strong">{item.domain}</span>
                  <span class="badge {correlationTone(item.association)}">{correlationLabel(item.association)}</span>
                  {#if item.simulated}<span class="badge demo">DEMO DATA</span>{/if}
                  {#if item.pihole_blocked}<span class="pill drop">{item.pihole_status}</span>{/if}
                </div>
                <span class="mono small">confidence {percent(item.confidence, 1)}</span>
              </div>
              <dl class="kv mt-8">
                <dt>Pi-hole query</dt>
                <dd class="mono small">{item.query_id !== null ? `#${item.query_id}` : 'record'} · {formatDateTime(item.dns_timestamp_ms)} · {item.pihole_status ?? 'unknown status'}</dd>
                <dt>Flow timing</dt>
                <dd class="mono small">started {formatDateTime(item.flow_started_ms)} (Δ {formatDurationMs(Math.abs(item.time_delta_ms))} after query)</dd>
                <dt>Client / resolved IPs</dt>
                <dd class="mono small">{item.client_ip}{#if item.resolved_ips.length} → {item.resolved_ips.join(', ')}{:else} · no resolved IP from Pi-hole API{/if}</dd>
                <dt>Flow context</dt>
                <dd class="small">{item.detected_protocols.join(', ') || item.protocol} · action {item.flow_action}{#if item.matched_rule} · {item.matched_rule}{/if}{#if item.sni} · SNI {item.sni}{/if}</dd>
              </dl>
              <div class="section-title" style="margin-top: 12px">Evidence</div>
              <ul class="stack tight small">
                {#each item.evidence as line}<li>› {line}</li>{/each}
              </ul>
              {#if item.caveats.length > 0}
                <div class="section-title" style="margin-top: 12px">Caveats and ambiguity</div>
                <ul class="stack tight small muted">
                  {#each item.caveats as line}<li>⚠ {line}</li>{/each}
                </ul>
              {/if}
            </div>
          {/each}
        </div>
      {/if}
    </Disclosure>

    <Disclosure scope="flow" section="fingerprints" title="TLS and QUIC fingerprints" print={printing}>
      <div class="card">
        <dl class="kv">
          <dt>TLS offered</dt><dd class="mono">{flow.tls_offered_version ?? 'Not observed'}</dd>
          <dt>TLS negotiated</dt><dd class="mono">{flow.tls_negotiated_version ?? flow.tls_version ?? 'Not observed'}</dd>
          <FingerprintFields {flow} canonical />
        </dl>
        <p class="hint mt-8">Offered versions come from the ClientHello. The negotiated version comes from the ServerHello. A legacy 0x0303 value alone cannot establish TLS 1.3.</p>
        <p class="hint mt-4">Fingerprints describe observable handshake features. A match alone does not establish malicious activity.</p>
      </div>
    </Disclosure>

    <Disclosure scope="flow" section="trace" title="Decision trace" print={printing}>
      {#if trace}
        {#if decision}
          <div class="notice info small">
            <span>
              Outcome: <strong>{titleCase(decision.action)}</strong> · matched rule / source: <span class="mono">{decisionRule}</span>
              {#if decision.matched_protocol}
                · finding <span class="mono">{decision.matched_protocol}</span>{#if decision.matched_confidence !== null && decision.matched_confidence !== undefined} at {percent(decision.matched_confidence, 1)}{/if}
              {/if}
            </span>
          </div>
        {/if}
        <div class="mt-8">
          <TraceStepList steps={trace.steps} />
        </div>
        <div class="small muted mt-8">
          Policy version {detail.thresholds.policy_version} · auto-block ≥ {detail.thresholds.auto_block_confidence.toFixed(2)} · monitor ≥ {detail.thresholds.monitor_confidence.toFixed(2)} · detection {detail.thresholds.detection_enabled ? 'enabled' : 'disabled'}
        </div>
      {:else}
        <p class="muted small">No rule steps were recorded for this flow.</p>
      {/if}
      <div class="section-title">Handshake &amp; action timeline</div>
      <div class="card stack tight">
        <dl class="kv">
          <dt>First finding</dt>
          <dd class="mono">
            {#if flow.first_finding_ms}
              {elapsed(flow.first_finding_ms)} from flow start · {formatDateTime(flow.first_finding_ms)}
            {:else}
              No finding recorded
            {/if}
          </dd>
          <dt>First decision</dt>
          <dd class="mono">
            {#if flow.first_decision_ms}
              {elapsed(flow.first_decision_ms)} from flow start · {formatDateTime(flow.first_decision_ms)}
            {:else}
              No decision recorded
            {/if}
          </dd>
        </dl>
        <div class="section-title" style="margin-top: 10px">Handshake stage timeline</div>
        {#if stageTimeline.length === 0}
          <div class="small muted">No structured findings recorded for handshake stages.</div>
        {:else}
          <ol class="timeline">
            {#each stageTimeline as finding, index (`${finding.protocol}-${finding.handshake_stage ?? 'stage'}-${index}`)}
              <li class="timeline-row">
                <span class="mono small muted nowrap">{elapsed(finding.time_first_seen_ms)}</span>
                <span class="pill">{finding.protocol}</span>
                <div class="grow">
                  <div class="small">
                    <span class="mono">{finding.handshake_stage ?? 'metadata'}</span>
                    {#if finding.direction}<span class="muted"> · {finding.direction.replaceAll('_', ' ')}</span>{/if}
                    {#if finding.observed_layer}<span class="muted"> · {finding.observed_layer}</span>{/if}
                    <span class="mono"> · {percent(finding.confidence, 1)}</span>
                    {#if strongestFinding && finding.protocol === strongestFinding.protocol && finding.handshake_stage === strongestFinding.handshake_stage && finding.confidence === strongestFinding.confidence}
                      <span class="badge accent" style="margin-left: 4px">strongest evidence</span>
                    {/if}
                    {#if finding.auto_action_eligible}<span class="badge warn" style="margin-left: 4px">action eligible</span>{/if}
                  </div>
                  {#if finding.evidence.length > 0}
                    <div class="small muted">{finding.evidence.slice(0, 2).join(' · ')}</div>
                  {/if}
                  {#if finding.limitation}
                    <div class="small muted">Hidden / limit: {finding.limitation}</div>
                  {/if}
                </div>
              </li>
            {/each}
          </ol>
        {/if}
        {#if transitions.length === 0}
          <div class="small muted">No action transitions were recorded for this flow.</div>
        {:else}
          <ol class="timeline">
            {#each transitions as transition, index (`${transition.ts_ms}-${index}`)}
              <li class="timeline-row">
                <span class="mono small muted nowrap">{elapsed(transition.ts_ms)}</span>
                <span class="pill {transition.action}">{titleCase(transition.action)}</span>
                <div class="grow">
                  <div class="small">
                    <span class="mono">{transition.matched_rule ?? 'Policy default'}</span>
                    {#if transition.matched_protocol}
                      · finding <span class="pill">{transition.matched_protocol}</span>
                      {#if transition.matched_confidence !== null && transition.matched_confidence !== undefined}
                        <span class="mono">{percent(transition.matched_confidence, 1)}</span>
                      {/if}
                    {/if}
                    {#if ['drop', 'reject'].includes(transition.action)}
                      <span class="badge {transition.blocked ? 'danger' : 'warn'}" style="margin-left: 4px">{transition.blocked ? 'enforced in kernel' : 'policy verdict only'}</span>
                    {/if}
                  </div>
                  <div class="small muted">{transition.reason}</div>
                </div>
              </li>
            {/each}
          </ol>
        {/if}
      </div>
    </Disclosure>

    <Disclosure scope="flow" section="parser" title="Advanced parser details" print={printing}>
        <div class="card">
          <dl class="kv">
            <dt>Proxy heuristic</dt><dd class="mono">{flow.proxy_score.toFixed(2)} <span class="muted small">(ranking aid only)</span></dd>
            {#if flow.tls_cipher_count > 0}
              <dt>TLS details</dt><dd>{flow.tls_cipher_count} ciphers · {flow.tls_extension_count} extensions · {flow.tls_grease_count} GREASE values{flow.tls_ech_present ? ' · ECH present' : ''}</dd>
            {/if}
            {#if flow.tls_grease}
              {#each [
                { label: 'GREASE ciphers', values: flow.tls_grease.cipher_suites },
                { label: 'GREASE extensions', values: flow.tls_grease.extensions },
                { label: 'GREASE groups', values: flow.tls_grease.supported_groups },
              ] as { label, values }}
                {#if values.length > 0}
                  <dt>{label}</dt><dd class="mono">{values.map((value) => `0x${value.toString(16).padStart(4, '0')}`).join(', ')}</dd>
                {/if}
              {/each}
            {/if}
          </dl>
        </div>
      <div class="section-title">Packet size distribution</div>
      <div class="card">
        <div class="histogram" role="img" aria-label="Packet sizes by length bucket">
          {#each flow.packet_sizes as count, index}
            <div style="flex: 1; display: flex; flex-direction: column; align-items: center; gap: 4px">
              <span class="faint" style="font-size: 10px">{count > 0 ? formatNumber(count) : ''}</span>
              <div class="bar" style="height: {Math.max(2, (count / maxBucket) * 54)}px; width: 100%" title={`${bucketLabels[index]} bytes: ${count} packets`}></div>
              <span class="faint" style="font-size: 9.5px">{bucketLabels[index]}</span>
            </div>
          {/each}
        </div>
      </div>

      {#if flow.evidence.length > 0}
        <div class="section-title">Observed evidence</div>
        <div class="stack tight">
          {#each flow.evidence as item}
            <div class="notice"><span class="mono small">›</span><span class="wrap-any">{item}</span></div>
          {/each}
        </div>
      {/if}
    </Disclosure>

    <Disclosure scope="flow" section="raw" title="Raw structured evidence" print={printing}>
      {#if display.open('flow', 'raw')}
        <pre class="structured-evidence mono">{JSON.stringify(detail, null, 2)}</pre>
      {/if}
    </Disclosure>

  {/if}
</Drawer>

<style>
  .timeline {
    list-style: none;
    margin: 4px 0 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .timeline-row {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    padding: 8px 10px;
    border: 1px solid var(--line);
    border-radius: 8px;
    background: var(--bg-2);
  }
  .mt-4 { margin-top: 4px; }
  @media (max-width: 720px) {
    .timeline-row {
      flex-wrap: wrap;
    }
  }
</style>
