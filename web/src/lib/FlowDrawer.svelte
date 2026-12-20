<script lang="ts">
  import { Copy, Filter, Printer, TriangleAlert } from '@lucide/svelte';
  import Drawer from './Drawer.svelte';
  import { apiFetch } from './session.svelte';
  import { toasts } from './toasts.svelte';
  import { router } from './router.svelte';
  import { correlationLabel, correlationTone } from './integrations';
  import type { FlowDetail } from './types';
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
  let loading = $state(true);
  let error = $state<string | null>(null);

  async function load() {
    loading = true;
    error = null;
    try {
      detail = await apiFetch<FlowDetail>(`/api/v1/flows/${flowId}`);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to load flow';
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    if (flowId) void load();
  });

  const flow = $derived(detail?.flow);
  const trace = $derived(detail?.trace);
  const decision = $derived(trace?.decision);
  const correlations = $derived(detail?.dns_correlations ?? flow?.dns_correlations ?? []);
  const clientShare = $derived(
    flow && flow.total_bytes > 0 ? flow.client_bytes / flow.total_bytes : 0,
  );
  const maxBucket = $derived(flow ? Math.max(1, ...flow.packet_sizes) : 1);
  const bucketLabels = ['≤63', '64–127', '128–255', '256–511', '512–1023', '1024–1499', '1500–8999', '9000+'];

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

  function printReport() {
    window.print();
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
      <div class="row">
        <button class="btn small ghost" onclick={filterLike}><Filter size={13} /> Filter like this</button>
        <button class="btn small ghost" onclick={copyJson}><Copy size={13} /> Copy JSON</button>
        <button class="btn small ghost" onclick={printReport}><Printer size={13} /> Print</button>
      </div>
    </div>

    {#if decision}
      <div class="notice mt-12 {actionTone(decision.action) === 'danger' ? 'danger' : actionTone(decision.action) === 'ok' ? 'ok' : 'warn'}">
        <div>
          <strong>{titleCase(decision.action)}</strong> — {decision.reason}.
          {#if decision.matched_rule} <span class="mono">[{decision.matched_rule}]</span>{/if}
          {#if ['drop', 'reject'].includes(decision.action) && !flow.blocked}
            <span class="small"> This is the policy outcome; packets were not dropped unless enforcement is active and not dry-run.</span>
          {/if}
        </div>
      </div>
    {/if}

    <div class="section-title">Traffic shape</div>
    <div class="grid two">
      <div class="card">
        <dl class="kv">
          <dt>Transport</dt><dd class="mono">{flow.protocol}</dd>
          <dt>Detected protocols</dt><dd>{#each flow.detected_protocols as p}<span class="pill">{p}</span>{:else}<span class="muted">none</span>{/each}</dd>
          <dt>Confidence</dt><dd class="mono">{percent(flow.confidence)}</dd>
          <dt>Proxy score</dt><dd class="mono">{flow.proxy_score.toFixed(2)}</dd>
          <dt>Duration</dt><dd class="mono">{formatDurationMs(flow.duration_ms)}</dd>
          <dt>First seen</dt><dd class="mono">{formatDateTime(flow.started_ms)}</dd>
          <dt>Last seen</dt><dd class="mono">{formatDateTime(flow.last_seen_ms)}</dd>
          <dt>Matched rule</dt><dd class="mono">{flow.matched_rule ?? 'none (default)'}</dd>
        </dl>
      </div>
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

    <div class="section-title">Protocol metadata</div>
    <div class="card">
      <dl class="kv">
        {#if flow.sni}<dt>SNI</dt><dd class="mono">{flow.sni}</dd>{/if}
        {#if flow.alpn.length}<dt>ALPN</dt><dd class="mono">{flow.alpn.join(', ')}</dd>{/if}
        {#if flow.tls_version}<dt>TLS version</dt><dd class="mono">{flow.tls_version}</dd>{/if}
        {#if flow.tls_ja3}<dt>JA3-style</dt><dd class="mono wrap-any">{flow.tls_ja3}</dd>{/if}
        {#if flow.tls_cipher_count > 0}<dt>TLS details</dt><dd>{flow.tls_cipher_count} ciphers · {flow.tls_extension_count} extensions · {flow.tls_grease_count} GREASE flow{flow.tls_grease_count === 1 ? '' : 's'}{flow.tls_ech_present ? ' · ECH present' : ''}</dd>{/if}
        {#if flow.http_method}<dt>HTTP</dt><dd class="mono">{flow.http_method} {flow.http_target ?? ''}{flow.http_host ? ` · Host ${flow.http_host}` : ''}</dd>{/if}
        {#if flow.dns_names.length}<dt>DNS names</dt><dd class="mono wrap-any">{flow.dns_names.join(', ')}{flow.dns_qtype ? ` (${flow.dns_qtype})` : ''}</dd>{/if}
        {#if Object.keys(flow.categories).length > 0}
          <dt>Category scores</dt>
          <dd>{#each Object.entries(flow.categories).filter(([, score]) => score > 0) as [name, score]}<span class="pill {['proxy_transport', 'obfuscation'].includes(name) ? 'heuristic' : ''}">{name} {score.toFixed(2)}</span>{/each}</dd>
        {/if}
        {#if Object.keys(flow.categories).length === 0 && !flow.sni && !flow.http_host && flow.dns_names.length === 0}
          <dt>Metadata</dt><dd class="muted">No application metadata was observable for this flow.</dd>
        {/if}
      </dl>
    </div>

    {#if flow.evidence.length > 0}
      <div class="section-title">Observed evidence</div>
      <div class="stack tight">
        {#each flow.evidence as item}
          <div class="notice"><span class="mono small">›</span><span>{item}</span></div>
        {/each}
      </div>
    {/if}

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

    <div class="section-title">Decision trace</div>
    {#if detail.rule_context_error}
      <div class="notice warn">Rule trace unavailable: {detail.rule_context_error}</div>
    {:else if trace}
      {#each trace.steps as step, index (step.rule + index)}
        <div class="trace-step {step.matched ? 'matched' : 'skipped'}">
          <span class="step-index">{index + 1}</span>
          <div>
            <div class="step-rule">{step.rule}</div>
            <div class="step-reason">{step.reason} · {step.source}{step.source === 'rule' ? ` · priority ${step.priority}` : ''}</div>
          </div>
          <span class="pill {step.action} {step.source === 'builtin' ? 'heuristic' : ''}">{step.action}{step.matched ? ' · matched' : ''}</span>
        </div>
      {/each}
      <div class="small muted mt-8">
        Policy version {detail.thresholds.policy_version} · auto-block ≥ {detail.thresholds.auto_block_confidence.toFixed(2)} · monitor ≥ {detail.thresholds.monitor_confidence.toFixed(2)} · detection {detail.thresholds.detection_enabled ? 'enabled' : 'disabled'}
      </div>
      {#if detail.provenance.enforcement_active}
        <div class="notice danger mt-8">Enforcement is active and not in dry-run: this policy outcome is being applied to packets.</div>
      {:else if detail.provenance.dry_run}
        <div class="notice warn mt-8">Dry-run: policy outcomes were evaluated but packets were accepted.</div>
      {:else}
        <div class="notice mt-8">Monitor/observation context: a drop outcome is a policy verdict, not an enforced packet drop.</div>
      {/if}
    {/if}

    <div class="section-title">What this does not prove</div>
    <ul class="stack tight small muted">
      {#each detail.what_this_does_not_prove as item}
        <li>{item}</li>
      {/each}
    </ul>
  {/if}
</Drawer>
