<script lang="ts">
  import Disclosure from '../lib/Disclosure.svelte';
  import DisclosureControls from '../lib/DisclosureControls.svelte';
  import TableColumns from '../lib/TableColumns.svelte';
  import { display } from '../lib/display.svelte';
  import { onMount } from 'svelte';
  import {
    Activity,
    ArrowUpRight,
    CheckCircle2,
    CirclePlay,
    RefreshCw,
    Shield,
    SlidersHorizontal,
    TriangleAlert,
    Wifi,
  } from '@lucide/svelte';
  import { apiFetch, session } from '../lib/session.svelte';
  import { status } from '../lib/status.svelte';
  import { router } from '../lib/router.svelte';
  import TrafficChart from '../lib/TrafficChart.svelte';
  import BarList from '../lib/BarList.svelte';
  import EmptyState from '../lib/EmptyState.svelte';
  import type { Readiness, StatusData } from '../lib/types';
  import {
    formatLastPacket,
    modeLabel,
    readinessStateMeta,
    restartPendingReasons,
  } from '../lib/readiness';
  import {
    actionTone,
    formatBytes,
    formatNumber,
    formatRate,
    formatTime,
    percent,
    titleCase,
  } from '../lib/format';

  let data = $state<StatusData | null>(null);
  let readiness = $state<Readiness | null>(null);
  let loading = $state(true);
  let error = $state<string | null>(null);
  let metric = $state<'bps' | 'pps'>('bps');
  let refreshedAt = $state(0);

  async function load(silent = false, manual = false) {
    if (status.paused && !manual) return;
    if (!silent) loading = true;
    try {
      const [overviewResult, readinessResult] = await Promise.allSettled([
        apiFetch<StatusData>('/api/v1/overview'),
        apiFetch<Readiness>('/api/v1/readiness'),
      ]);
      if (overviewResult.status === 'fulfilled') {
        data = overviewResult.value;
        refreshedAt = Date.now();
        error = null;
      } else {
        const err = overviewResult.reason;
        error = err instanceof Error ? err.message : 'Unable to load overview';
      }
      if (readinessResult.status === 'fulfilled') {
        readiness = readinessResult.value;
      }
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    void load(false, true);
    const timer = window.setInterval(() => {
      if (!status.paused) void load(true);
    }, 3000);
    return () => window.clearInterval(timer);
  });

  $effect(() => {
    if (status.data && !data) data = status.data;
  });

  const metrics = $derived(data?.metrics);
  const history = $derived(data?.history ?? []);
  const protocols = $derived(
    Object.entries(metrics?.protocols ?? {})
      .map(([label, value]) => ({ label, value }))
      .sort((a, b) => b.value - a.value),
  );
  const destinations = $derived(
    (data?.top_destinations ?? []).map((item) => ({
      label: item.name,
      value: item.bytes,
      sub: `${item.flows} flow${item.flows === 1 ? '' : 's'}`,
    })),
  );
  const actions = $derived(
    Object.entries(data?.flow_actions ?? {})
      .map(([action, count]) => ({ label: titleCase(action), value: count, action })),
  );
  const decisionCounts = $derived.by(() => {
    let dropPath = 0;
    let total = 0;
    for (const [action, count] of Object.entries(data?.flow_actions ?? {})) {
      total += count;
      if (action === 'drop' || action === 'reject') dropPath += count;
    }
    return { dropPath, total, share: total > 0 ? dropPath / total : 0 };
  });
  const pihole = $derived(data?.integrations?.pihole ?? null);
  const recentDetections = $derived(
    (data?.recent_events ?? []).slice(0, 4).map((event) => ({
      id: event.id,
      flowId: event.flow_id,
      action: event.action,
      confidence: event.confidence,
      protocols: (event.protocols ?? []).slice(0, 3),
      label: event.matched_protocol ?? event.findings?.[0]?.protocol ?? event.protocols?.[0] ?? event.transport,
      target: event.sni ?? event.dns_names?.[0] ?? event.dst,
      matchedRule: event.matched_rule,
    })),
  );
  const topProtocols = $derived(protocols.slice(0, 5));

  const stateMeta = $derived(readiness ? readinessStateMeta(readiness.state) : null);
  const configuredModeText = $derived(
    modeLabel(
      readiness?.mode_configured ?? data?.mode_configured ?? data?.mode,
      readiness?.dry_run_configured ?? data?.dry_run_configured ?? data?.dry_run ?? false,
    ),
  );
  const effectiveModeText = $derived(
    modeLabel(
      readiness?.mode_effective ?? data?.mode_effective ?? data?.mode,
      readiness?.dry_run_effective ?? data?.dry_run ?? false,
    ),
  );
  const restartPending = $derived(Boolean(readiness?.restart_pending || data?.restart_pending));
  const restartReasons = $derived.by(() => {
    if (!restartPending) return [];
    if (data?.restart_pending_reasons?.length) return data.restart_pending_reasons;
    const reasons = restartPendingReasons(readiness);
    if (reasons.length > 0) return reasons;
    if (data?.mode_configured && data?.mode_effective && data.mode_configured !== data.mode_effective) {
      return [`Configured mode ${modeLabel(data.mode_configured)} differs from effective mode ${modeLabel(data.mode_effective)}.`];
    }
    return ['Configured mode or dry-run differs from the effective runtime; restart Axion to apply.'];
  });
  const counters = $derived.by(() => ({
    packets: readiness?.packets_total ?? metrics?.packets_total ?? 0,
    bytes: readiness?.bytes_total ?? metrics?.bytes_total ?? 0,
    lastPacketMs: readiness?.last_packet_ms ?? metrics?.last_packet_ms ?? null,
    lastPacketAgeMs: readiness?.last_packet_age_ms ?? null,
    captureDrops: readiness?.capture_drops ?? metrics?.capture_drops ?? 0,
    queueDrops: readiness?.queue_drops ?? metrics?.queue_drops ?? 0,
    enforcementErrors: readiness?.enforcement_errors ?? metrics?.enforcement_errors ?? 0,
    parserTruncations: readiness?.parser_truncations ?? metrics?.parser_truncations ?? 0,
    reassemblyTruncations: readiness?.reassembly_truncations ?? metrics?.reassembly_truncations ?? 0,
    budgetExhaustions: readiness?.budget_exhaustions ?? metrics?.budget_exhaustions ?? 0,
    flowExpirations: readiness?.flow_expirations ?? metrics?.flow_expirations ?? 0,
    ambiguities: readiness?.ambiguities ?? metrics?.ambiguities ?? 0,
    finalizedFlows: readiness?.finalized_flows ?? metrics?.finalized_flows ?? 0,
    flowReuses: metrics?.flow_reuses ?? 0,
  }));

  const attention = $derived.by(() => {
    const items: { tone: 'warn' | 'danger' | 'info'; title: string; detail: string; link?: string }[] = [];
    if (data?.capture?.last_error) {
      items.push({ tone: 'danger', title: 'Capture stopped with an error', detail: data.capture.last_error, link: 'capture' });
    }
    if (metrics && metrics.enforcement_errors > 0) {
      items.push({
        tone: 'danger',
        title: 'Enforcement errors detected',
        detail: `${metrics.enforcement_errors} NFQUEUE verdict or loop errors have been recorded.`,
        link: 'capture',
      });
    }
    if (metrics && (metrics.capture_drops > 0 || metrics.queue_drops > 0 || metrics.fragment_drops > 0)) {
      items.push({
        tone: 'warn',
        title: 'Packet pressure observed',
        detail: `${metrics.capture_drops} capture, ${metrics.queue_drops} queue and ${metrics.fragment_drops} fragment drops.`,
        link: 'capture',
      });
    }
    if (pihole?.enabled && (pihole.state === 'error' || pihole.state === 'degraded')) {
      items.push({
        tone: pihole.state === 'error' ? 'danger' : 'warn',
        title: pihole.state === 'error' ? 'Pi-hole integration unreachable' : 'Pi-hole integration degraded',
        detail: `${pihole.last_error ?? 'The optional Pi-hole API poll failed.'} Retained data may be stale; packet processing and enforcement are unaffected.`,
        link: 'integrations',
      });
    }
    if (pihole?.enabled && pihole.state === 'connected' && pihole.last_recovery_ms) {
      items.push({
        tone: 'info',
        title: 'Pi-hole integration recovered',
        detail: `Connection restored; last successful sync ${formatTime(pihole.last_success_ms)}.`,
        link: 'integrations',
      });
    }
    if (data?.runtime && data.runtime.available && !data.runtime.config_writable) {
      items.push({
        tone: 'info',
        title: 'Configuration is read-only',
        detail: 'Edits from System will be rejected until the config file is writable by the service.',
        link: 'system',
      });
    }
    return items;
  });

  const onboarding = $derived(!loading && !!data && (data.active_flows ?? 0) === 0 && (data.event_buffer ?? 0) === 0);
  const onboardingCopy = $derived.by(() => {
    const state = readiness?.state;
    if (data?.capture?.last_error || state === 'error') {
      return {
        title: 'Capture is not delivering traffic',
        sub: `Capture reported an error: ${data?.capture?.last_error ?? 'check Capture & Enforcement and System diagnostics.'}`,
      };
    }
    if (state === 'api_only') {
      return {
        title: 'API-only mode',
        sub: 'No capture backend is configured, so no traffic is inspected. Choose an interface in Capture & Enforcement or enable WireGuard ingress.',
      };
    }
    if (state === 'stopped') {
      return {
        title: 'Capture is stopped',
        sub: 'No observation path is active. Start capture or attach inline enforcement in Capture & Enforcement.',
      };
    }
    if (state === 'waiting_for_traffic') {
      return {
        title: 'Waiting for traffic',
        sub: 'Capture is running, but no packets have reached the engine yet. Send ordinary traffic through the selected interface.',
      };
    }
    if (state === 'setup_pending') {
      return { title: 'Setup pending', sub: 'Complete first-boot setup to start observing traffic.' };
    }
    if (state === 'monitoring' || state === 'degraded' || state === 'inline_dry_run' || state === 'enforcing') {
      return {
        title: 'No classified flows yet',
        sub: 'Packets are reaching the engine, but no flows or detections have been recorded yet.',
      };
    }
    if (counters.packets > 0) {
      return {
        title: 'No classified flows yet',
        sub: 'Packets are reaching the engine, but no protocol flows or detections have been recorded yet.',
      };
    }
    return {
      title: 'Get value from this sensor',
      sub: 'No live traffic has been observed yet. These are the fastest useful next steps.',
    };
  });
  const emptyEventsText = $derived.by(() => {
    const state = readiness?.state;
    if (data?.capture?.last_error || state === 'error') return 'Capture error — check System diagnostics.';
    if (state === 'api_only') return 'API-only mode: no traffic is inspected.';
    if (state === 'stopped') return 'Capture is stopped. Start it in Capture & Enforcement.';
    if (state === 'waiting_for_traffic') return 'Waiting for traffic — no packets have reached the engine yet.';
    if (state === 'setup_pending') return 'Complete setup before detections can appear.';
    return data?.demo_enabled
      ? 'No detections yet. Try the Demo Lab or wait for classified traffic.'
      : 'No detections yet. Traffic appears here after capture starts.';
  });
  const emptyFlowsText = $derived.by(() => {
    const state = readiness?.state;
    if (data?.capture?.last_error || state === 'error') return 'Capture error — check System diagnostics.';
    if (state === 'api_only') return 'API-only mode: configure a capture interface to inspect traffic.';
    if (state === 'stopped') return 'Capture is stopped. Start it in Capture & Enforcement.';
    if (state === 'waiting_for_traffic') return 'Capture is running; waiting for the first packet to reach the engine.';
    return data?.demo_enabled
      ? 'Start passive capture or open the Demo Lab to see real parser output.'
      : 'Start passive capture or inspect a capture with PCAP Lab to see parser output.';
  });

  function openFlow(id: number) {
    router.navigate('flows', { flow: id });
  }

  function rowKey(event: KeyboardEvent, run: () => void) {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      run();
    }
  }
</script>

<div class="page-header">
  <div>
    <h2>Overview</h2>
    <p>Am I seeing traffic? What was detected? Live sensor state and recent evidence.</p>
  </div>
  <div class="page-actions">
    <DisclosureControls scope="overview" label="Overview detail sections" />
    <span class="muted small">Updated {refreshedAt ? formatTime(refreshedAt) : '—'}</span>
    <button class="btn" type="button" onclick={() => void load(false, true)} disabled={loading}>
      <RefreshCw size={14} /> Refresh
    </button>
  </div>
</div>

{#if error}
  <div class="notice danger" style="margin-bottom: 14px">
    <TriangleAlert size={15} />
    <div class="grow">{error}</div>
    <button class="btn small" onclick={() => void load(false, true)}>Retry</button>
  </div>
{/if}

{#if loading && !data}
  <div class="kpi-row">
    {#each Array(4) as _}
      <div class="kpi-card"><div class="skeleton" style="width: 45%"></div><div class="skeleton" style="height: 26px; width: 65%; margin-top: 10px"></div></div>
    {/each}
  </div>
  <div class="panel mt-16"><div class="panel-body"><div class="skeleton" style="height: 220px"></div></div></div>
{:else if data}
  {#if restartPending}
    <div class="notice warn" style="margin-bottom: 14px" role="status">
      <TriangleAlert size={15} />
      <div class="grow">
        <strong>Restart pending.</strong>
        Configured {configuredModeText} · effective {effectiveModeText}.
        {#if restartReasons.length > 0}<span>{restartReasons.join(' ')}</span>{/if}
        Mode, dry-run or access changes apply after an Axion restart.
      </div>
      <a class="btn small ghost" href="#/system">System</a>
    </div>
  {/if}

  {#if attention.length > 0}
    <div class="stack tight" style="margin-bottom: 14px">
      {#each attention as item (item.title)}
        <div class="notice {item.tone}">
          <TriangleAlert size={15} />
          <div class="grow"><strong>{item.title}.</strong> {item.detail}</div>
          {#if item.link}
            <a class="btn small ghost" href={`#/${item.link}`}>Open</a>
          {/if}
        </div>
      {/each}
    </div>
  {/if}

  <section class="first-answers" aria-label="Traffic and detection summary">
    <article class="card answer-card traffic-card">
      <div class="kpi-label"><Activity size={13} /> Am I seeing traffic?</div>
      <div class="answer-headline">
        {#if stateMeta}<span class="badge {stateMeta.tone}">{stateMeta.label}</span>{/if}
        <strong class="mono">{formatNumber(counters.packets)} packets</strong>
      </div>
      <p class="small muted">
        {#if counters.lastPacketMs}
          Last packet {formatLastPacket({ last_packet_ms: counters.lastPacketMs, last_packet_age_ms: counters.lastPacketAgeMs })} on <span class="mono">{readiness?.interface ?? data.backend}</span>.
        {:else if readiness?.state === 'api_only'}
          API-only mode: no capture interface is configured, so no traffic is inspected.
        {:else}
          No packet has reached the engine yet. Confirm traffic passes this host.
        {/if}
      </p>
      <div class="row wrap">
        <a class="btn small ghost" href="#/capture">Capture scope <ArrowUpRight size={13} /></a>
      </div>
    </article>

    <article class="card answer-card">
      <div class="kpi-label"><Wifi size={13} /> What was detected?</div>
      {#if topProtocols.length > 0}
        <div class="row wrap answer-headline">
          {#each topProtocols as entry}<span class="pill">{entry.label} <span class="mono">{formatNumber(entry.value)}</span></span>{/each}
        </div>
      {:else}
        <strong class="answer-headline">No classified protocols yet</strong>
      {/if}
      {#if recentDetections.length > 0}
        <ul class="stack tight small answer-list">
          {#each recentDetections as item (item.id)}
            <li>
              <button class="link-button" type="button" onclick={() => openFlow(item.flowId)}>
                <span class="mono">#{item.flowId}</span> {item.label} → {item.target}
              </button>
              <span class="pill {item.action}">{item.action}</span>
              <span class="muted mono">{percent(item.confidence, 0)}</span>
            </li>
          {/each}
        </ul>
      {:else}
        <p class="small muted">{emptyEventsText}</p>
      {/if}
      <div class="row wrap">
        <a class="btn small ghost" href="#/detections">Detections <ArrowUpRight size={13} /></a>
        <a class="btn small ghost" href="#/flows">Flows <ArrowUpRight size={13} /></a>
      </div>
    </article>
  </section>

  <div class="kpi-row">
    <article class="kpi-card">
      <div class="kpi-label"><Activity size={13} /> Throughput</div>
      <div class="kpi-value">{formatRate(metrics?.bps)}</div>
      <div class="kpi-sub">{formatNumber(metrics?.pps)} pps · {formatBytes(metrics?.bytes_total)} total</div>
    </article>
    <article class="kpi-card">
      <div class="kpi-label"><Wifi size={13} /> Active flows</div>
      <div class="kpi-value">{formatNumber(data.active_flows)}</div>
      <div class="kpi-sub">{formatNumber(metrics?.detections_total)} detections · {data.event_buffer} events buffered</div>
    </article>
    <article class="kpi-card">
      <div class="kpi-label"><Shield size={13} /> Decisions</div>
      <div class="kpi-value">{percent(decisionCounts.share, 1)} <span class="muted" style="font-size: 13px">drop-path</span></div>
      <div class="kpi-sub">{formatNumber(decisionCounts.dropPath)} drop-path · {formatNumber(decisionCounts.total)} retained flow{decisionCounts.total === 1 ? '' : 's'}</div>
    </article>
    <article class="kpi-card">
      <div class="kpi-label"><SlidersHorizontal size={13} /> Enforcement</div>
      <div class="kpi-value" style="font-size: 19px; margin-top: 8px">
        {data.enforcement_active ? 'Active' : data.dry_run ? 'Dry run' : (data.mode_effective ?? data.mode) === 'enforce' ? 'Requested' : readiness?.state === 'api_only' ? 'API only' : 'Monitor'}
      </div>
      <div class="kpi-sub">
        {data.backend} · {data.rules.compiled} rules · policy v{data.policy_version}
      </div>
    </article>
  </div>

  {#if onboarding}
    <section class="panel mt-16">
      <div class="panel-head">
        <div>
          <h3>{onboardingCopy.title}</h3>
          <div class="sub">{onboardingCopy.sub}</div>
        </div>
      </div>
      <div class="panel-body">
        <div class="grid three">
          {#if data.demo_enabled}
            <div class="card">
              <div class="kpi-label"><CirclePlay size={13} /> Learn with real data</div>
              <p class="small muted mt-8">Replay embedded captures through the real parser, DPI and rule engine without touching the network.</p>
              <a class="btn mt-12" href="#/demos">Open Demo Lab <ArrowUpRight size={13} /></a>
            </div>
          {/if}
          <div class="card">
            <div class="kpi-label"><SlidersHorizontal size={13} /> Preview blocking safely</div>
            <p class="small muted mt-8">Simulate draft rules against observed flows to see what would change and any likely collateral damage before applying.</p>
            <a class="btn mt-12" href="#/policies">Open Policies <ArrowUpRight size={13} /></a>
          </div>
          <div class="card">
            <div class="kpi-label"><CheckCircle2 size={13} /> Check the data path</div>
            <p class="small muted mt-8">Verify capabilities, interfaces and the NFQUEUE readiness checks before enabling enforcement.</p>
            <a class="btn mt-12" href="#/capture">Open Capture & Enforcement <ArrowUpRight size={13} /></a>
          </div>
        </div>
      </div>
    </section>
  {/if}

  <Disclosure scope="overview" section="traffic" title="Traffic charts and flow decisions">
    <div class="grid main-side mt-16">
      <section class="panel">
        <div class="panel-head">
          <div>
            <h3>Traffic rates</h3>
            <div class="sub">Sampled from the engine · {history.length} points in the retained window</div>
          </div>
          <div class="segmented" role="group" aria-label="Chart metric">
            <button class={metric === 'bps' ? 'active' : ''} onclick={() => (metric = 'bps')}>Throughput</button>
            <button class={metric === 'pps' ? 'active' : ''} onclick={() => (metric = 'pps')}>Packets/s</button>
          </div>
        </div>
        <div class="panel-body">
          <TrafficChart points={history} {metric} label="Live traffic rate" height={240} />
        </div>
      </section>

      <div class="stack">
        <section class="panel">
          <div class="panel-head"><h3>Detected protocols</h3><span class="muted small">cumulative</span></div>
          <div class="panel-body">
            <BarList items={protocols} empty="No classified traffic yet." />
          </div>
        </section>
        <section class="panel">
          <div class="panel-head"><h3>Recent flow decisions</h3><span class="muted small">retained flows</span></div>
          <div class="panel-body">
            {#if actions.length === 0}
              <p class="muted small">No flows yet.</p>
            {:else}
              <div class="stack tight">
                {#each actions as item (item.action)}
                  <div class="row between">
                    <span class="pill {actionTone(item.action) === 'ok' ? 'allow' : actionTone(item.action) === 'danger' ? 'drop' : 'monitor'}">{titleCase(item.action)}</span>
                    <span class="mono small">{formatNumber(item.value)} flows</span>
                  </div>
                {/each}
              </div>
            {/if}
          </div>
        </section>
      </div>
    </div>

  </Disclosure>

  <Disclosure scope="overview" section="recent" title="Recent activity and destinations">
    <div class="grid main-side mt-16">
      <section class="panel">
        <div class="panel-head">
          <div>
            <h3>Recent detections</h3>
            <div class="sub">Evidence and matched rule from the real decision path</div>
          </div>
          <a class="btn small ghost" href="#/detections">Open inbox <ArrowUpRight size={13} /></a>
        </div>
        <div class="table-wrap">
          <table class="data">
            <thead><tr><th>Time</th><th>Flow</th><th>Evidence</th><th>Action</th><th>Rule</th></tr></thead>
            <tbody>
              {#if (data.recent_events ?? []).length === 0}
                <tr><td colspan="5" class="empty-row">{emptyEventsText}</td></tr>
              {:else}
                {#each data.recent_events ?? [] as event (event.id)}
                  <tr
                    class="clickable"
                    tabindex="0"
                    role="link"
                    aria-label={`Open detection ${event.id}`}
                    onclick={() => router.navigate('detections', { event: event.id })}
                    onkeydown={(keyEvent) => rowKey(keyEvent, () => router.navigate('detections', { event: event.id }))}
                  >
                    <td class="mono muted nowrap">{formatTime(event.ts_ms)}</td>
                    <td>
                      <div class="mono small">{event.src}:{event.src_port} → {event.dst}:{event.dst_port}</div>
                      <div class="muted small">{event.protocols.slice(0, 3).join(', ') || 'unknown'}</div>
                    </td>
                    <td style="max-width: 310px"><div class="truncate" title={event.evidence.join(' · ')}>{event.evidence[0] ?? '—'}</div></td>
                    <td><span class="pill {event.action}">{event.action}</span></td>
                    <td class="mono small">{event.matched_rule ?? 'default'}</td>
                  </tr>
                {/each}
              {/if}
            </tbody>
          </table>
        </div>
      </section>

      <section class="panel">
        <div class="panel-head"><h3>Top destinations</h3><span class="muted small">SNI / host / IP</span></div>
        <div class="panel-body">
          <BarList items={destinations} empty="No destination metadata yet." valueFormatter={(value) => formatBytes(value)} />
        </div>
      </section>
    </div>

    <section class="panel mt-16">
      <div class="panel-head">
        <div>
          <h3>Recent flows</h3>
          <div class="sub">Click a row to open the Decision Trace and structured findings</div>
        </div>
        <a class="btn small ghost" href="#/flows">All flows <ArrowUpRight size={13} /></a>
      </div>
      <TableColumns scope="overview" label="Recent flow table columns" />
      <div class="table-wrap">
        <table class="data">
          <thead><tr><th>Client</th><th>Server</th><th>Protocols</th>{#if display.column('overview', 'target')}<th>SNI / host</th>{/if}{#if display.column('overview', 'bytes')}<th class="right">Bytes</th>{/if}<th>Confidence</th><th>Action</th></tr></thead>
          <tbody>
            {#if (data.recent_flows ?? []).length === 0}
              <tr><td colspan={5 + display.visibleColumns('overview')} class="empty-row">
                <EmptyState title="No flows yet" message={emptyFlowsText} />
              </td></tr>
            {:else}
              {#each data.recent_flows ?? [] as flow (flow.id)}
                <tr
                  class="clickable"
                  tabindex="0"
                  role="link"
                  aria-label={`Open flow ${flow.id}`}
                  onclick={() => openFlow(flow.id)}
                  onkeydown={(keyEvent) => rowKey(keyEvent, () => openFlow(flow.id))}
                >
                  <td class="mono small">{flow.client}</td>
                  <td class="mono small">{flow.server}</td>
                  <td>{#each flow.detected_protocols.slice(0, 3) as protocol}<span class="pill">{protocol}</span>{/each}</td>
                  {#if display.column('overview', 'target')}<td class="small truncate" style="max-width: 220px">{flow.sni ?? flow.http_host ?? flow.dns_names[0] ?? '—'}</td>{/if}
                  {#if display.column('overview', 'bytes')}<td class="num">{formatBytes(flow.total_bytes)}</td>{/if}
                  <td class="num">{percent(flow.confidence)}</td>
                  <td><span class="pill {flow.action}">{flow.action}</span></td>
                </tr>
              {/each}
            {/if}
          </tbody>
        </table>
      </div>
    </section>
  </Disclosure>
{/if}

<style>
  .first-answers {
    display: grid;
    grid-template-columns: minmax(0, 0.8fr) minmax(0, 1.2fr);
    gap: 12px;
    margin-bottom: 16px;
  }
  .answer-card {
    display: flex;
    flex-direction: column;
    gap: 8px;
    min-width: 0;
  }
  .answer-card.traffic-card {
    padding: 10px 12px;
    gap: 5px;
  }
  .traffic-card .kpi-label {
    font-size: 10.5px;
  }
  .traffic-card .answer-headline {
    gap: 6px;
  }
  .traffic-card .answer-headline strong {
    font-size: 14px;
  }
  .traffic-card p {
    font-size: 11.5px;
    line-height: 1.35;
  }
  .traffic-card .btn.small {
    min-height: 24px;
    padding: 2px 6px;
    font-size: 11.5px;
  }
  .traffic-card .badge {
    font-size: 10px;
    padding: 1px 6px;
  }
  .answer-headline {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }
  .answer-list {
    list-style: none;
    margin: 0;
    padding: 0;
  }
  .answer-list li {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .link-button {
    border: 0;
    background: none;
    color: inherit;
    padding: 0;
    font: inherit;
    text-align: left;
    cursor: pointer;
  }
  .link-button:hover { text-decoration: underline; }
  @media (max-width: 1180px) {
    .first-answers { grid-template-columns: minmax(0, 1fr); }
  }
</style>
