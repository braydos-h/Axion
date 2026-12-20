<script lang="ts">
  import { onMount } from 'svelte';
  import {
    Activity,
    ArrowUpRight,
    CheckCircle2,
    CirclePlay,
    Clock,
    Cpu,
    MemoryStick,
    RefreshCw,
    Shield,
    SlidersHorizontal,
    TriangleAlert,
    Wifi,
  } from '@lucide/svelte';
  import { apiFetch, session } from '../lib/session.svelte';
  import { status } from '../lib/status.svelte';
  import { router } from '../lib/router.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import TrafficChart from '../lib/TrafficChart.svelte';
  import BarList from '../lib/BarList.svelte';
  import EmptyState from '../lib/EmptyState.svelte';
  import type { StatusData } from '../lib/types';
  import {
    formatBlockedPercent,
    piholeStateLabel,
    piholeStateTone,
  } from '../lib/integrations';
  import {
    actionTone,
    formatBytes,
    formatDuration,
    formatNumber,
    formatRate,
    formatTime,
    percent,
    titleCase,
  } from '../lib/format';

  let data = $state<StatusData | null>(null);
  let loading = $state(true);
  let error = $state<string | null>(null);
  let metric = $state<'bps' | 'pps'>('bps');
  let refreshedAt = $state(0);

  async function load(silent = false, manual = false) {
    if (status.paused && !manual) return;
    if (!silent) loading = true;
    try {
      data = await apiFetch<StatusData>('/api/v1/overview');
      refreshedAt = Date.now();
      error = null;
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to load overview';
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
  const piholeTopDomains = $derived(
    (pihole?.top_domains ?? []).map((item) => ({ label: item.name, value: item.count })),
  );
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
  const onboarding = $derived(!loading && data && (data.active_flows ?? 0) === 0 && (data.event_buffer ?? 0) === 0);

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
    <p>Live sensor state, traffic shape and recent evidence. Every number below is measured or derived from the running engine.</p>
  </div>
  <div class="page-actions">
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
        {data.enforcement_active ? 'Active' : data.dry_run ? 'Dry run' : data.mode === 'enforce' ? 'Requested' : 'Monitor'}
      </div>
      <div class="kpi-sub">
        {data.backend} · {data.rules.compiled} rules · policy v{data.policy_version}
      </div>
    </article>
  </div>

  <div class="row wrap mt-12" style="gap: 16px; font-size: 12px">
    <span class="status-line"><Cpu size={13} /> CPU {Number(metrics?.cpu_percent ?? 0).toFixed(1)}%</span>
    <span class="status-line"><MemoryStick size={13} /> RSS {formatBytes(metrics?.memory_bytes)}</span>
    <span class="status-line"><Clock size={13} /> Uptime {formatDuration(data.uptime_seconds)}</span>
    <span class="status-line"><Wifi size={13} /> {data.capture_workers} workers · {data.capture_source}</span>
    <span class="status-line">thresholds {data.auto_block_confidence.toFixed(2)} auto-block / {data.monitor_confidence.toFixed(2)} monitor</span>
  </div>

  {#if pihole}
    <section class="panel mt-16">
      <div class="panel-head">
        <div>
          <h3>Pi-hole DNS integration</h3>
          <div class="sub">
            {#if pihole.simulated}DEMO DATA — simulated integration{:else if pihole.enabled}Optional read-only external visibility correlated with Axion flows{:else}Optional integration · disabled{/if}
          </div>
        </div>
        <div class="row wrap">
          {#if pihole.simulated}<span class="badge demo">DEMO DATA</span>{/if}
          {#if pihole.stale}<span class="badge warn">stale</span>{/if}
          <span class="badge {piholeStateTone(pihole.state)}"><span class="dot {pihole.connected ? 'on' : pihole.state === 'error' ? 'off' : pihole.state === 'degraded' ? 'warn' : ''}"></span>{piholeStateLabel(pihole.state)}</span>
          <a class="btn small ghost" href="#/integrations">Open Integrations <ArrowUpRight size={13} /></a>
        </div>
      </div>
      <div class="panel-body">
        {#if pihole.enabled && pihole.stats}
          <div class="grid main-side">
            <div class="stack">
              <div class="grid three">
                <div class="card">
                  <div class="kpi-label">Total DNS queries</div>
                  <div class="kpi-value" style="font-size: 20px">{formatNumber(pihole.stats.total_queries)}</div>
                  <div class="kpi-sub">{formatNumber(pihole.stats.allowed_queries)} allowed</div>
                </div>
                <div class="card">
                  <div class="kpi-label">Blocked</div>
                  <div class="kpi-value" style="font-size: 20px">{formatBlockedPercent(pihole.stats.percent_blocked)}</div>
                  <div class="kpi-sub">{formatNumber(pihole.stats.blocked_queries)} queries blocked by Pi-hole</div>
                </div>
                <div class="card">
                  <div class="kpi-label">Active clients</div>
                  <div class="kpi-value" style="font-size: 20px">{formatNumber(pihole.stats.active_clients)}</div>
                  <div class="kpi-sub">{formatNumber(pihole.stats.unique_domains)} unique domains</div>
                </div>
              </div>
              <div class="small muted">
                Last successful synchronization: <span class="mono">{formatTime(pihole.last_success_ms)}</span>
                {#if pihole.version?.core} · Pi-hole <span class="mono">{pihole.version.core}</span>{/if}
                {#if pihole.last_recovery_ms} · last recovery <span class="mono">{formatTime(pihole.last_recovery_ms)}</span>{/if}
              </div>
              <div class="small muted">{data?.integrations?.dns_correlation_note ?? 'DNS correlation is supporting evidence only and never triggers automatic traffic blocking.'}</div>
            </div>
            <div>
              <div class="section-title" style="margin-top: 0">Top queried domains</div>
              <BarList items={piholeTopDomains} empty="No Pi-hole domain statistics yet." />
            </div>
          </div>
        {:else if pihole.enabled}
          <p class="small muted">{pihole.last_error ?? 'Waiting for the first Pi-hole poll to complete.'} Packet processing and enforcement are unaffected.</p>
        {:else}
          <div class="row wrap between">
            <p class="small muted" style="max-width: 680px">Pi-hole integration is disabled. Axion operates normally without it; enable it in Integrations to view read-only DNS statistics and DNS-to-flow correlation evidence.</p>
            <a class="btn small" href="#/integrations">Configure Pi-hole</a>
          </div>
        {/if}
      </div>
    </section>
  {/if}

  {#if onboarding}
    <section class="panel mt-16">
      <div class="panel-head">
        <div>
          <h3>Get value from this sensor</h3>
          <div class="sub">No live traffic has been observed yet. These are the fastest useful next steps.</div>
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
            <div class="kpi-label"><SlidersHorizontal size={13} /> Review policy</div>
            <p class="small muted mt-8">See which rules are compiled, their priorities and how auto-block thresholds interact.</p>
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
              <tr><td colspan="5" class="empty-row">{data.demo_enabled ? 'No detections yet. Try the Demo Lab or wait for classified traffic.' : 'No detections yet. Traffic appears here after capture starts.'}</td></tr>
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
        <div class="sub">Click a row to open the Decision Trace</div>
      </div>
      <a class="btn small ghost" href="#/flows">All flows <ArrowUpRight size={13} /></a>
    </div>
    <div class="table-wrap">
      <table class="data">
        <thead><tr><th>Client</th><th>Server</th><th>Protocols</th><th>SNI / host</th><th class="right">Bytes</th><th>Confidence</th><th>Action</th></tr></thead>
        <tbody>
          {#if (data.recent_flows ?? []).length === 0}
            <tr><td colspan="7" class="empty-row">
              <EmptyState title="No flows yet" message={data.demo_enabled ? 'Start passive capture or open the Demo Lab to see real parser output.' : 'Start passive capture or inspect a capture with PCAP Lab to see parser output.'} />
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
                <td class="small truncate" style="max-width: 220px">{flow.sni ?? flow.http_host ?? flow.dns_names[0] ?? '—'}</td>
                <td class="num">{formatBytes(flow.total_bytes)}</td>
                <td class="num">{percent(flow.confidence)}</td>
                <td><span class="pill {flow.action}">{flow.action}</span></td>
              </tr>
            {/each}
          {/if}
        </tbody>
      </table>
    </div>
  </section>
{/if}
