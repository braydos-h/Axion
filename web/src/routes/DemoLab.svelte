<script lang="ts">
  import { onMount } from 'svelte';
  import {
    CirclePlay,
    Pause,
    Play,
    RotateCcw,
    Square,
    TriangleAlert,
  } from '@lucide/svelte';
  import { apiFetch } from '../lib/session.svelte';
  import { status } from '../lib/status.svelte';
  import { router } from '../lib/router.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import TrafficChart from '../lib/TrafficChart.svelte';
  import DnsChart from '../lib/DnsChart.svelte';
  import BarList from '../lib/BarList.svelte';
  import EmptyState from '../lib/EmptyState.svelte';
  import { correlationLabel, correlationTone, formatBlockedPercent } from '../lib/integrations';
  import type {
    DemoIsolation,
    DemoScenario,
    DemoSessionDetail,
    DemoSessionSummary,
  } from '../lib/types';
  import {
    formatBytes,
    formatNumber,
    formatTime,
    percent,
  } from '../lib/format';

  interface ScenariosPayload {
    scenarios: DemoScenario[];
    max_sessions: number;
    session_ttl_seconds: number;
    isolation: DemoIsolation;
    demo_only: boolean;
  }
  interface SessionsPayload {
    sessions: DemoSessionSummary[];
    active_sessions: number;
    max_sessions: number;
    session_ttl_seconds: number;
    demo_only: boolean;
    isolation: DemoIsolation;
  }

  let scenarios = $state<DemoScenario[]>([]);
  let sessions = $state<DemoSessionSummary[]>([]);
  let maxSessions = $state(4);
  let isolation = $state<DemoIsolation | null>(null);
  let demoOnly = $state(false);
  let selectedScenarioId = $state('');
  let viewedSessionId = $state<string | null>(null);
  let detail = $state<DemoSessionDetail | null>(null);
  let detailError = $state<string | null>(null);
  let detailRequest = 0;
  let speed = $state(1);
  let loading = $state(true);
  let busy = $state<string | null>(null);
  let error = $state<string | null>(null);
  let resultsEl: HTMLDivElement | undefined = $state();

  const selectedScenario = $derived(scenarios.find((scenario) => scenario.id === selectedScenarioId) ?? null);
  const viewedSession = $derived(sessions.find((session) => session.id === viewedSessionId) ?? null);
  const sessionForSelected = $derived(sessions.find((session) => session.scenario_id === selectedScenarioId) ?? null);
  const activeSessions = $derived(sessions.filter((session) => session.state === 'playing' || session.state === 'paused').length);
  const atLimit = $derived(activeSessions >= maxSessions);
  const playingCount = $derived(sessions.filter((session) => session.state === 'playing').length);

  function applySelectedScenario(id: string, switchSession: boolean) {
    selectedScenarioId = id;
    if (switchSession) {
      const match = sessions.find((session) => session.scenario_id === id);
      if (match?.id !== viewedSessionId) {
        detail = null;
        detailError = null;
      }
      viewedSessionId = match?.id ?? null;
    }
    router.setQuery({ scenario: id });
  }

  async function loadScenarios() {
    try {
      const data = await apiFetch<ScenariosPayload>('/api/demo/scenarios');
      scenarios = data.scenarios;
      maxSessions = data.max_sessions;
      isolation = data.isolation;
      demoOnly = data.demo_only;
      const requested = router.route.query.scenario;
      const initial = data.scenarios.find((scenario) => scenario.id === requested)?.id ?? data.scenarios[0]?.id ?? '';
      if (initial) applySelectedScenario(initial, false);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Demo Lab is not enabled on this server';
    }
  }

  async function loadSessions() {
    try {
      const data = await apiFetch<SessionsPayload>('/api/demo/sessions');
      sessions = data.sessions;
      maxSessions = data.max_sessions;
      isolation = data.isolation;
      demoOnly = data.demo_only;
      if (viewedSessionId && !data.sessions.some((session) => session.id === viewedSessionId)) {
        viewedSessionId = data.sessions.find((session) => session.scenario_id === selectedScenarioId)?.id ?? null;
        if (!viewedSessionId) detail = null;
      }
    } catch {
      // surfaced by initial load
    }
  }

  async function loadDetail() {
    if (!viewedSessionId) return;
    const target = viewedSessionId;
    const request = ++detailRequest;
    try {
      const data = await apiFetch<DemoSessionDetail>(`/api/demo/sessions/${target}`);
      if (request === detailRequest && viewedSessionId === target) {
        detail = data;
        detailError = null;
      }
    } catch (err) {
      if (request === detailRequest && viewedSessionId === target) {
        detailError = err instanceof Error ? err.message : 'Unable to load session detail';
      }
    }
  }

  onMount(() => {
    void (async () => {
      await loadScenarios();
      await loadSessions();
      loading = false;
      if (selectedScenarioId && viewedSessionId) await loadDetail();
    })();
    const listTimer = window.setInterval(() => {
      if (!status.paused) void loadSessions();
    }, 1800);
    const detailTimer = window.setInterval(() => {
      if (!status.paused && viewedSessionId) void loadDetail();
    }, 600);
    return () => {
      window.clearInterval(listTimer);
      window.clearInterval(detailTimer);
    };
  });

  async function startDemo() {
    if (!selectedScenario) return;
    busy = 'start';
    try {
      const session = await apiFetch<DemoSessionDetail>('/api/demo/sessions', {
        method: 'POST',
        body: JSON.stringify({ scenario_id: selectedScenario.id, speed }),
      });
      viewedSessionId = session.id;
      detail = session;
      await loadSessions();
      toasts.ok(`Started “${selectedScenario.title}”`);
      resultsEl?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Could not start demo');
    } finally {
      busy = null;
    }
  }

  async function control(action: 'pause' | 'resume' | 'reset' | 'stop') {
    const target = viewedSessionId ?? sessionForSelected?.id;
    if (!target) return;
    busy = action;
    try {
      if (action === 'stop') {
        await apiFetch(`/api/demo/sessions/${target}/stop`, { method: 'DELETE' });
        if (viewedSessionId === target) {
          viewedSessionId = null;
          detail = null;
        }
        toasts.ok('Demo session stopped');
      } else {
        await apiFetch(`/api/demo/sessions/${target}/${action}`, { method: 'POST' });
      }
      await loadSessions();
      if (viewedSessionId === target && action !== 'stop') await loadDetail();
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Demo control failed');
    } finally {
      busy = null;
    }
  }

  function viewSession(session: DemoSessionSummary) {
    if (viewedSessionId !== session.id) {
      detail = null;
      detailError = null;
    }
    viewedSessionId = session.id;
    selectedScenarioId = session.scenario_id;
    void loadDetail();
  }

  function selectScenario(id: string) {
    applySelectedScenario(id, true);
    if (viewedSessionId) void loadDetail();
  }

  async function applySpeedToSession() {
    const target = viewedSessionId ?? sessionForSelected?.id;
    if (!target || !viewedSession || !['playing', 'paused'].includes(viewedSession.state)) return;
    try {
      const updated = await apiFetch<DemoSessionDetail>(`/api/demo/sessions/${target}/speed`, {
        method: 'POST',
        body: JSON.stringify({ speed }),
      });
      if (viewedSessionId === target) detail = updated;
      await loadSessions();
      toasts.ok(`Playback speed set to ${speed}×`);
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Could not change speed');
    }
  }

  const canStart = $derived(!!selectedScenario && !atLimit && busy === null);
  const history = $derived(detail?.metrics.history ?? []);
  const isPlaying = $derived(viewedSession?.state === 'playing');
  const isPaused = $derived(viewedSession?.state === 'paused');
  const isCompleted = $derived(viewedSession?.state === 'completed');
</script>

<div class="page-header">
  <div>
    <h2>Demo Lab</h2>
    <p>Every frame is replayed through the real Axion parser, flow tracker, DPI classifier and rule engine. Drop verdicts are simulated and nothing here touches live traffic, capture sockets or the firewall.</p>
  </div>
  <div class="page-actions">
    <span class="badge demo">DEMO DATA</span>
    <span class="badge"><span class="dot on"></span> no root</span>
    <span class="badge"><span class="dot on"></span> no capture</span>
    <span class="badge"><span class="dot on"></span> no NFQUEUE</span>
  </div>
</div>

{#if error}
  <div class="notice danger"><TriangleAlert size={15} /><span>{error}</span></div>
{:else if loading}
  <div class="panel"><div class="panel-body"><div class="skeleton" style="height: 260px"></div></div></div>
{:else}
  {#if demoOnly}
    <div class="notice warn" style="margin-bottom: 14px">
      <strong>Public demo server.</strong> This instance only exposes isolated fixture playback and read-only reference pages. Production management routes are not mounted.
    </div>
  {/if}
  <div class="demo-ribbon" style="margin-bottom: 16px">
    <span class="badge demo">DEMO DATA</span>
    <span class="grow">All figures below come from embedded deterministic captures replayed through a private monitor-only engine — not live network traffic and not a hosted production sensor.</span>
    {#if isolation}<span class="muted small">{isolation.note}</span>{/if}
  </div>

  <section class="panel">
    <div class="panel-head">
      <div>
        <h3>Choose a demonstration</h3>
        <div class="sub">{scenarios.length} scenarios share the same real analysis pipeline. Pick one, then start playback.</div>
      </div>
      <span class="muted small">{activeSessions}/{maxSessions} active slots · {playingCount} playing</span>
    </div>
    <div class="panel-body">
      <div class="scenario-grid">
        {#each scenarios as scenario (scenario.id)}
          {@const existing = sessions.find((session) => session.scenario_id === scenario.id)}
          <button
            class="scenario-card {selectedScenarioId === scenario.id ? 'selected' : ''} {existing?.state === 'playing' ? 'playing' : ''}"
            type="button"
            aria-pressed={selectedScenarioId === scenario.id}
            onclick={() => selectScenario(scenario.id)}
          >
            <div class="row between">
              <span class="scenario-num">{String(scenario.number).padStart(2, '0')}</span>
              {#if existing?.state === 'playing'}<span class="badge ok"><span class="dot on"></span> playing</span>{:else if existing}<span class="badge">{existing.state}</span>{/if}
            </div>
            <h4>{scenario.title}</h4>
            <p>{scenario.tagline}</p>
          </button>
        {/each}
      </div>
    </div>
  </section>

  <div class="grid side-main mt-16">
    <section class="panel">
      <div class="panel-head">
        <div>
          <h3 id="demo-runner-title">{viewedSession ? viewedSession.scenario_title : selectedScenario?.title ?? 'Select a scenario'}</h3>
          <div class="sub">
            {#if viewedSession}
              Session <span class="mono">{viewedSession.id.slice(0, 8)}</span> · {viewedSession.state}
            {:else if selectedScenario}
              Ready to start a new isolated session
            {:else}
              Choose a demonstration above
            {/if}
          </div>
        </div>
        <span class="badge {isPlaying ? 'ok' : isPaused ? 'warn' : isCompleted ? 'accent' : ''}">{viewedSession?.state ?? 'idle'}</span>
      </div>
      <div class="panel-body stack">
        {#if selectedScenario}
          <div class="row wrap">
            <label class="label" for="demo-speed">Speed</label>
            <select id="demo-speed" class="select small" style="width: 90px" bind:value={speed} onchange={() => void applySpeedToSession()} disabled={busy !== null}>
              <option value={0.5}>0.5×</option>
              <option value={1}>1×</option>
              <option value={2}>2×</option>
              <option value={4}>4×</option>
              <option value={8}>8×</option>
            </select>
            <button class="btn primary" onclick={() => void startDemo()} disabled={!canStart || viewedSession?.state === 'playing'} title={viewedSession?.state === 'playing' ? 'Pause or stop the current session before starting another' : atLimit ? 'All session slots are active — stop or wait for a session to finish' : ''}>
              {#if busy === 'start'}<span class="spinner"></span>{:else}<CirclePlay size={15} />{/if}
              {sessionForSelected ? 'Start new session' : 'Start demo'}
            </button>
            {#if viewedSession}
              {#if isPlaying}
                <button class="btn" onclick={() => void control('pause')} disabled={busy !== null}><Pause size={14} /> Pause</button>
              {:else if isPaused}
                <button class="btn" onclick={() => void control('resume')} disabled={busy !== null}><Play size={14} /> Resume</button>
              {/if}
              <button class="btn" onclick={() => void control('reset')} disabled={busy !== null}><RotateCcw size={14} /> Reset</button>
              <button class="btn danger" onclick={() => void control('stop')} disabled={busy !== null}><Square size={14} /> Stop</button>
            {/if}
          </div>
        {/if}
        {#if atLimit}
          <div class="notice warn small">All {maxSessions} active session slots are in use. Stop or complete a session to start another.</div>
        {/if}
        {#if detailError}
          <div class="notice danger small"><TriangleAlert size={14} /><span>{detailError}</span></div>
        {/if}

        <div>
          <div class="row between small">
            <span class="muted">Progress</span>
            <span class="mono">{viewedSession ? `${Math.round(viewedSession.progress * 100)}% · ${viewedSession.processed_frames}/${viewedSession.total_frames} frames` : 'No session'}</span>
          </div>
          <div class="progress-track mt-8" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow={Math.round((viewedSession?.progress ?? 0) * 100)} aria-label="Demo playback progress">
            <div class="progress-fill" style="width: {(viewedSession?.progress ?? 0) * 100}%"></div>
          </div>
        </div>

        <div class="row wrap">
          <span class="muted small">Sessions</span>
          {#if sessions.length === 0}
            <span class="muted small">No playback sessions yet.</span>
          {/if}
          {#each sessions as session (session.id)}
            <button class="btn small {viewedSessionId === session.id ? 'active' : ''}" onclick={() => viewSession(session)} title={`${session.scenario_title} · ${session.state}`}>
              <span class="dot {session.state === 'playing' ? 'on' : session.state === 'paused' ? 'warn' : ''}"></span>
              {session.id.slice(0, 6)} · {session.state}
            </button>
          {/each}
        </div>

        <p class="muted small">
          Playback runs in passive monitor mode. Drop verdicts are simulated, nothing is enforced, and sessions are bounded to {maxSessions} concurrent replays with a 30-minute idle TTL.
        </p>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <div><h3>Scenario details</h3><div class="sub">{selectedScenario ? `#${selectedScenario.number} · ${selectedScenario.fixtures.join(', ')}` : ''}</div></div>
      </div>
      <div class="panel-body stack">
        {#if selectedScenario}
          <p class="strong">{selectedScenario.tagline}</p>
          <p class="small muted">{selectedScenario.description}</p>
          <div>
            <div class="section-title">What you are seeing</div>
            <ul class="stack tight small">{#each selectedScenario.focus as item}<li>{item}</li>{/each}</ul>
          </div>
          <div>
            <div class="section-title">Expected real output</div>
            <ul class="stack tight small">{#each selectedScenario.expected as item}<li>{item}</li>{/each}</ul>
          </div>
          <div class="notice warn small">
            <div>
              <div class="section-title" style="margin-top: 0; color: var(--warn)">Limits and honesty notes</div>
              <ul class="stack tight">{#each selectedScenario.caveats as item}<li>{item}</li>{/each}</ul>
            </div>
          </div>
        {/if}
      </div>
    </section>
  </div>

  {#if viewedSession}
    <div bind:this={resultsEl} class="mt-16">
      <div class="kpi-row six">
        <div class="kpi-card"><div class="kpi-label">Frames processed</div><div class="kpi-value">{viewedSession.processed_frames}/{viewedSession.total_frames}</div><div class="kpi-sub">replayed through the engine</div></div>
        <div class="kpi-card"><div class="kpi-label">Packets</div><div class="kpi-value">{formatNumber(viewedSession.packets)}</div><div class="kpi-sub">{formatBytes(viewedSession.bytes)}</div></div>
        <div class="kpi-card"><div class="kpi-label">Active flows</div><div class="kpi-value">{viewedSession.active_flows}</div><div class="kpi-sub">bounded flow table</div></div>
        <div class="kpi-card"><div class="kpi-label">Detections</div><div class="kpi-value">{viewedSession.detections}</div><div class="kpi-sub">deduplicated per flow</div></div>
        <div class="kpi-card"><div class="kpi-label">Simulated drops</div><div class="kpi-value">{viewedSession.simulated_drops}</div><div class="kpi-sub">never enforced</div></div>
        <div class="kpi-card"><div class="kpi-label">Progress</div><div class="kpi-value">{percent(viewedSession.progress)}</div><div class="kpi-sub">deterministic timeline</div></div>
      </div>

      {#if detail?.pihole}
        <section class="panel mt-16">
          <div class="panel-head">
            <div>
              <h3>Simulated Pi-hole DNS integration</h3>
              <div class="sub">{detail.pihole.label}</div>
            </div>
            <span class="badge demo">DEMO DATA · SIMULATED</span>
          </div>
          <div class="panel-body stack">
            <div class="notice warn small">
              <TriangleAlert size={14} />
              <span>{detail.pihole.note} No Pi-hole installation, network call or credential is used, and simulated correlation never triggers blocking.</span>
            </div>
            <div class="kpi-row">
              <div class="kpi-card">
                <div class="kpi-label">Simulated DNS queries</div>
                <div class="kpi-value">{formatNumber(detail.pihole.snapshot.total_queries)}</div>
                <div class="kpi-sub">{formatNumber(detail.pihole.snapshot.total_queries - detail.pihole.snapshot.blocked_queries)} allowed</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Simulated blocked</div>
                <div class="kpi-value">{formatBlockedPercent(detail.pihole.snapshot.percent_blocked)}</div>
                <div class="kpi-sub">{formatNumber(detail.pihole.snapshot.blocked_queries)} blocked in demo data</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Simulated active clients</div>
                <div class="kpi-value">{formatNumber(detail.pihole.snapshot.active_clients)}</div>
                <div class="kpi-sub">not real DNS clients</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Correlations</div>
                <div class="kpi-value">{formatNumber(detail.dns_correlations?.length ?? 0)}</div>
                <div class="kpi-sub">evidence only · no blocking</div>
              </div>
            </div>
            <div class="grid two">
              <div>
                <div class="section-title" style="margin-top: 0">Simulated query history</div>
                <DnsChart points={detail.pihole.snapshot.history ?? []} label="Simulated Pi-hole DNS query history (DEMO DATA)" height={200} />
              </div>
              <div class="grid two">
                <div>
                  <div class="section-title" style="margin-top: 0">Top queried (simulated)</div>
                  <BarList items={(detail.pihole.snapshot.top_domains ?? []).map((item) => ({ label: item.name, value: item.count }))} empty="No simulated domains." />
                </div>
                <div>
                  <div class="section-title" style="margin-top: 0">Top blocked (simulated)</div>
                  <BarList items={(detail.pihole.snapshot.top_blocked_domains ?? []).map((item) => ({ label: item.name, value: item.count, color: 'var(--chart-5)' }))} empty="No simulated blocked domains." />
                </div>
              </div>
            </div>
            <div class="grid two">
              <div>
                <div class="section-title" style="margin-top: 0">Simulated query log</div>
                <div class="table-wrap">
                  <table class="data">
                    <thead><tr><th>Time</th><th>Domain</th><th>Client</th><th>Status</th></tr></thead>
                    <tbody>
                      {#each detail.pihole.queries as query}
                        <tr>
                          <td class="mono muted small nowrap">{formatTime(query.time_ms)}</td>
                          <td class="small strong">{query.domain}</td>
                          <td class="mono small">{query.client_ip}</td>
                          <td><span class="pill {query.blocked ? 'drop' : 'allow'}">{query.status}</span></td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                </div>
              </div>
              <div>
                <div class="section-title" style="margin-top: 0">Simulated DNS → flow correlation</div>
                {#if (detail.dns_correlations ?? []).length === 0}
                  <p class="muted small">Playback has not produced a correlatable flow yet. The correlation appears once the DNS answer and TLS flow frames are processed.</p>
                {:else}
                  <div class="stack tight">
                    {#each detail.dns_correlations ?? [] as item (`${item.flow_id}-${item.domain}`)}
                      <div class="card">
                        <div class="row wrap between">
                          <div class="row wrap">
                            <span class="strong">{item.domain}</span>
                            <span class="badge {correlationTone(item.association)}">{correlationLabel(item.association)}</span>
                            <span class="pill simulated">simulated</span>
                          </div>
                          <span class="mono small">{percent(item.confidence, 1)}</span>
                        </div>
                        <div class="small muted mt-8">Flow #{item.flow_id} · client {item.client_ip} · resolved {item.resolved_ips.join(', ') || 'not observed'}</div>
                        <ul class="stack tight small mt-8">
                          {#each item.evidence as line}<li>› {line}</li>{/each}
                        </ul>
                        {#if item.caveats.length > 0}
                          <ul class="stack tight small muted mt-8">
                            {#each item.caveats as line}<li>⚠ {line}</li>{/each}
                          </ul>
                        {/if}
                      </div>
                    {/each}
                  </div>
                {/if}
              </div>
            </div>
          </div>
        </section>
      {/if}

      <div class="grid main-side mt-16">
        <section class="panel">
          <div class="panel-head"><h3>Live replay rates</h3><span class="muted small">measured from the demo engine</span></div>
          <div class="panel-body"><TrafficChart points={history} metric="bps" label="Demo replay throughput" height={220} /></div>
        </section>
        <section class="panel">
          <div class="panel-head"><h3>Replay notes</h3></div>
          <div class="panel-body stack tight small">
            <div class="notice info"><span>Mode: {detail?.enforcement.mode ?? 'monitor'} · can_enforce: {String(detail?.enforcement.can_enforce ?? false)} · enforcement: {detail?.enforcement.enforcement_active ? 'active' : 'simulated only'}</span></div>
            <p class="muted">{detail?.enforcement.note ?? 'This replay is isolated and monitor-only. Nothing is enforced.'}</p>
            <p class="muted">Chart points are real samples from the replay engine; no values are fabricated. A drop verdict means a hypothetical enforced outcome for this scenario.</p>
          </div>
        </section>
      </div>

      {#if detail}
        <div class="grid two mt-16">
          <section class="panel">
            <div class="panel-head"><h3>Flows</h3><span class="muted small">{detail.flows.length} retained</span></div>
            <div class="table-wrap">
              <table class="data">
                <thead><tr><th>Client → server</th><th>Protocols</th><th>SNI / DNS</th><th class="right">Bytes</th><th>Action</th></tr></thead>
                <tbody>
                  {#if detail.flows.length === 0}
                    <tr><td colspan="5" class="empty-row">No flows decoded yet. Keep playback running.</td></tr>
                  {/if}
                  {#each detail.flows.slice(0, 60) as flow (flow.id)}
                    <tr>
                      <td class="mono small">{flow.client}<div class="muted">{flow.server}</div></td>
                      <td>{#each flow.detected_protocols.slice(0, 3) as protocol}<span class="pill">{protocol}</span>{:else}<span class="muted">—</span>{/each}</td>
                      <td class="small truncate" style="max-width: 180px">{flow.sni ?? flow.http_host ?? flow.dns_names[0] ?? '—'}</td>
                      <td class="num">{formatBytes(flow.total_bytes)}</td>
                      <td><span class="pill {flow.action}">{flow.action}</span></td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          </section>
          <section class="panel">
            <div class="panel-head"><h3>Detection events</h3><span class="muted small">{detail.events.length}</span></div>
            <div class="table-wrap">
              <table class="data">
                <thead><tr><th>Time</th><th>Flow</th><th>Evidence</th><th>Rule</th><th>Action</th></tr></thead>
                <tbody>
                  {#if detail.events.length === 0}
                    <tr><td colspan="5" class="empty-row">No detection events yet. Keep playback running.</td></tr>
                  {/if}
                  {#each detail.events.slice(0, 60) as event (event.id)}
                    <tr>
                      <td class="mono muted small">{formatTime(event.ts_ms)}</td>
                      <td class="mono small">{event.protocols.slice(0, 2).join(', ') || event.transport}<div class="muted">{event.src} → {event.dst}</div></td>
                      <td class="small" style="max-width: 260px"><div class="truncate" title={event.evidence.join(' · ')}>{event.evidence[0] ?? '—'}</div></td>
                      <td class="mono small">{event.matched_rule ?? 'default'}</td>
                      <td><span class="pill {event.action}">{event.action}{event.blocked ? ' · enforced' : ''}</span></td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      {:else}
        <div class="panel mt-16"><div class="panel-body"><div class="skeleton" style="height: 120px"></div></div></div>
      {/if}
    </div>
  {:else if scenarios.length > 0}
    <section class="panel mt-16">
      <EmptyState title="No replay selected" message="Pick a scenario above and press Start demo. Results, charts, flows and evidence will stream in here." />
    </section>
  {/if}
{/if}
