<script lang="ts">
  import { onMount } from 'svelte';
  import {
    Activity,
    ArrowUpRight,
    CheckCircle2,
    Clock,
    Database,
    Globe,
    Lock,
    Plug,
    Radar,
    RefreshCw,
    Save,
    Search,
    Server,
    ShieldCheck,
    TriangleAlert,
  } from '@lucide/svelte';
  import { apiFetch, session } from '../lib/session.svelte';
  import { status } from '../lib/status.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import BarList from '../lib/BarList.svelte';
  import DnsChart from '../lib/DnsChart.svelte';
  import EmptyState from '../lib/EmptyState.svelte';
  import {
    allowedVsBlocked,
    correlationLabel,
    correlationTone,
    formatBlockedPercent,
    formatSeconds,
    piholeStateLabel,
    piholeStateTone,
  } from '../lib/integrations';
  import {
    formatDateTime,
    formatNumber,
    formatTime,
    percent,
    timeAgo,
  } from '../lib/format';
  import type {
    FlowDnsCorrelation,
    PiHoleCorrelationsPayload,
    PiHoleHealth,
    PiHoleQueriesPayload,
    PiHoleStatsPayload,
  } from '../lib/types';

  let health = $state<PiHoleHealth | null>(null);
  let stats = $state<PiHoleStatsPayload | null>(null);
  let queries = $state<PiHoleQueriesPayload | null>(null);
  let correlations = $state<PiHoleCorrelationsPayload | null>(null);
  let loading = $state(true);
  let error = $state<string | null>(null);
  let saving = $state(false);
  let testing = $state(false);
  let refreshing = $state(false);
  let testResult = $state<{ ok: boolean; message: string; latency_ms: number; authenticated: boolean } | null>(null);
  let saveMessage = $state<string | null>(null);

  let enabled = $state(false);
  let url = $state('');
  let pollInterval = $state(10);
  let requestTimeout = $state(5);
  let maxCached = $state(10000);
  let password = $state('');
  let clearPassword = $state(false);
  let formInitialized = $state(false);

  let querySearch = $state('');
  let queryBlocked = $state('');
  let queryLimit = $state(100);
  let queryOffset = $state(0);
  let queriesLoading = $state(false);

  const canManage = $derived(session.canManage && !session.readOnly && !health?.simulated);
  const formDirty = $derived.by(() => {
    if (!formInitialized || !health) return false;
    return (
      enabled !== health.enabled ||
      url.trim() !== health.url ||
      Number(pollInterval) !== health.poll_interval_seconds ||
      Number(requestTimeout) !== health.request_timeout_seconds ||
      Number(maxCached) !== health.max_cached_queries ||
      password.length > 0 ||
      clearPassword
    );
  });

  function applyHealthForm(next: PiHoleHealth) {
    if (formDirty) return;
    enabled = next.enabled;
    url = next.simulated ? '' : next.url;
    pollInterval = next.poll_interval_seconds;
    requestTimeout = next.request_timeout_seconds;
    maxCached = next.max_cached_queries;
    password = '';
    clearPassword = false;
    formInitialized = true;
  }

  function errorText(err: unknown, fallback: string): string {
    if (err instanceof Error) return err.message;
    return fallback;
  }

  function queryParams(): string {
    const params = new URLSearchParams();
    if (querySearch.trim()) params.set('q', querySearch.trim());
    if (queryBlocked === 'blocked') params.set('blocked', 'true');
    if (queryBlocked === 'allowed') params.set('blocked', 'false');
    params.set('limit', String(queryLimit));
    params.set('offset', String(queryOffset));
    return params.toString();
  }

  async function loadQueries(silent = false) {
    if (!silent) queriesLoading = true;
    try {
      queries = await apiFetch<PiHoleQueriesPayload>(
        `/api/v1/integrations/pihole/queries?${queryParams()}`,
      );
    } catch (err) {
      if (!silent) error = errorText(err, 'Unable to load DNS query history');
    } finally {
      queriesLoading = false;
    }
  }

  async function loadCore(silent = false) {
    if (!silent) loading = true;
    try {
      const [healthData, statsData, correlationData] = await Promise.all([
        apiFetch<{ health: PiHoleHealth; snapshot_available: boolean }>(
          '/api/v1/integrations/pihole/health',
        ),
        apiFetch<PiHoleStatsPayload>('/api/v1/integrations/pihole/stats'),
        apiFetch<PiHoleCorrelationsPayload>(
          '/api/v1/integrations/pihole/correlations?limit=100',
        ),
      ]);
      health = healthData.health;
      stats = statsData;
      correlations = correlationData;
      applyHealthForm(healthData.health);
      error = null;
    } catch (err) {
      error = errorText(err, 'Unable to load integration state');
    } finally {
      loading = false;
    }
  }

  async function loadAll(silent = false) {
    await Promise.all([loadCore(silent), loadQueries(silent)]);
  }

  onMount(() => {
    void loadAll();
    const timer = window.setInterval(() => {
      if (!status.paused) {
        void loadCore(true);
        void loadQueries(true);
      }
    }, 5000);
    return () => window.clearInterval(timer);
  });

  async function saveConfig() {
    if (!canManage) return;
    saving = true;
    saveMessage = null;
    try {
      const body: Record<string, unknown> = {
        enabled,
        url: url.trim(),
        poll_interval_seconds: Number(pollInterval),
        request_timeout_seconds: Number(requestTimeout),
        max_cached_queries: Number(maxCached),
        clear_password: clearPassword,
      };
      if (password) body.password = password;
      const result = await apiFetch<{
        outcome: { version: number; restart_required: string[]; backup: string | null };
        health: PiHoleHealth;
        password_configured: boolean;
      }>('/api/v1/integrations/pihole/config', {
        method: 'PUT',
        body: JSON.stringify(body),
      });
      password = '';
      clearPassword = false;
      testResult = null;
      health = result.health;
      formInitialized = false;
      applyHealthForm(result.health);
      saveMessage = `Saved configuration (policy v${result.outcome.version}). ${
        result.outcome.restart_required.length
          ? `Restart required for: ${result.outcome.restart_required.join(', ')}.`
          : 'Integration settings applied at runtime; no restart required.'
      }`;
      toasts.ok('Pi-hole integration configuration saved');
      await loadAll();
    } catch (err) {
      toasts.error(errorText(err, 'Could not save Pi-hole configuration'));
    } finally {
      saving = false;
    }
  }

  async function testConnection() {
    if (!canManage) return;
    testing = true;
    testResult = null;
    try {
      testResult = await apiFetch<{
        ok: boolean;
        message: string;
        latency_ms: number;
        authenticated: boolean;
      }>('/api/v1/integrations/pihole/test', {
        method: 'POST',
        body: '{}',
      });
    } catch (err) {
      testResult = { ok: false, message: errorText(err, 'Connection test failed'), latency_ms: 0, authenticated: false };
    } finally {
      testing = false;
    }
  }

  async function refreshNow() {
    if (!canManage) return;
    refreshing = true;
    try {
      await apiFetch('/api/v1/integrations/pihole/refresh', {
        method: 'POST',
        body: '{}',
      });
      toasts.ok('Pi-hole poll queued');
      window.setTimeout(() => void loadAll(true), 900);
    } catch (err) {
      toasts.error(errorText(err, 'Could not trigger refresh'));
    } finally {
      refreshing = false;
    }
  }

  function applyQueryFilters() {
    queryOffset = 0;
    void loadQueries();
  }

  function resetQueryFilters() {
    querySearch = '';
    queryBlocked = '';
    queryOffset = 0;
    void loadQueries();
  }

  function pageQueries(delta: number) {
    const next = Math.max(0, queryOffset + delta * queryLimit);
    queryOffset = next;
    void loadQueries();
  }

  const stateTone = $derived(piholeStateTone(health?.state));
  const breakdown = $derived(
    allowedVsBlocked(stats?.stats?.total_queries ?? 0, stats?.stats?.blocked_queries ?? 0),
  );
  const topAllowed = $derived(
    (stats?.top_domains ?? []).map((item) => ({ label: item.name, value: item.count })),
  );
  const topBlocked = $derived(
    (stats?.top_blocked_domains ?? []).map((item) => ({
      label: item.name,
      value: item.count,
      color: 'var(--chart-5)',
    })),
  );
  const queryTypeItems = $derived(
    Object.entries(stats?.query_types ?? {})
      .map(([label, value]) => ({ label, value }))
      .sort((a, b) => b.value - a.value),
  );
  const queryItems = $derived(queries?.items ?? []);
  const visibleCorrelations = $derived(correlations?.items ?? []);
  const simulated = $derived(Boolean(health?.simulated || stats?.simulated || queries?.simulated));
</script>

<div class="page-header">
  <div>
    <h2>Integrations</h2>
    <p>Optional read-only external visibility. Pi-hole DNS observations are correlated with Axion flows as supporting evidence only — they never modify Pi-hole or trigger automatic blocking.</p>
  </div>
  <div class="page-actions">
    {#if simulated}<span class="badge demo">DEMO DATA · SIMULATED</span>{/if}
    {#if health?.stale}<span class="badge warn">Stale snapshot</span>{/if}
    <span class="badge {stateTone}"><span class="dot {health?.connected ? 'on' : health?.state === 'error' ? 'off' : health?.state === 'degraded' ? 'warn' : ''}"></span>{piholeStateLabel(health?.state)}</span>
    <button class="btn" type="button" onclick={() => void loadAll()} disabled={loading}>
      <RefreshCw size={14} /> Refresh
    </button>
  </div>
</div>

{#if error}
  <div class="notice danger" style="margin-bottom: 14px">
    <TriangleAlert size={15} />
    <div class="grow">{error}</div>
    <button class="btn small" onclick={() => void loadAll()}>Retry</button>
  </div>
{/if}

{#if simulated}
  <div class="demo-ribbon" style="margin-bottom: 14px">
    <span class="badge demo">DEMO DATA</span>
    <span class="grow">This Pi-hole integration is simulated deterministic demo data. It is not real telemetry and no external Pi-hole network calls are made.</span>
  </div>
{/if}

{#if health?.enabled && health?.state === 'error'}
  <div class="notice danger" style="margin-bottom: 14px">
    <TriangleAlert size={15} />
    <div class="grow">
      <strong>Pi-hole connection failed.</strong>
      {health.last_error ?? 'The integration could not reach the Pi-hole API.'}
      {#if health.consecutive_failures > 0}
        <span class="small"> · {health.consecutive_failures} consecutive failure{health.consecutive_failures === 1 ? '' : 's'}; backing off automatically.</span>
      {/if}
      <span class="small"> Packet processing and NFQUEUE enforcement are unaffected.</span>
    </div>
    {#if health.last_recovery_ms}<span class="small muted">Last recovery {formatDateTime(health.last_recovery_ms)}</span>{/if}
  </div>
{:else if health?.enabled && health?.state === 'degraded'}
  <div class="notice warn" style="margin-bottom: 14px">
    <TriangleAlert size={15} />
    <div class="grow">
      <strong>Pi-hole connection degraded.</strong>
      Showing the last successful snapshot{health.last_success_ms ? ` from ${timeAgo(health.last_success_ms)}` : ''}. {health.last_error ?? ''}
      {#if health.consecutive_failures > 0} <span class="small">Retries with exponential backoff ({health.consecutive_failures} consecutive failure{health.consecutive_failures === 1 ? '' : 's'}).</span>{/if}
    </div>
  </div>
{:else if health?.state === 'connected' && health?.last_recovery_ms}
  <div class="notice ok" style="margin-bottom: 14px">
    <CheckCircle2 size={15} />
    <div class="grow"><strong>Connection recovered.</strong> Last successful synchronization {formatDateTime(health.last_success_ms)}; last recovery {formatDateTime(health.last_recovery_ms)} ({health.recovery_count} total).</div>
  </div>
{/if}

{#if loading && !health}
  <div class="kpi-row">
    {#each Array(4) as _}<div class="kpi-card"><div class="skeleton" style="height: 44px"></div></div>{/each}
  </div>
  <div class="panel mt-16"><div class="panel-body"><div class="skeleton" style="height: 220px"></div></div></div>
{:else}
  <div class="kpi-row">
    <article class="kpi-card">
      <div class="kpi-label"><Globe size={13} /> Total DNS queries</div>
      <div class="kpi-value">{formatNumber(stats?.stats?.total_queries)}</div>
      <div class="kpi-sub">{formatNumber(stats?.stats?.allowed_queries)} allowed · {formatNumber(stats?.stats?.unique_domains)} unique domains</div>
    </article>
    <article class="kpi-card">
      <div class="kpi-label"><ShieldCheck size={13} /> Blocked by Pi-hole</div>
      <div class="kpi-value">{formatNumber(stats?.stats?.blocked_queries)}</div>
      <div class="kpi-sub">{formatBlockedPercent(stats?.stats?.percent_blocked)} of queries blocked</div>
    </article>
    <article class="kpi-card">
      <div class="kpi-label"><Server size={13} /> Active DNS clients</div>
      <div class="kpi-value">{formatNumber(stats?.stats?.active_clients)}</div>
      <div class="kpi-sub">{formatNumber(stats?.stats?.total_clients)} total · {formatNumber(stats?.stats?.cached_queries)} cached · {formatNumber(stats?.stats?.forwarded_queries)} forwarded</div>
    </article>
    <article class="kpi-card">
      <div class="kpi-label"><Clock size={13} /> Last synchronization</div>
      <div class="kpi-value" style="font-size: 18px; margin-top: 8px">{health?.last_success_ms ? formatTime(health.last_success_ms) : '—'}</div>
      <div class="kpi-sub">{health?.last_poll_duration_ms !== null && health?.last_poll_duration_ms !== undefined ? `${health.last_poll_duration_ms} ms poll` : 'no successful poll yet'} · {health?.version?.core ?? 'version unknown'}</div>
    </article>
  </div>

  <div class="grid main-side mt-16">
    <section class="panel">
      <div class="panel-head">
        <div>
          <h3>Pi-hole connection status</h3>
          <div class="sub">Read-only API access · automatic session renewal · bounded background polling</div>
        </div>
        <span class="badge {stateTone}">{piholeStateLabel(health?.state)}</span>
      </div>
      <div class="panel-body stack">
        <div class="grid two">
          <dl class="kv">
            <dt>Endpoint</dt><dd class="mono wrap-any">{health?.url || '—'}</dd>
            <dt>Transport</dt>
            <dd>{#if health?.transport === 'simulated'}<span class="pill simulated">simulated</span>{:else if health?.transport_secure}<span class="pill allow">https · TLS verified</span>{:else}<span class="pill monitor">http · unencrypted</span>{/if}</dd>
            <dt>Pi-hole version</dt><dd class="mono">{health?.version?.core ?? '—'}{#if health?.version?.ftl} · FTL {health.version.ftl}{/if}</dd>
            <dt>Blocking enabled</dt><dd>{health?.blocking_enabled === null || health?.blocking_enabled === undefined ? '—' : health.blocking_enabled ? 'Yes (observed)' : 'No (observed)'}</dd>
            <dt>Credential</dt><dd>{health?.has_password ? 'Password/application password configured (redacted)' : 'No password configured (passwordless Pi-hole or env missing)'}</dd>
          </dl>
          <dl class="kv">
            <dt>Last attempt</dt><dd class="mono">{formatDateTime(health?.last_attempt_ms)}</dd>
            <dt>Last success</dt><dd class="mono">{formatDateTime(health?.last_success_ms)}</dd>
            <dt>Last failure</dt><dd class="mono">{formatDateTime(health?.last_failure_ms)}</dd>
            <dt>Last recovery</dt><dd class="mono">{formatDateTime(health?.last_recovery_ms)} ({health?.recovery_count ?? 0})</dd>
            <dt>Next poll</dt><dd class="mono">{health?.enabled ? formatDateTime(health?.next_poll_ms) : 'disabled'}</dd>
            <dt>Consecutive failures</dt><dd class="mono">{health?.consecutive_failures ?? 0}</dd>
          </dl>
        </div>
        {#if health?.last_error}
          <div class="notice danger small"><TriangleAlert size={14} /><span>{health.last_error}</span></div>
        {/if}
        <div class="row wrap">
          <span class="badge plain">polls {health?.polls_succeeded ?? 0} ok / {health?.polls_failed ?? 0} failed / {health?.polls_total ?? 0} total</span>
          <span class="badge plain">session logins {health?.session_logins ?? 0}</span>
          <span class="badge plain">cached queries {health?.cached_queries ?? 0} / {health?.max_cached_queries ?? 0}</span>
          <span class="badge plain">interval {health?.poll_interval_seconds ?? 0}s · timeout {health?.request_timeout_seconds ?? 0}s</span>
        </div>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <div>
          <h3>Connection configuration</h3>
          <div class="sub">Validated TOML · applied safely without restart</div>
        </div>
        {#if !canManage}<span class="badge warn" title="Authenticated operator access is required"><Lock size={11} /> Operator only</span>{/if}
      </div>
      <div class="panel-body">
        {#if !canManage && !simulated}
          <div class="notice warn small" style="margin-bottom: 12px">
            <Lock size={14} />
            <span>{session.readOnly ? 'The console is read-only. Configure api.token and sign in to edit integration settings or run connection tests.' : 'Integration management requires an authenticated operator session.'}</span>
          </div>
        {/if}
        <form class="stack" onsubmit={(event) => { event.preventDefault(); void saveConfig(); }}>
          <label class="checkbox"><input type="checkbox" bind:checked={enabled} disabled={!canManage} /> Enable optional Pi-hole integration</label>
          <div class="field">
            <label for="pihole-url">Pi-hole base URL</label>
            <input id="pihole-url" class="input" bind:value={url} placeholder="https://pihole.example.local" disabled={!canManage} autocomplete="off" />
            <span class="hint">HTTPS strongly recommended; TLS certificate verification is always enforced. HTTP URLs are allowed for local deployments but send the credential unencrypted.</span>
          </div>
          <div class="form-grid">
            <div class="field">
              <label for="pihole-interval">Poll interval (seconds)</label>
              <input id="pihole-interval" class="input" type="number" min="2" max="3600" bind:value={pollInterval} disabled={!canManage} />
            </div>
            <div class="field">
              <label for="pihole-timeout">Request timeout (seconds)</label>
              <input id="pihole-timeout" class="input" type="number" min="1" max="60" bind:value={requestTimeout} disabled={!canManage} />
            </div>
            <div class="field span-2">
              <label for="pihole-cache">Maximum cached queries</label>
              <input id="pihole-cache" class="input" type="number" min="100" max="100000" bind:value={maxCached} disabled={!canManage} />
            </div>
            <div class="field span-2">
              <label for="pihole-password">Password / application password</label>
              <input
                id="pihole-password"
                class="input"
                type="password"
                bind:value={password}
                placeholder={health?.has_password ? 'Configured · leave blank to keep existing' : 'Not configured'}
                autocomplete="new-password"
                disabled={!canManage}
              />
              <span class="hint">The stored secret is never returned to the browser. Prefer <span class="code-inline">AXION_PIHOLE_PASSWORD</span> in the service environment (application passwords are recommended when 2FA is enabled). Saved configs containing secrets are written owner-only (0600).</span>
              <label class="checkbox"><input type="checkbox" bind:checked={clearPassword} disabled={!canManage} /> Clear stored password on save</label>
            </div>
          </div>
          {#if saveMessage}<div class="notice ok small"><CheckCircle2 size={14} /><span>{saveMessage}</span></div>{/if}
          <div class="row wrap">
            <button class="btn primary" type="submit" disabled={!canManage || saving}>
              {#if saving}<span class="spinner"></span>{:else}<Save size={14} />{/if} Save configuration
            </button>
            <button class="btn" type="button" onclick={() => void testConnection()} disabled={!canManage || testing || !url.trim() || formDirty} title={formDirty ? 'Save configuration before testing unsaved edits' : 'Test the saved Pi-hole connection'}>
              {#if testing}<span class="spinner"></span>{:else}<Plug size={14} />{/if} Test connection
            </button>
            <button class="btn" type="button" onclick={() => void refreshNow()} disabled={!canManage || refreshing || !health?.enabled}>
              {#if refreshing}<span class="spinner"></span>{:else}<RefreshCw size={14} />{/if} Sync now
            </button>
          </div>
          {#if testResult && formDirty}
            <div class="notice warn small" role="status">
              <TriangleAlert size={14} />
              <span>Settings changed since the last test. Save configuration, then test again.</span>
            </div>
          {:else if testResult}
            <div class="notice {testResult.ok ? 'ok' : 'danger'} small" role={testResult.ok ? 'status' : 'alert'}>
              {#if testResult.ok}<CheckCircle2 size={14} />{:else}<TriangleAlert size={14} />{/if}
              <span>{testResult.message}{#if testResult.ok} · {testResult.latency_ms} ms · authenticated {testResult.authenticated ? 'yes' : 'no (passwordless)'}{/if}</span>
            </div>
          {/if}
        </form>
      </div>
    </section>
  </div>

  {#if !health?.enabled && !simulated}
    <section class="panel mt-16">
      <div class="panel-body">
        <EmptyState
          title="Pi-hole integration is disabled"
          message="Axion operates normally without Pi-hole. Enable the optional integration above to retrieve read-only DNS analytics and correlate Pi-hole queries with observed flows."
        >
          <span class="badge"><ShieldCheck size={12} /> No Pi-hole dependency</span>
        </EmptyState>
      </div>
    </section>
  {:else}
    <div class="grid main-side mt-16">
      <section class="panel">
        <div class="panel-head">
          <div>
            <h3>DNS query history</h3>
            <div class="sub">{stats?.history?.length ?? 0} retained history samples · allowed versus blocked over time</div>
          </div>
          {#if stats?.simulated}<span class="badge demo">DEMO DATA</span>{/if}
        </div>
        <div class="panel-body">
          <DnsChart points={stats?.history ?? []} label="Pi-hole DNS query history" height={230} />
        </div>
      </section>
      <section class="panel">
        <div class="panel-head"><h3>Allowed vs blocked</h3><span class="muted small">snapshot totals</span></div>
        <div class="panel-body stack">
          <div class="row between">
            <div><div class="kpi-label">Allowed</div><div class="kpi-value" style="font-size: 21px">{formatNumber(breakdown.allowed)}</div></div>
            <div class="right"><div class="kpi-label">Blocked</div><div class="kpi-value" style="font-size: 21px; color: var(--danger)">{formatNumber(breakdown.blocked)}</div></div>
          </div>
          <div class="split-bar" role="img" aria-label={`${breakdown.allowed} allowed and ${breakdown.blocked} blocked DNS queries`}>
            <div class="split-allowed" style={`width: ${Math.max(0, breakdown.allowedShare * 100)}%`}></div>
            <div class="split-blocked" style={`width: ${Math.max(0, breakdown.blockedShare * 100)}%`}></div>
          </div>
          <div class="row between small muted"><span>{percent(breakdown.allowedShare, 1)} allowed</span><span>{percent(breakdown.blockedShare, 1)} blocked</span></div>
          <dl class="kv">
            <dt>Query frequency</dt><dd class="mono">{Number(stats?.stats?.query_frequency ?? 0).toFixed(2)} q/s</dd>
            <dt>Gravity list</dt><dd class="mono">{formatNumber(stats?.stats?.gravity_domains_blocked)} domains{stats?.stats?.gravity_last_update_ms ? ` · updated ${formatDateTime(stats.stats.gravity_last_update_ms)}` : ''}</dd>
            <dt>Blocking state</dt><dd>{stats?.blocking_enabled === null || stats?.blocking_enabled === undefined ? 'not reported' : stats.blocking_enabled ? 'enabled (read-only observation)' : 'disabled (read-only observation)'}</dd>
          </dl>
        </div>
      </section>
    </div>

    <div class="grid three mt-16">
      <section class="panel">
        <div class="panel-head"><h3>Top queried domains</h3><span class="muted small">allowed + blocked</span></div>
        <div class="panel-body"><BarList items={topAllowed} empty="No top domains reported yet." /></div>
      </section>
      <section class="panel">
        <div class="panel-head"><h3>Top blocked domains</h3><span class="muted small">Pi-hole blocks</span></div>
        <div class="panel-body"><BarList items={topBlocked} empty="No blocked domains reported yet." /></div>
      </section>
      <section class="panel">
        <div class="panel-head"><h3>Query types</h3><span class="muted small">API counts</span></div>
        <div class="panel-body"><BarList items={queryTypeItems} empty="No query type data yet." /></div>
      </section>
    </div>

    <div class="grid two mt-16">
      <section class="panel">
        <div class="panel-head"><h3>Active DNS clients</h3><span class="muted small">top clients from API</span></div>
        <div class="table-wrap">
          <table class="data">
            <thead><tr><th>Client</th><th>Name</th><th class="right">Queries</th></tr></thead>
            <tbody>
              {#if (stats?.top_clients ?? []).length === 0}
                <tr><td colspan="3" class="empty-row">No client data reported yet.</td></tr>
              {:else}
                {#each stats?.top_clients ?? [] as client (client.ip)}
                  <tr><td class="mono">{client.ip}</td><td class="small">{client.name ?? '—'}</td><td class="num">{formatNumber(client.count)}</td></tr>
                {/each}
              {/if}
            </tbody>
          </table>
        </div>
      </section>
      <section class="panel">
        <div class="panel-head"><h3>Upstream DNS statistics</h3><span class="muted small">read-only</span></div>
        <div class="table-wrap">
          <table class="data">
            <thead><tr><th>Upstream</th><th class="right">Queries</th><th class="right">Avg response</th></tr></thead>
            <tbody>
              {#if (stats?.upstreams?.servers ?? []).length === 0}
                <tr><td colspan="3" class="empty-row">No upstream statistics reported yet.</td></tr>
              {:else}
                {#each stats?.upstreams?.servers ?? [] as upstream}
                  <tr>
                    <td><span class="mono">{upstream.ip ?? '—'}</span>{#if upstream.name}<div class="muted small">{upstream.name}{#if upstream.port >= 0}:{upstream.port}{/if}</div>{/if}</td>
                    <td class="num">{formatNumber(upstream.count)}</td>
                    <td class="num">{formatSeconds(upstream.response_seconds)}</td>
                  </tr>
                {/each}
              {/if}
            </tbody>
          </table>
        </div>
      </section>
    </div>

    <section class="panel mt-16">
      <div class="panel-head">
        <div>
          <h3>DNS query history</h3>
          <div class="sub">Recent query records cached in memory (bounded by max_cached_queries)</div>
        </div>
        <span class="muted small">{formatNumber(queries?.total ?? 0)} matching</span>
      </div>
      <form class="toolbar" onsubmit={(event) => { event.preventDefault(); applyQueryFilters(); }}>
        <div class="row grow" style="min-width: 200px">
          <Search size={15} class="muted" />
          <input class="input search" placeholder="Search domain, client, status, type…" bind:value={querySearch} aria-label="Search DNS queries" />
        </div>
        <select class="select small" bind:value={queryBlocked} aria-label="Blocked filter" onchange={applyQueryFilters}>
          <option value="">All queries</option>
          <option value="blocked">Blocked</option>
          <option value="allowed">Allowed</option>
        </select>
        <select class="select small" bind:value={queryLimit} aria-label="Rows per page" onchange={() => { queryOffset = 0; void loadQueries(); }}>
          <option value={50}>50 rows</option>
          <option value={100}>100 rows</option>
          <option value={200}>200 rows</option>
        </select>
        <button class="btn primary small" type="submit">Apply</button>
        <button class="btn ghost small" type="button" onclick={resetQueryFilters}>Reset</button>
        {#if queriesLoading}<span class="spinner"></span>{/if}
      </form>
      <div class="table-wrap">
        <table class="data">
          <thead><tr><th>Time</th><th>Domain</th><th>Type</th><th>Client</th><th>Status</th><th>Reply</th><th>Upstream</th></tr></thead>
          <tbody>
            {#if queryItems.length === 0}
              <tr><td colspan="7" class="empty-row">{simulated ? 'No simulated queries match these filters.' : 'No cached DNS queries yet. Enable the integration or widen the filters.'}</td></tr>
            {:else}
              {#each queryItems as query (`${query.id ?? query.time_ms}-${query.domain}-${query.client_ip}`)}
                <tr>
                  <td class="mono muted nowrap">{formatTime(query.time_ms)}</td>
                  <td class="strong">{query.domain}{#if queries?.simulated}<span class="pill simulated" style="margin-left: 5px">simulated</span>{/if}</td>
                  <td class="mono">{query.query_type}</td>
                  <td class="small"><span class="mono">{query.client_ip || '—'}</span>{#if query.client_name}<div class="muted">{query.client_name}</div>{/if}</td>
                  <td><span class="pill {query.blocked ? 'drop' : 'allow'}">{query.status}</span></td>
                  <td class="mono small">{query.reply_type ?? '—'}{#if query.reply_time_seconds !== null && query.reply_time_seconds !== undefined} · {formatSeconds(query.reply_time_seconds)}{/if}</td>
                  <td class="mono small truncate" style="max-width: 170px">{query.upstream ?? '—'}</td>
                </tr>
              {/each}
            {/if}
          </tbody>
        </table>
      </div>
      <div class="pagination">
        <span>Showing {(queries?.total ?? 0) === 0 ? 0 : queryOffset + 1}–{Math.min(queryOffset + queryLimit, queries?.total ?? 0)} of {formatNumber(queries?.total ?? 0)} queries</span>
        <div class="row">
          <button class="btn small" disabled={queryOffset === 0} onclick={() => pageQueries(-1)}>Previous</button>
          <button class="btn small" disabled={queryOffset + queryLimit >= (queries?.total ?? 0)} onclick={() => pageQueries(1)}>Next</button>
        </div>
      </div>
    </section>

    <section class="panel mt-16">
      <div class="panel-head">
        <div>
          <h3>DNS-to-flow correlation</h3>
          <div class="sub">Confirmed observations require an observed DNS answer + matching client/destination; everything else is clearly labelled inferred</div>
        </div>
        <a class="btn small ghost" href="#/flows">Open flows <ArrowUpRight size={13} /></a>
      </div>
      <div class="panel-body" style="border-bottom: 1px solid var(--line)">
        <div class="notice info small">
          <Radar size={14} />
          <span>DNS correlation is supporting evidence only. It is never used by the rule engine, automatic blocking or NFQUEUE enforcement. {(correlations?.caveats ?? []).slice(1).join(' ')}</span>
        </div>
      </div>
      <div class="table-wrap">
        <table class="data">
          <thead><tr><th>Flow</th><th>Domain</th><th>Client</th><th>Association</th><th>Confidence</th><th>Evidence / caveats</th></tr></thead>
          <tbody>
            {#if visibleCorrelations.length === 0}
              <tr><td colspan="6" class="empty-row">{simulated ? 'Run the Pi-hole DNS Correlation demo scenario in Demo Lab to see simulated correlations.' : 'No Pi-hole query correlated with retained flows yet. Traffic to a queried domain or resolved IP will appear here.'}</td></tr>
            {:else}
              {#each visibleCorrelations as item (`${item.flow_id}-${item.domain}`)}
                <tr>
                  <td class="mono"><a href={`#/flows?flow=${item.flow_id}`}>#{item.flow_id}</a><div class="muted small">{item.detected_protocols.slice(0, 2).join(', ') || item.protocol}{#if item.sni}<br />SNI {item.sni}{/if}</div></td>
                  <td class="strong">{item.domain}{#if item.simulated}<span class="pill simulated" style="margin-left: 5px">simulated</span>{/if}</td>
                  <td class="mono small">{item.client_ip}{#if item.resolved_ips.length}<div class="muted small">DNS → {item.resolved_ips.join(', ')}</div>{/if}</td>
                  <td><span class="badge {correlationTone(item.association)}">{correlationLabel(item.association)}</span>{#if item.pihole_blocked}<div class="pill drop" style="margin-top: 4px">{item.pihole_status}</div>{/if}</td>
                  <td class="mono">{percent(item.confidence, 1)}</td>
                  <td style="max-width: 360px">
                    <details>
                      <summary class="small muted" style="cursor: pointer">{item.evidence.length} evidence · {item.caveats.length} caveat{item.caveats.length === 1 ? '' : 's'}</summary>
                      <ul class="stack tight small mt-8">
                        {#each item.evidence as line}<li>› {line}</li>{/each}
                      </ul>
                      {#if item.caveats.length}
                        <ul class="stack tight small mt-8 muted">
                          {#each item.caveats as line}<li>⚠ {line}</li>{/each}
                        </ul>
                      {/if}
                    </details>
                    <div class="small truncate" title={item.evidence[0]}>{item.evidence[0] ?? '—'}</div>
                  </td>
                </tr>
              {/each}
            {/if}
          </tbody>
        </table>
      </div>
    </section>
  {/if}

  <section class="panel mt-16">
    <div class="panel-head">
      <div>
        <h3>Integration diagnostics</h3>
        <div class="sub">Local health, bounded caches and failure isolation</div>
      </div>
      <span class="badge"><Database size={11} /> read-only API</span>
    </div>
    <div class="panel-body">
      <dl class="kv">
        <dt>Integration state</dt><dd><span class="badge {stateTone}">{piholeStateLabel(health?.state)}</span> {#if health?.stale}<span class="badge warn">stale snapshot retained</span>{/if}</dd>
        <dt>Last successful synchronization</dt><dd class="mono">{formatDateTime(health?.last_success_ms)}</dd>
        <dt>Last failure / error</dt><dd class="mono">{formatDateTime(health?.last_failure_ms)}{#if health?.last_error} · {health.last_error}{/if}</dd>
        <dt>Recovery</dt><dd class="mono">{health?.recovery_count ?? 0} recovery event{health?.recovery_count === 1 ? '' : 's'}{#if health?.last_recovery_ms} · last {formatDateTime(health.last_recovery_ms)}{/if}</dd>
        <dt>Polling</dt><dd class="mono">{health?.polls_succeeded ?? 0} succeeded · {health?.polls_failed ?? 0} failed · {health?.polls_total ?? 0} total · backoff {health?.consecutive_failures ?? 0} consecutive failure{health?.consecutive_failures === 1 ? '' : 's'}</dd>
        <dt>Request bounds</dt><dd class="mono">timeout {health?.request_timeout_seconds ?? 0}s · interval {health?.poll_interval_seconds ?? 0}s · cache {health?.cached_queries ?? 0}/{health?.max_cached_queries ?? 0} queries · poll latency {health?.last_poll_duration_ms !== null && health?.last_poll_duration_ms !== undefined ? `${health.last_poll_duration_ms} ms` : '—'}</dd>
        <dt>Session handling</dt><dd class="mono">{health?.has_password ? 'authenticated session' : 'unauthenticated/passwordless'} · {health?.session_logins ?? 0} login/renewal{health?.session_logins === 1 ? '' : 's'} observed</dd>
        <dt>Failure isolation</dt><dd>Integration polling runs on a bounded background worker and never blocks or interrupts packet processing, policy evaluation or NFQUEUE enforcement.</dd>
        <dt>Credentials</dt><dd>Never sent to the browser; redacted from config responses, diagnostics, logs and backups displayed through the API. Stored password/application password not shown.</dd>
      </dl>
      {#if stats?.limitations?.length}
        <div class="notice info small mt-12">
          <Activity size={14} />
          <div><strong>Data limits.</strong> {stats.limitations.join(' ')}</div>
        </div>
      {/if}
    </div>
  </section>
{/if}
