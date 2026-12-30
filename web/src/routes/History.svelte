<script lang="ts">
  import { onMount } from 'svelte';
  import { Database, RefreshCw, Search, Trash2, TriangleAlert } from '@lucide/svelte';
  import { apiFetch, session } from '../lib/session.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import { router } from '../lib/router.svelte';
  import { formatBytes, formatDateTime, formatNumber, timeAgo } from '../lib/format';

  interface HistoryRecord {
    run_id: string;
    flow_instance_id: number;
    started_ms: number;
    ended_ms: number;
    src_ip: string;
    dst_ip: string;
    src_port: number;
    dst_port: number;
    protocol: string;
    upload_bytes: number;
    download_bytes: number;
    verdict: string;
    blocked: boolean;
    matched_rule: string | null;
    primary_protocol: string | null;
    hostname: string | null;
    interface: string | null;
    zone: string | null;
    traffic_source: string;
    final_reason: string;
    device_id: string | null;
  }
  interface HistoryStats {
    enabled: boolean;
    available: boolean;
    writer_alive: boolean;
    sqlite_version: string;
    sqlite_version_ok: boolean;
    journal_mode: string;
    schema_version: number;
    max_age_days: number;
    max_bytes_mb: number;
    db_bytes: number;
    wal_bytes: number;
    disk_bytes: number;
    max_bytes: number;
    queue_depth: number;
    queue_capacity: number;
    enqueued: number;
    flushed_records: number;
    dropped_queue_full: number;
    dropped_db_unavailable: number;
    dropped_disk_limit: number;
    write_failures: number;
    pruned_age: number;
    pruned_disk: number;
    purged_rows: number;
    last_successful_flush_ms: number | null;
    last_error: string | null;
    total_records: number;
    oldest_ended_ms: number | null;
    newest_ended_ms: number | null;
    duration?: string;
    daily_totals_definition?: string;
    durability_note?: string;
  }
  interface HistoryList {
    enabled: boolean;
    available: boolean;
    records: HistoryRecord[];
    totals: {
      flows: number;
      upload_bytes: number;
      download_bytes: number;
      upload_packets: number;
      download_packets: number;
    };
    next_cursor: string | null;
    has_more: boolean;
    returned: number;
    limit: number;
    error?: string;
    definition_notes?: string[];
    stats?: HistoryStats;
  }
  interface DailyRow {
    day_utc: string;
    flows: number;
    upload_bytes: number;
    download_bytes: number;
    upload_packets: number;
    download_packets: number;
  }

  let stats = $state<HistoryStats | null>(null);
  let listing = $state<HistoryList | null>(null);
  let daily = $state<DailyRow[]>([]);
  let loading = $state(true);
  let error = $state<string | null>(null);
  let busy = $state<string | null>(null);
  let cursor = $state<string | null>(null);
  let purgeConfirm = $state<'all' | 'old' | null>(null);
  let purgeBeforeMs = $state<number | null>(null);
  let retentionAge = $state(30);
  let retentionBytes = $state(256);
  let retentionInitialized = $state(false);
  let filters = $state({
    from_ms: '',
    to_ms: '',
    device: '',
    address: '',
    src: '',
    dst: '',
    port: '',
    protocol: '',
    rule: '',
    verdict: '',
    blocked: '',
    traffic_source: '',
    zone: '',
    interface: '',
    limit: 100,
  });

  const canManage = $derived(session.canManage);
  const routeDevice = $derived(router.route.query.device ?? '');

  function queryString(includeCursor = true): string {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(filters)) {
      if (value !== '' && value !== null && value !== undefined) params.set(key, String(value));
    }
    if (routeDevice && !filters.device) params.set('device', routeDevice);
    if (includeCursor && cursor) params.set('cursor', cursor);
    return params.toString();
  }

  async function loadStats(silent = false) {
    try {
      const res = await apiFetch<{ stats: HistoryStats }>('/api/v1/history/stats');
      stats = res.stats;
      if (!retentionInitialized && res.stats?.enabled) {
        retentionAge = res.stats.max_age_days;
        retentionBytes = res.stats.max_bytes_mb;
        retentionInitialized = true;
      }
    } catch (err) {
      if (!silent) error = err instanceof Error ? err.message : 'Unable to load history stats';
    }
  }

  async function loadPage(reset = true) {
    if (reset) cursor = null;
    if (!reset && !cursor) return;
    busy = reset ? 'query' : 'next';
    try {
      const qs = queryString(!reset);
      listing = await apiFetch<HistoryList>(`/api/v1/history?${qs}`);
      error = null;
      if (listing.stats) stats = listing.stats;
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to query history';
    } finally {
      busy = null;
    }
  }

  async function loadDaily() {
    try {
      const params = new URLSearchParams();
      if (filters.from_ms) params.set('from_ms', filters.from_ms);
      if (filters.to_ms) params.set('to_ms', filters.to_ms);
      const res = await apiFetch<{ daily: DailyRow[]; enabled: boolean }>(`/api/v1/history/daily?${params.toString()}`);
      daily = res.daily ?? [];
    } catch {
      daily = [];
    }
  }

  async function refresh(silent = false) {
    if (!silent) loading = true;
    await Promise.all([loadStats(silent), loadPage(true), loadDaily()]);
    loading = false;
  }

  async function applyRetention() {
    if (!canManage) {
      toasts.error('Management authentication is required to update retention.');
      return;
    }
    busy = 'retention';
    try {
      const res = await apiFetch<{ stats: HistoryStats }>('/api/v1/history/retention', {
        method: 'POST',
        body: JSON.stringify({ max_age_days: Number(retentionAge), max_bytes_mb: Number(retentionBytes) }),
      });
      stats = res.stats;
      toasts.ok('History retention limits updated and persisted.');
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Retention update failed');
    } finally {
      busy = null;
    }
  }

  async function runPurge() {
    if (!canManage) {
      toasts.error('Management authentication is required to purge history.');
      return;
    }
    if (!purgeConfirm) return;
    busy = 'purge';
    try {
      const body = purgeConfirm === 'all' ? { all: true } : { all: false, before_ms: purgeBeforeMs };
      const res = await apiFetch<{ purge: { deleted_rows: number } }>('/api/v1/history/purge', {
        method: 'POST',
        body: JSON.stringify(body),
      });
      toasts.ok(`Purged ${res.purge.deleted_rows} history record(s).`);
      purgeConfirm = null;
      await refresh(true);
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Purge failed');
    } finally {
      busy = null;
    }
  }

  function askPurgeOld() {
    purgeBeforeMs = filters.to_ms ? Number(filters.to_ms) : Date.now() - 7 * 86_400_000;
    purgeConfirm = 'old';
  }

  onMount(() => {
    if (routeDevice) filters.device = routeDevice;
    void refresh();
    const timer = window.setInterval(() => void loadStats(true), 10_000);
    return () => window.clearInterval(timer);
  });
</script>

<div class="page stack">
  <div class="page-header">
    <div>
      <h2>Traffic History</h2>
      <p>Searchable SQLite history of finalized flows with bounded persistence, retention and loss visibility.</p>
    </div>
    <div class="page-actions">
      <button class="btn outline" type="button" onclick={() => refresh()} disabled={loading || !!busy}>
        <RefreshCw size={14} /> Refresh
      </button>
    </div>
  </div>

  {#if error}
    <div class="notice danger">{error}</div>
  {/if}

  {#if stats && !stats.enabled}
    <div class="notice info">
      Persistence is disabled and opt-in via <code>[history] enabled = true</code>. No traffic history is retained while disabled.
    </div>
  {:else if stats}
    <div class="grid" style="display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px">
      <div class="card">
        <div class="muted small">Writer</div>
        <div><span class="badge {stats.available ? 'ok' : 'danger'}">{stats.available ? 'available' : 'unavailable'}</span> {#if stats.writer_alive}<span class="badge plain">writer alive</span>{/if}</div>
        <div class="small muted">backlog {stats.queue_depth}/{stats.queue_capacity} · last flush {stats.last_successful_flush_ms ? timeAgo(stats.last_successful_flush_ms) : 'never'}</div>
      </div>
      <div class="card">
        <div class="muted small">Retention</div>
        <div class="mono">{formatBytes(stats.disk_bytes)} / {stats.max_bytes_mb} MiB</div>
        <div class="small muted">max age {stats.max_age_days} days · {formatNumber(stats.total_records)} records</div>
      </div>
      <div class="card">
        <div class="muted small">Loss &amp; errors</div>
        <div class="mono small">queue_full={stats.dropped_queue_full} db_down={stats.dropped_db_unavailable} disk_limit={stats.dropped_disk_limit} failures={stats.write_failures}</div>
        <div class="small muted">flushed {formatNumber(stats.flushed_records)} records</div>
      </div>
      <div class="card">
        <div class="muted small">SQLite</div>
        <div class="mono">{stats.sqlite_version} <span class="badge {stats.sqlite_version_ok ? 'ok' : 'danger'}">{stats.journal_mode || 'mode ?'}</span></div>
        <div class="small muted">schema v{stats.schema_version} · WAL bounds active</div>
      </div>
    </div>
    {#if stats.last_error}
      <div class="notice warn"><TriangleAlert size={14} /> {stats.last_error}</div>
    {/if}
    <div class="small muted">{stats.durability_note} {stats.daily_totals_definition}</div>
  {/if}

  <div class="panel">
    <div class="panel-head"><h3>Filters</h3><span class="sub">Deterministic cursor pagination across identical timestamps</span></div>
    <div class="panel-body stack">
      <div class="row wrap" style="align-items: end">
        <div class="field"><label for="h-from">From (ms)</label><input id="h-from" class="input mono" bind:value={filters.from_ms} placeholder="Unix ms" /></div>
        <div class="field"><label for="h-to">To (ms)</label><input id="h-to" class="input mono" bind:value={filters.to_ms} placeholder="Unix ms" /></div>
        <div class="field"><label for="h-device">Device ID</label><input id="h-device" class="input" bind:value={filters.device} placeholder="dev-…" /></div>
        <div class="field"><label for="h-address">Address</label><input id="h-address" class="input" bind:value={filters.address} placeholder="IP" /></div>
        <div class="field"><label for="h-src">Source</label><input id="h-src" class="input" bind:value={filters.src} placeholder="client IP" /></div>
        <div class="field"><label for="h-dst">Destination</label><input id="h-dst" class="input" bind:value={filters.dst} placeholder="server IP" /></div>
      </div>
      <div class="row wrap" style="align-items: end">
        <div class="field" style="max-width: 110px"><label for="h-port">Port</label><input id="h-port" class="input" type="number" bind:value={filters.port} /></div>
        <div class="field" style="max-width: 130px"><label for="h-proto">Protocol</label><input id="h-proto" class="input" bind:value={filters.protocol} placeholder="tcp" /></div>
        <div class="field"><label for="h-rule">Rule</label><input id="h-rule" class="input" bind:value={filters.rule} placeholder="matched rule" /></div>
        <div class="field" style="max-width: 140px"><label for="h-verdict">Verdict</label><input id="h-verdict" class="input" bind:value={filters.verdict} placeholder="allow/drop" /></div>
        <div class="field" style="max-width: 150px">
          <label for="h-blocked">Blocked</label>
          <select id="h-blocked" class="input" bind:value={filters.blocked}>
            <option value="">any</option><option value="true">blocked</option><option value="false">allowed</option>
          </select>
        </div>
        <div class="field" style="max-width: 150px">
          <label for="h-source">Traffic source</label>
          <select id="h-source" class="input" bind:value={filters.traffic_source}>
            <option value="">any</option><option value="live">live</option><option value="replay">replay</option><option value="synthetic">synthetic</option>
          </select>
        </div>
        <div class="field" style="max-width: 140px"><label for="h-zone">Zone</label><input id="h-zone" class="input" bind:value={filters.zone} /></div>
        <div class="field" style="max-width: 140px"><label for="h-iface">Interface</label><input id="h-iface" class="input" bind:value={filters.interface} /></div>
        <div class="field" style="max-width: 100px"><label for="h-limit">Limit</label><input id="h-limit" class="input" type="number" min="1" max="1000" bind:value={filters.limit} /></div>
        <button class="btn primary" type="button" onclick={() => loadPage(true)} disabled={!!busy}>
          <Search size={14} /> {busy === 'query' ? 'Querying…' : 'Search'}
        </button>
      </div>
      {#if routeDevice}
        <div class="small muted">Filtering by device <code>{routeDevice}</code>.</div>
      {/if}
    </div>
  </div>

  {#if listing}
    {#if !listing.available && !listing.enabled}
      <div class="notice info">{listing.error || 'History is disabled.'}</div>
    {:else}
      <div class="row wrap">
        <span class="badge plain">flows {formatNumber(listing.totals.flows)}</span>
        <span class="badge plain">upload {formatBytes(listing.totals.upload_bytes)}</span>
        <span class="badge plain">download {formatBytes(listing.totals.download_bytes)}</span>
        <span class="badge plain">returned {listing.returned}</span>
        {#if listing.has_more}<span class="badge warn">more pages</span>{/if}
      </div>
      <div class="panel">
        <div class="panel-flush table-wrap">
          <table>
            <thead>
              <tr><th>Ended</th><th>Client</th><th>Server</th><th>Proto</th><th>Verdict</th><th>Rule</th><th>Upload</th><th>Download</th><th>Source</th><th>Zone / iface</th><th>Device</th></tr>
            </thead>
            <tbody>
              {#each listing.records as row (row.run_id + ':' + row.flow_instance_id)}
                <tr>
                  <td class="small">{formatDateTime(row.ended_ms)}</td>
                  <td class="mono small">{row.src_ip}:{row.src_port}</td>
                  <td class="mono small">{row.dst_ip}:{row.dst_port}</td>
                  <td>{row.protocol}{#if row.primary_protocol}<span class="badge plain">{row.primary_protocol}</span>{/if}</td>
                  <td><span class="pill {row.verdict}">{row.verdict}</span></td>
                  <td class="small">{row.matched_rule ?? '-'}</td>
                  <td class="mono small">{formatBytes(row.upload_bytes)}</td>
                  <td class="mono small">{formatBytes(row.download_bytes)}</td>
                  <td><span class="badge plain">{row.traffic_source}</span></td>
                  <td class="small muted">{row.zone ?? '-'} / {row.interface ?? '-'}</td>
                  <td class="small">
                    {#if row.device_id}
                      <a href={`#/devices?device=${encodeURIComponent(row.device_id)}`}>{row.device_id}</a>
                    {:else}
                      <span class="muted">-</span>
                    {/if}
                  </td>
                </tr>
              {/each}
              {#if listing.records.length === 0}
                <tr><td colspan="11" class="muted">No finalized records match these filters.</td></tr>
              {/if}
            </tbody>
          </table>
        </div>
        {#if listing.has_more}
          <div class="panel-body row">
            <button class="btn outline" type="button" onclick={() => loadPage(false)} disabled={busy === 'next'}>
              {busy === 'next' ? 'Loading…' : 'Load next page'}
            </button>
            <span class="small muted">cursor <code>{listing.next_cursor}</code></span>
          </div>
        {/if}
      </div>
      <details class="small muted">
        <summary>Query definitions and durability notes</summary>
        <ul>{#each listing.definition_notes ?? [] as note}<li>{note}</li>{/each}</ul>
      </details>
    {/if}
  {/if}

  <div class="grid two">
    <div class="panel">
      <div class="panel-head"><h3>Daily totals</h3><span class="sub">Finalized flows bucketed by ended_ms UTC day</span></div>
      <div class="panel-flush table-wrap">
        <table>
          <thead><tr><th>Day (UTC)</th><th>Flows</th><th>Upload</th><th>Download</th><th>Packets up/down</th></tr></thead>
          <tbody>
            {#each daily as row}
              <tr>
                <td class="mono">{row.day_utc}</td>
                <td>{formatNumber(row.flows)}</td>
                <td class="mono">{formatBytes(row.upload_bytes)}</td>
                <td class="mono">{formatBytes(row.download_bytes)}</td>
                <td class="mono small">{formatNumber(row.upload_packets)} / {formatNumber(row.download_packets)}</td>
              </tr>
            {/each}
            {#if daily.length === 0}
              <tr><td colspan="5" class="muted">No finalized traffic in this range.</td></tr>
            {/if}
          </tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head"><h3>Retention and purge</h3></div>
      <div class="panel-body stack">
        <div class="row wrap" style="align-items: end">
          <div class="field" style="max-width: 160px">
            <label for="ret-age">Max age (days)</label>
            <input id="ret-age" class="input" type="number" min="1" max="3650" bind:value={retentionAge} disabled={!stats?.enabled} />
          </div>
          <div class="field" style="max-width: 180px">
            <label for="ret-bytes">Max disk (MiB)</label>
            <input id="ret-bytes" class="input" type="number" min="1" bind:value={retentionBytes} disabled={!stats?.enabled} />
          </div>
          <button class="btn primary" type="button" onclick={applyRetention} disabled={!canManage || !stats?.enabled || busy === 'retention'}>
            <Database size={14} /> Save retention
          </button>
        </div>
        <div class="row wrap">
          <button class="btn outline" type="button" onclick={askPurgeOld} disabled={!canManage || !stats?.enabled}>
            <Trash2 size={14} /> Purge older than cutoff
          </button>
          <button class="btn danger" type="button" onclick={() => (purgeConfirm = 'all')} disabled={!canManage || !stats?.enabled}>
            <Trash2 size={14} /> Purge all history
          </button>
        </div>
        {#if purgeConfirm}
          <div class="notice danger stack tight">
            {#if purgeConfirm === 'all'}
              <div><strong>Purge ALL persisted traffic history?</strong> This permanently deletes every stored flow record and runs VACUUM.</div>
            {:else}
              <div class="row wrap" style="align-items: end">
                <div><strong>Purge records ended before:</strong></div>
                <div class="field"><label for="purge-before">Cutoff (Unix ms)</label><input id="purge-before" class="input mono" type="number" bind:value={purgeBeforeMs} /></div>
              </div>
            {/if}
            <div class="row">
              <button class="btn danger" type="button" onclick={runPurge} disabled={busy === 'purge'}>{busy === 'purge' ? 'Purging…' : 'Confirm purge'}</button>
              <button class="btn ghost" type="button" onclick={() => (purgeConfirm = null)}>Cancel</button>
            </div>
          </div>
        {/if}
        <div class="small muted">Retention overrides are persisted in the service state directory and applied on restart; <code>[history]</code> in the configuration remains the baseline. WAL is checkpointed and bounded.</div>
      </div>
    </div>
  </div>
</div>
