<script lang="ts">
  import type { PiHoleHistoryPoint } from './types';
  import { formatNumber, formatTime } from './format';

  let {
    points = [],
    height = 220,
    label = 'Pi-hole DNS query history',
  }: {
    points: PiHoleHistoryPoint[];
    height?: number;
    label?: string;
  } = $props();

  const width = 1000;
  const pad = { top: 14, right: 14, bottom: 30, left: 52 };
  const plotWidth = $derived(width - pad.left - pad.right);
  const plotHeight = $derived(height - pad.top - pad.bottom);
  const maxTotal = $derived(Math.max(1, ...points.map((point) => point.total)));
  const ticks = $derived([0, maxTotal / 2, maxTotal]);
  const barSlot = $derived(points.length > 0 ? plotWidth / points.length : plotWidth);
  const barWidth = $derived(Math.max(1.5, Math.min(34, barSlot * 0.72)));
  const summary = $derived.by(() => {
    if (points.length === 0) return `${label}: no history samples yet.`;
    const latest = points[points.length - 1];
    const peak = Math.max(...points.map((point) => point.total));
    return `${label}: ${points.length} sampled intervals, latest ${latest.total} total queries with ${latest.blocked} blocked, peak ${peak}.`;
  });

  function xFor(index: number): number {
    return pad.left + index * barSlot + (barSlot - barWidth) / 2;
  }

  function yFor(value: number): number {
    return pad.top + plotHeight - (Math.max(0, value) / maxTotal) * plotHeight;
  }
</script>

<div class="chart-shell">
  {#if points.length === 0}
    <div class="empty-state" style="padding: 34px 12px">
      <p>No DNS query history is available yet.</p>
    </div>
  {:else}
    <svg viewBox="0 0 {width} {height}" role="img" aria-label={summary}>
      <title>{summary}</title>
      {#each ticks as tick}
        <line class="chart-grid" x1={pad.left} x2={width - pad.right} y1={yFor(tick)} y2={yFor(tick)}></line>
        <text class="chart-axis-label" x={pad.left - 8} y={yFor(tick) + 4} text-anchor="end">{formatNumber(tick)}</text>
      {/each}
      {#each points as point, index}
        {@const allowed = Math.max(0, point.total - point.blocked)}
        {@const allowedY = yFor(allowed)}
        {@const totalY = yFor(point.total)}
        <g>
          <title>{formatTime(point.ts_ms)} · total {point.total}, blocked {point.blocked}, allowed {allowed}, cached {point.cached}, forwarded {point.forwarded}</title>
          <rect x={xFor(index)} y={allowedY} width={barWidth} height={Math.max(0, pad.top + plotHeight - allowedY)} fill="var(--chart-1)" opacity="0.85"></rect>
          <rect x={xFor(index)} y={totalY} width={barWidth} height={Math.max(0, allowedY - totalY)} fill="var(--chart-5)" opacity="0.9"></rect>
        </g>
      {/each}
      <text class="chart-axis-label" x={pad.left} y={height - 8}>{formatTime(points[0].ts_ms)}</text>
      <text class="chart-axis-label" x={width - pad.right} y={height - 8} text-anchor="end">{formatTime(points[points.length - 1].ts_ms)}</text>
    </svg>
    <div class="legend" aria-hidden="true">
      <span><span class="legend-swatch" style="background: var(--chart-1)"></span> Allowed</span>
      <span><span class="legend-swatch" style="background: var(--chart-5)"></span> Blocked</span>
    </div>
    <details class="mt-8">
      <summary class="muted small" style="cursor: pointer">View chart data</summary>
      <div class="table-wrap mt-8">
        <table class="data">
          <thead><tr><th>Time</th><th class="right">Total</th><th class="right">Allowed</th><th class="right">Blocked</th><th class="right">Cached</th><th class="right">Forwarded</th></tr></thead>
          <tbody>
            {#each points.slice(-24) as point}
              <tr>
                <td class="mono">{formatTime(point.ts_ms)}</td>
                <td class="num">{point.total}</td>
                <td class="num">{Math.max(0, point.total - point.blocked)}</td>
                <td class="num">{point.blocked}</td>
                <td class="num">{point.cached}</td>
                <td class="num">{point.forwarded}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </details>
  {/if}
</div>
