<script lang="ts">
  import type { RatePoint } from './types';
  import { formatRate, formatNumber, formatTime } from './format';

  let {
    points = [],
    metric = 'bps',
    label = 'Traffic rate',
    color = 'var(--chart-1)',
    height = 220,
  }: {
    points: RatePoint[];
    metric?: 'bps' | 'pps';
    label?: string;
    color?: string;
    height?: number;
  } = $props();

  const width = 1000;
  const pad = { top: 14, right: 16, bottom: 28, left: 64 };
  const innerW = width - pad.left - pad.right;
  const innerH = $derived(height - pad.top - pad.bottom);

  let hoverIndex = $state<number | null>(null);

  const clean = $derived(points.filter((p) => Number.isFinite(p[metric])));
  const maxValue = $derived(
    Math.max(1, ...clean.map((point) => point[metric])) * 1.15,
  );
  const coords = $derived(
    clean.map((point, index) => ({
      x: pad.left + (clean.length <= 1 ? innerW / 2 : (index / (clean.length - 1)) * innerW),
      y: pad.top + innerH - (Math.max(0, point[metric]) / maxValue) * innerH,
      point,
    })),
  );
  const linePath = $derived(coords.map((c, i) => `${i === 0 ? 'M' : 'L'}${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(' '));
  const areaPath = $derived(
    coords.length
      ? `${linePath} L${coords[coords.length - 1].x.toFixed(1)},${pad.top + innerH} L${coords[0].x.toFixed(1)},${pad.top + innerH} Z`
      : '',
  );
  const summary = $derived(
    clean.length
      ? `${label}: ${metric === 'bps' ? formatRate(clean[clean.length - 1][metric]) : `${formatNumber(clean[clean.length - 1][metric])} pps`} latest, peak ${metric === 'bps' ? formatRate(Math.max(...clean.map((p) => p[metric]))) : `${formatNumber(Math.max(...clean.map((p) => p[metric])))} pps`} across ${clean.length} samples.`
      : `${label}: waiting for samples.`,
  );
  const hovered = $derived(hoverIndex !== null && coords[hoverIndex] ? coords[hoverIndex] : null);
  const yTicks = $derived([0, maxValue / 2, maxValue]);
  const valueLabel = (value: number) =>
    metric === 'bps' ? formatRate(value) : `${formatNumber(value)} pps`;

  function onPointerMove(event: PointerEvent) {
    if (!coords.length) return;
    const rect = (event.currentTarget as SVGElement).getBoundingClientRect();
    const relative = Math.max(0, Math.min(1, (event.clientX - rect.left) / rect.width));
    const svgX = relative * width;
    let best = 0;
    let bestDistance = Infinity;
    coords.forEach((coord, index) => {
      const distance = Math.abs(coord.x - svgX);
      if (distance < bestDistance) {
        best = index;
        bestDistance = distance;
      }
    });
    hoverIndex = best;
  }
</script>

<div class="chart-shell" aria-label={label}>
  {#if clean.length === 0}
    <div class="empty-state" style="padding: 34px 12px">
      <p>Waiting for the first telemetry sample…</p>
    </div>
  {:else}
    <svg
      viewBox={`0 0 ${width} ${height}`}
      role="img"
      aria-label={summary}
      onpointermove={onPointerMove}
      onpointerleave={() => (hoverIndex = null)}
    >
      <title>{summary}</title>
      {#each yTicks as tick}
        {@const y = pad.top + innerH - (tick / maxValue) * innerH}
        <line class="chart-grid" x1={pad.left} x2={width - pad.right} y1={y} y2={y} />
        <text class="chart-axis-label" x={pad.left - 8} y={y + 4} text-anchor="end">
          {valueLabel(tick)}
        </text>
      {/each}
      <line
        x1={pad.left}
        x2={width - pad.right}
        y1={pad.top + innerH}
        y2={pad.top + innerH}
        stroke="var(--line-strong)"
      />
      <text class="chart-axis-label" x={pad.left} y={height - 7}>
        {formatTime(clean[0].ts_ms)}
      </text>
      <text class="chart-axis-label" x={width - pad.right} y={height - 7} text-anchor="end">
        {formatTime(clean[clean.length - 1].ts_ms)}
      </text>
      <path d={areaPath} fill={color} opacity="0.1" />
      <path d={linePath} fill="none" stroke={color} stroke-width="2" stroke-linejoin="round" stroke-linecap="round" />
      {#if hovered}
        <line
          x1={hovered.x}
          x2={hovered.x}
          y1={pad.top}
          y2={pad.top + innerH}
          stroke="var(--line-strong)"
          stroke-dasharray="3 4"
        />
        <circle cx={hovered.x} cy={hovered.y} r="4.5" fill={color} stroke="var(--panel)" stroke-width="2" />
      {/if}
    </svg>
    {#if hovered}
      <div
        class="chart-tooltip"
        style={`left: ${Math.min(74, Math.max(2, (hovered.x / width) * 100 - 7))}%; top: 6px`}
      >
        <div>{formatTime(hovered.point.ts_ms)}</div>
        <div>{metric === 'bps' ? formatRate(hovered.point.bps) : `${formatNumber(hovered.point.pps)} pps`}</div>
      </div>
    {/if}
    <details class="mt-8">
      <summary class="muted small" style="cursor: pointer">View chart data</summary>
      <div class="table-wrap mt-8">
        <table class="data">
          <thead>
            <tr><th>Time</th><th class="right">bps</th><th class="right">pps</th></tr>
          </thead>
          <tbody>
            {#each clean.slice(-12) as point (point.ts_ms)}
              <tr>
                <td class="mono">{formatTime(point.ts_ms)}</td>
                <td class="num">{formatRate(point.bps)}</td>
                <td class="num">{formatNumber(point.pps)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </details>
  {/if}
</div>
