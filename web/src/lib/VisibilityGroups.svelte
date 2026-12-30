<script lang="ts">
  import { formatBytes } from './format';
  let { title, rows, onselect, note = '' }: {
    title: string;
    rows: { label: string; flows: number; bytes: number }[];
    onselect: (label: string) => void;
    note?: string;
  } = $props();
  const max = $derived(Math.max(1, ...rows.map(row => row.flows)));
</script>
<section class="panel">
  <div class="panel-head"><div><h3>{title}</h3><div class="sub">Select a category to inspect matching flows</div></div></div>
  <div class="panel-body">
    {#if rows.length === 0}<p class="muted small">No observations in this sample.</p>{:else}
      {#each rows.slice(0, 30) as row (row.label)}
        <div class="visibility-row">
          <button type="button" class="btn small" onclick={() => onselect(row.label)}>{row.label.replaceAll('_', ' ')}</button>
          <div class="visibility-track" aria-hidden="true"><div class="visibility-fill" style={`width: ${100 * row.flows / max}%`}></div></div>
          <span class="small mono">{row.flows} · {formatBytes(row.bytes)}</span>
        </div>
      {/each}
      {#if rows.length > 30}<p class="muted small">Showing the 30 largest groups.</p>{/if}
    {/if}
    {#if note}<p class="muted small">{note}</p>{/if}
  </div>
</section>
<style>
  .visibility-row { display:grid; grid-template-columns: minmax(120px, 1fr) minmax(80px, 2fr) auto; align-items:center; gap:8px; margin: 7px 0; }
  .visibility-row button { justify-content:flex-start; text-align:left; overflow-wrap:anywhere; }
  .visibility-track { height:8px; background:var(--line); border-radius:5px; overflow:hidden; }
  .visibility-fill { height:100%; background:var(--accent); }
  @media (max-width:600px) { .visibility-row { grid-template-columns: 1fr auto; } .visibility-track { display:none; } }
</style>
