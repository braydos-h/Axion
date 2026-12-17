<script lang="ts">
  let {
    items = [],
    empty = 'No classified traffic yet.',
    valueFormatter = (value: number) => value.toLocaleString(),
  }: {
    items: { label: string; value: number; sub?: string; color?: string }[];
    empty?: string;
    valueFormatter?: (value: number) => string;
  } = $props();

  const max = $derived(Math.max(1, ...items.map((item) => item.value)));
  const colors = ['var(--chart-1)', 'var(--chart-2)', 'var(--chart-3)', 'var(--chart-4)', 'var(--chart-5)', 'var(--chart-6)', 'var(--chart-7)'];
</script>

{#if items.length === 0}
  <p class="muted small">{empty}</p>
{:else}
  <div class="bars">
    {#each items.slice(0, 8) as item, index (item.label)}
      <div class="bar-row">
        <div class="truncate" title={item.label}>{item.label}</div>
        <div class="bar-track">
          <div
            class="bar-fill"
            style={`width: ${Math.max(2, (item.value / max) * 100)}%; background: ${item.color ?? colors[index % colors.length]}`}
          ></div>
        </div>
        <div class="bar-value mono right">
          {valueFormatter(item.value)}
          {#if item.sub}<span class="faint" title={item.sub}> ·</span>{/if}
        </div>
      </div>
    {/each}
  </div>
{/if}
