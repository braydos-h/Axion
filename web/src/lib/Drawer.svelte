<script lang="ts">
  import type { Snippet } from 'svelte';
  import { onMount } from 'svelte';
  import { X } from '@lucide/svelte';

  let {
    title,
    subtitle,
    onclose,
    width = 'normal',
    children,
  }: {
    title: string;
    subtitle?: string;
    onclose: () => void;
    width?: 'normal' | 'wide';
    children: Snippet;
  } = $props();

  let panel: HTMLElement | undefined = $state();

  onMount(() => {
    panel?.focus();
  });

  function handleKey(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.preventDefault();
      onclose();
    }
  }
</script>

<svelte:window onkeydown={handleKey} />

<div class="drawer-overlay" role="presentation" onclick={onclose}></div>
<div
  class="drawer {width === 'wide' ? 'wide' : ''}"
  role="dialog"
  aria-modal="true"
  aria-label={title}
  tabindex="-1"
  bind:this={panel}
>
  <div class="drawer-head">
    <div class="truncate">
      <h3 style="font-size: 15px; font-weight: 600">{title}</h3>
      {#if subtitle}<div class="muted small">{subtitle}</div>{/if}
    </div>
    <button class="btn ghost icon" type="button" aria-label="Close panel" onclick={onclose}>
      <X size={16} />
    </button>
  </div>
  <div class="drawer-body">
    {@render children()}
  </div>
</div>
