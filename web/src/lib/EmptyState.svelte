<script lang="ts">
  import type { Snippet } from 'svelte';
  let {
    title,
    message,
    children,
  }: {
    title: string;
    message?: string;
    children?: Snippet;
  } = $props();
</script>

<div class="empty-state">
  <div class="empty-icon">
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round">
      <path d="M3 12h5l2-5 4 10 2-5h5" />
    </svg>
  </div>
  <h4>{title}</h4>
  {#if message}<p>{message}</p>{/if}
  {#if children}<div class="mt-8">{@render children()}</div>{/if}
</div>
