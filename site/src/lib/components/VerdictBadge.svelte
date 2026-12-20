<script lang="ts">
  import { Ban, Check, Info } from '@lucide/svelte';
  import type { Action } from '#lib/demo/types';

  let { action, small = false, showIcon = true }: { action: Action; small?: boolean; showIcon?: boolean } = $props();
  const tone = $derived(action.toLowerCase());
</script>

<span class="verdict verdict--{tone}" class:verdict--small={small}>
  {#if showIcon}
    {#if action === 'DROP'}
      <Ban size={small ? 12 : 13} strokeWidth={2} aria-hidden="true" />
    {:else if action === 'ALLOW'}
      <Check size={small ? 12 : 13} strokeWidth={2.2} aria-hidden="true" />
    {:else}
      <Info size={small ? 12 : 13} strokeWidth={2} aria-hidden="true" />
    {/if}
  {/if}
  <span>{action}</span>
</span>

<style>
  .verdict--small {
    min-height: 22px;
    padding: 1px 6px;
    font-size: 10.5px;
  }
</style>
