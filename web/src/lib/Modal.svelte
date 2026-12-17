<script lang="ts">
  import type { Snippet } from 'svelte';
  import { onMount } from 'svelte';
  import { X } from '@lucide/svelte';

  let {
    title,
    onclose,
    width = 'normal',
    children,
    footer,
  }: {
    title: string;
    onclose: () => void;
    width?: 'normal' | 'wide';
    children: Snippet;
    footer?: Snippet;
  } = $props();

  let dialog: HTMLDivElement | undefined = $state();

  onMount(() => {
    dialog?.focus();
  });

  function handleKey(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.preventDefault();
      onclose();
    }
  }
</script>

<svelte:window onkeydown={handleKey} />

<div
  class="overlay"
  role="presentation"
  onclick={(event) => {
    if (event.target === event.currentTarget) onclose();
  }}
>
  <div
    class="modal {width === 'wide' ? 'wide' : ''}"
    role="dialog"
    aria-modal="true"
    aria-label={title}
    tabindex="-1"
    bind:this={dialog}
  >
    <div class="modal-head">
      <h3>{title}</h3>
      <button class="btn ghost icon" type="button" aria-label="Close dialog" onclick={onclose}>
        <X size={16} />
      </button>
    </div>
    <div class="modal-body">
      {@render children()}
    </div>
    {#if footer}
      <div class="modal-foot">
        {@render footer()}
      </div>
    {/if}
  </div>
</div>
