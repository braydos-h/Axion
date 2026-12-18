<script lang="ts">
  import type { Snippet } from 'svelte';
  import { onDestroy, onMount } from 'svelte';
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
  let previousFocus: HTMLElement | null = null;

  function focusableElements(): HTMLElement[] {
    if (!dialog) return [];
    return Array.from(
      dialog.querySelectorAll<HTMLElement>(
        'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
      ),
    ).filter((element) => element.offsetParent !== null);
  }

  onMount(() => {
    previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    dialog?.focus();
  });

  onDestroy(() => {
    if (previousFocus?.isConnected) previousFocus.focus();
  });

  function handleKey(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.preventDefault();
      onclose();
      return;
    }
    if (event.key !== 'Tab') return;
    const items = focusableElements();
    if (items.length === 0) {
      event.preventDefault();
      dialog?.focus();
      return;
    }
    const first = items[0];
    const last = items[items.length - 1];
    if (event.shiftKey && (document.activeElement === first || document.activeElement === dialog)) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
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
