<script lang="ts">
  import type { Snippet } from 'svelte';
  import { onDestroy, onMount } from 'svelte';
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
  let previousFocus: HTMLElement | null = null;

  function focusableElements(): HTMLElement[] {
    if (!panel) return [];
    return Array.from(
      panel.querySelectorAll<HTMLElement>(
        'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
      ),
    ).filter((element) => element.offsetParent !== null);
  }

  onMount(() => {
    previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    panel?.focus();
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
      panel?.focus();
      return;
    }
    const first = items[0];
    const last = items[items.length - 1];
    if (event.shiftKey && (document.activeElement === first || document.activeElement === panel)) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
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
    <button class="btn ghost icon no-print" type="button" aria-label="Close panel" onclick={onclose}>
      <X size={16} />
    </button>
  </div>
  <div class="drawer-body">
    {@render children()}
  </div>
</div>
