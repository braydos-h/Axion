<script lang="ts">
  import { toasts } from './toasts.svelte';
  import { X } from '@lucide/svelte';
</script>

<div class="toasts" aria-live="polite" aria-atomic="false">
  {#each toasts.items as toast (toast.id)}
    <div class="toast {toast.kind}" role="status">
      <span class="grow">{toast.message}</span>
      <button type="button" aria-label="Dismiss notification" onclick={() => toasts.dismiss(toast.id)}>
        <X size={14} />
      </button>
    </div>
  {/each}
</div>
