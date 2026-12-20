<script lang="ts">
  import { onDestroy } from 'svelte';
  import { Check, Copy, Link } from '@lucide/svelte';
  import { copyText, selectText } from '#lib/utils/clipboard';
  import { announce } from '#lib/utils/announce';

  let {
    text,
    label = 'Copy',
    copiedLabel = 'Copied',
    ariaLabel = '',
    icon = 'copy',
    variant = 'default',
    className = '',
    oncopy
  }: {
    text: string;
    label?: string;
    copiedLabel?: string;
    ariaLabel?: string;
    icon?: 'copy' | 'link' | 'none';
    variant?: 'default' | 'subtle' | 'code';
    className?: string;
    oncopy?: () => void;
  } = $props();

  let copyState: 'idle' | 'copied' | 'failed' = $state('idle');
  let fallbackInput: HTMLTextAreaElement | undefined = $state();
  let timer: ReturnType<typeof setTimeout> | undefined;

  onDestroy(() => {
    if (timer) clearTimeout(timer);
  });

  async function handleCopy() {
    const ok = await copyText(text);
    if (ok) {
      copyState = 'copied';
      announce(`${copiedLabel}.`);
      oncopy?.();
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        copyState = 'idle';
      }, 2400);
    } else {
      copyState = 'failed';
      announce('Copy failed. Select the text and copy it manually.');
      queueMicrotask(() => {
        fallbackInput?.focus();
        selectText(fallbackInput ?? null);
      });
    }
  }
</script>

<span class="copy-wrap {className}">
  <button
    type="button"
    class="copy-trigger copy-trigger--{variant}"
    class:copy-trigger--copied={copyState === 'copied'}
    aria-label={ariaLabel || label}
    data-copied={copyState === 'copied' ? 'true' : 'false'}
    onclick={handleCopy}
  >
    {#if icon === 'link'}
      <Link size={14} strokeWidth={1.8} aria-hidden="true" />
    {:else if icon === 'copy'}
      <Copy size={14} strokeWidth={1.8} aria-hidden="true" />
    {/if}
    <span>{copyState === 'copied' ? copiedLabel : label}</span>
  </button>
  {#if copyState === 'failed'}
    <span class="copy-fallback" role="group" aria-label="Copy manually">
      <span>Copy failed — select the text and copy it manually:</span>
      <textarea
        bind:this={fallbackInput}
        readonly
        rows={Math.min(6, Math.max(1, text.split('\n').length))}
        aria-label="Text to copy manually"
        onclick={(event) => (event.currentTarget as HTMLTextAreaElement).select()}
      >{text}</textarea>
    </span>
  {/if}
</span>

<style>
  .copy-wrap {
    position: relative;
    display: inline-flex;
    flex-direction: column;
    align-items: flex-end;
    gap: 6px;
  }

  .copy-trigger {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    min-height: 30px;
    padding: 3px 9px;
    border: 1px solid var(--border);
    border-radius: 6px;
    background: var(--panel);
    color: var(--secondary);
    font-family: var(--sans);
    font-size: 12.5px;
    font-weight: 500;
    line-height: 1.2;
    white-space: nowrap;
    transition:
      background-color var(--motion-quick) var(--easing),
      border-color var(--motion-quick) var(--easing),
      color var(--motion-quick) var(--easing);
  }

  .copy-trigger:hover {
    background: var(--raised);
    border-color: var(--edge);
    color: var(--text);
  }

  .copy-trigger:active {
    transform: translateY(1px);
  }

  .copy-trigger--subtle {
    min-height: 36px;
    padding: 4px 6px;
    border-color: transparent;
    background: transparent;
    color: var(--accent);
    font-size: 13.5px;
  }

  .copy-trigger--subtle:hover {
    background: var(--accent-soft);
    border-color: transparent;
    color: var(--accent-hover);
  }

  .copy-trigger--code {
    min-height: 28px;
    padding: 2px 8px;
    background: var(--panel);
    font-size: 12px;
  }

  .copy-trigger--copied,
  .copy-trigger--copied:hover {
    color: var(--allow);
    border-color: var(--allow-line);
  }

  .copy-fallback {
    display: flex;
    flex-direction: column;
    gap: 5px;
    width: min(340px, 78vw);
    padding: 9px 10px;
    border: 1px solid var(--threshold-line);
    border-radius: 8px;
    background: var(--raised);
    box-shadow: var(--shadow-panel);
    color: var(--threshold);
    font-size: 12px;
    line-height: 1.45;
    text-align: left;
  }

  .copy-fallback textarea {
    width: 100%;
    min-height: 34px;
    padding: 6px 8px;
    border: 1px solid var(--edge);
    border-radius: 6px;
    background: var(--bg);
    color: var(--text);
    font-family: var(--mono);
    font-size: 12px;
    line-height: 1.5;
    resize: none;
    white-space: pre;
    overflow-x: auto;
  }
</style>
