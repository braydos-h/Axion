<script lang="ts">
  import { assetUrl } from '#lib/config/site';

  let {
    variant = 'trace',
    size = 32,
    wordmark = true
  }: {
    variant?: 'trace' | 'square';
    size?: number;
    wordmark?: boolean;
  } = $props();
</script>

{#if variant === 'square'}
  <img class="logo-square" src={assetUrl('favicon.svg')} width={size} height={size} alt="" />
{:else}
  <span class="logo-trace" style:--logo-height={`${size}px`}>
    <svg viewBox="10 13 44 34" width={size} height={size} aria-hidden="true" focusable="false">
      <path
        d="M14 42 L29 18 L39 34 L50 20"
        fill="none"
        stroke="currentColor"
        stroke-width="5"
        stroke-linecap="round"
        stroke-linejoin="round"
      />
      <circle cx="39" cy="34" r="5" fill="#f0b95b" />
    </svg>
    {#if wordmark}<span class="wordmark">Axion</span>{/if}
  </span>
{/if}

<style>
  .logo-trace {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    color: var(--accent);
    line-height: 1;
  }

  .logo-trace svg {
    flex: none;
    width: calc(var(--logo-height) * 1.28);
    height: var(--logo-height);
    overflow: visible;
  }

  .wordmark {
    color: var(--text);
    font-family: var(--sans);
    font-size: 26px;
    font-weight: 600;
    letter-spacing: -0.02em;
    line-height: 1;
  }

  .logo-square {
    display: block;
    border-radius: 22%;
  }

  @media (max-width: 360px) {
    .wordmark {
      font-size: 20px;
    }
  }
</style>
