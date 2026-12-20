<script lang="ts">
  import { Check } from '@lucide/svelte';
  import VerdictBadge from './VerdictBadge.svelte';
  import type { PolicyTrace, TraceStep } from '#lib/demo/profiles';

  let { trace }: { trace: PolicyTrace } = $props();

  function showSub(step: TraceStep): boolean {
    if (!step.sub) return false;
    if (step.kind === 'builtin') return true;
    if (step.kind === 'explicit' && step.status === 'info' && step.detail !== 'None configured') return true;
    return false;
  }
</script>

<ol class="policy-order" aria-label="Policy evaluation order">
  {#each trace.steps as step (step.id)}
    {#if step.winner}
      <li class="order-item winner">
        <div class="winner-box">
          <span class="winner-check" aria-hidden="true">
            <Check size={14} strokeWidth={2.4} />
          </span>
          <span class="winner-title" class:mono={step.kind !== 'default'}>{step.title}</span>
          <span class="winner-meta">Matched</span>
          {#if step.action}
            <VerdictBadge action={step.action} showIcon={false} />
          {/if}
        </div>
      </li>
    {:else}
      <li class="order-item" class:is-info={step.status === 'info'} class:is-rule={step.kind === 'explicit' && Boolean(step.ruleName)}>
        <span class="order-dot" aria-hidden="true"></span>
        <div class="order-body">
          <div class="order-row">
            <span class="order-title" class:mono={step.kind === 'explicit' && Boolean(step.ruleName)}>{step.title}</span>
            {#if step.action && step.kind === 'explicit'}
              <span class="order-action order-action--{step.action.toLowerCase()}">{step.action}</span>
            {/if}
            <span class="order-detail">{step.detail}</span>
          </div>
          {#if showSub(step)}
            <p class="order-sub">{step.sub}</p>
          {/if}
        </div>
      </li>
    {/if}
  {/each}
</ol>

<style>
  .policy-order {
    list-style: none;
    margin: 0;
    padding: 0;
  }

  .order-item:not(.winner) {
    position: relative;
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 14px 0;
  }

  .order-item:not(.winner)::before {
    content: '';
    position: absolute;
    left: 4.5px;
    top: 0;
    bottom: 0;
    width: 1px;
    background: var(--edge);
  }

  .order-item:not(.winner):first-child::before {
    top: 24px;
  }

  .order-item:not(.winner):last-child::before {
    display: none;
  }

  .order-dot {
    position: relative;
    z-index: 1;
    flex: none;
    width: 10px;
    height: 10px;
    margin-top: 5px;
    border-radius: 50%;
    border: 1.5px solid var(--edge);
    background: var(--panel);
  }

  .order-item.is-rule .order-dot {
    border-color: var(--secondary);
    width: 8px;
    height: 8px;
    margin-left: 1px;
  }

  .order-item.is-rule::before {
    left: 4.5px;
  }

  .order-body {
    flex: 1;
    min-width: 0;
  }

  .order-row {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
    min-height: 21px;
  }

  .order-title {
    color: var(--body);
    font-size: 14px;
    line-height: 1.43;
    overflow-wrap: anywhere;
  }

  .order-title.mono {
    font-family: var(--mono);
    font-size: 12.5px;
    font-weight: 500;
    color: var(--text);
  }

  .order-action {
    font-family: var(--mono);
    font-size: 10.5px;
    font-weight: 500;
    letter-spacing: 0.04em;
    padding: 1px 5px;
    border: 1px solid var(--border);
    border-radius: 4px;
    line-height: 1.35;
    white-space: nowrap;
  }

  .order-action--allow {
    color: var(--allow);
    border-color: var(--allow-line);
  }

  .order-action--monitor {
    color: var(--monitor);
    border-color: var(--monitor-line);
  }

  .order-action--log {
    color: var(--log);
    border-color: var(--log-line);
  }

  .order-action--drop {
    color: var(--drop);
    border-color: var(--drop-line);
  }

  .order-detail {
    margin-left: auto;
    color: var(--secondary);
    font-size: 13px;
    line-height: 1.45;
    white-space: nowrap;
    padding-left: 8px;
  }

  .order-sub {
    margin: 3px 0 0;
    color: var(--secondary);
    font-size: 12.5px;
    line-height: 1.5;
    max-width: 600px;
  }

  .order-item.winner {
    margin-top: 0;
  }

  .winner-box {
    display: flex;
    align-items: center;
    gap: 10px;
    min-height: 50px;
    padding: 10px 12px;
    border: 1px solid rgba(110, 168, 255, 0.52);
    border-radius: 8px;
    background: var(--selected);
    box-shadow: inset 0 0 0 1px rgba(110, 168, 255, 0.08);
  }

  .winner-check {
    flex: none;
    display: grid;
    place-items: center;
    width: 20px;
    height: 20px;
    border-radius: 50%;
    background: var(--accent);
    color: var(--accent-ink);
  }

  .winner-title {
    color: var(--accent-hover);
    font-size: 14.5px;
    font-weight: 600;
    line-height: 1.35;
    overflow-wrap: anywhere;
  }

  .winner-title.mono {
    font-family: var(--mono);
    font-size: 13px;
    font-weight: 500;
  }

  .winner-meta {
    margin-left: auto;
    color: var(--text);
    font-size: 13px;
    font-weight: 500;
    white-space: nowrap;
  }

  .winner-box :global(.verdict) {
    flex: none;
  }

  @media (max-width: 760px) {
    .winner-meta {
      display: none;
    }

    .winner-box :global(.verdict) {
      margin-left: auto;
    }

    .winner-box {
      min-height: 45px;
      padding: 8px 10px;
      gap: 8px;
    }

    .order-item:not(.winner) {
      padding: 12px 0;
    }

    .order-item:not(.winner):first-child::before {
      top: 22px;
    }

    .order-item.winner {
      margin-top: 12px;
    }

    .order-title {
      font-size: 14px;
    }

    .order-title {
      font-size: 13.5px;
    }

    .order-detail {
      font-size: 12.5px;
    }
  }

  @media (max-width: 360px) {
    .order-detail {
      margin-left: 0;
      width: 100%;
      padding-left: 0;
    }
  }
</style>
