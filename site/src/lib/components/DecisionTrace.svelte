<script lang="ts">
  import { ArrowRight, Layers } from '@lucide/svelte';
  import ScoreScale from './ScoreScale.svelte';
  import VerdictBadge from './VerdictBadge.svelte';
  import { formatScore } from '#lib/demo/score';
  import type { HeroTraceView } from '#lib/demo/content';
  import { announce } from '#lib/utils/announce';

  let {
    traces,
    activeId = $bindable('socks5')
  }: {
    traces: HeroTraceView[];
    activeId?: 'socks5' | 'https';
  } = $props();

  let tabRefs: Record<string, HTMLButtonElement | undefined> = $state({});
  const active = $derived(traces.find((item) => item.id === activeId) ?? traces[0]);

  function select(id: 'socks5' | 'https', shouldAnnounce = true) {
    if (id === activeId) return;
    activeId = id;
    if (shouldAnnounce) {
      const trace = traces.find((item) => item.id === id);
      if (trace) {
        announce(
          `Sample switched to ${trace.tabLabel}. Evidence ${trace.evidence}, proxy confidence ${formatScore(trace.score)}, verdict ${trace.outcome}.`
        );
      }
    }
  }

  function onTabKeydown(event: KeyboardEvent) {
    const ids = traces.map((trace) => trace.id);
    const index = ids.indexOf(activeId);
    let nextIndex = index;
    if (event.key === 'ArrowRight' || event.key === 'ArrowDown') nextIndex = (index + 1) % ids.length;
    else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') nextIndex = (index - 1 + ids.length) % ids.length;
    else if (event.key === 'Home') nextIndex = 0;
    else if (event.key === 'End') nextIndex = ids.length - 1;
    else return;
    event.preventDefault();
    const nextId = ids[nextIndex];
    select(nextId);
    tabRefs[nextId]?.focus();
  }
</script>

<section class="decision-trace" aria-label="Decision Trace sample">
  <div class="trace-head">
    <div class="trace-title">
      <Layers size={18} strokeWidth={1.9} aria-hidden="true" />
      <h2>Decision Trace</h2>
    </div>
    <span class="sample-label"><span class="sample-dot" aria-hidden="true"></span>Sample data</span>
  </div>

  <div class="trace-tabs" role="tablist" aria-label="Sample flow">
    {#each traces as trace (trace.id)}
      <button
        type="button"
        role="tab"
        id={`hero-tab-${trace.id}`}
        class="trace-tab"
        class:active={activeId === trace.id}
        aria-selected={activeId === trace.id}
        aria-controls="hero-trace-panel"
        tabindex={activeId === trace.id ? 0 : -1}
        bind:this={tabRefs[trace.id]}
        onclick={() => select(trace.id)}
        onkeydown={onTabKeydown}
      >
        {trace.tabLabel}
      </button>
    {/each}
  </div>

  <div
    id="hero-trace-panel"
    class="trace-body"
    role="tabpanel"
    aria-labelledby={`hero-tab-${active.id}`}
    tabindex="0"
  >
    <dl class="trace-fields">
      <div class="trace-row">
        <dt>Evidence</dt>
        <dd>{active.evidence}</dd>
      </div>
      <div class="trace-row">
        <dt>{active.targetLabel}</dt>
        <dd>{active.targetValue}</dd>
      </div>
    </dl>

    <div class="confidence-head">
      <span class="confidence-label">Proxy confidence</span>
      <span class="confidence-value" aria-label={`Proxy confidence ${formatScore(active.score)}`}>
        {formatScore(active.score)}
      </span>
    </div>

    <ScoreScale
      score={active.score}
      threshold={active.threshold}
      thresholdLabel={`Default threshold ${formatScore(active.threshold)}`}
      thresholdLabelShort={`Threshold ${formatScore(active.threshold)}`}
      ariaContext={active.tabLabel}
    />

    <div class="trace-rule">
      <span class="rule-label-long">Matched rule</span>
      <span class="rule-label-short">Rule</span>
      <code>{active.decisionSource}</code>
    </div>
  </div>

  <div class="trace-foot">
    <div class="verdict-row">
      <div class="verdict-group">
        <VerdictBadge action={active.outcome} />
        {#if active.simulated}
          <span class="simulated">Simulated</span>
        {/if}
      </div>
      <a class="why-link" href={active.policyHref}>
        Why this verdict?
        <ArrowRight size={15} strokeWidth={1.9} aria-hidden="true" />
      </a>
    </div>
    <p class="trace-explanation">{active.explanation}</p>
  </div>
</section>

<style>
  .decision-trace {
    width: 100%;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: var(--radius-panel);
    box-shadow: var(--shadow-panel);
    overflow: hidden;
  }

  .trace-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 21px 24px 20px;
    border-bottom: 1px solid var(--border);
  }

  .trace-title {
    display: flex;
    align-items: center;
    gap: 9px;
    color: var(--accent);
  }

  .trace-title h2 {
    color: var(--text);
    font-size: 18px;
    font-weight: 600;
    letter-spacing: -0.012em;
    line-height: 1.2;
  }

  .sample-label {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-family: var(--mono);
    font-size: 12px;
    color: var(--secondary);
    white-space: nowrap;
  }

  .sample-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--threshold);
    box-shadow: 0 0 0 2px rgba(240, 185, 91, 0.14);
  }

  .trace-tabs {
    display: flex;
    align-items: center;
    gap: 28px;
    padding: 0 24px;
    border-bottom: 1px solid var(--border);
  }

  .trace-tab {
    position: relative;
    min-height: 50px;
    padding: 16px 0 11px;
    border: 0;
    background: transparent;
    color: var(--secondary);
    font-family: var(--sans);
    font-size: 14.5px;
    font-weight: 500;
    line-height: 1.2;
    transition: color var(--motion-quick) var(--easing);
  }

  .trace-tab:hover {
    color: var(--text);
  }

  .trace-tab.active {
    color: var(--accent);
  }

  .trace-tab.active::after {
    content: '';
    position: absolute;
    left: 0;
    right: 0;
    bottom: -1px;
    height: 2px;
    border-radius: 2px 2px 0 0;
    background: var(--accent);
  }

  .trace-tab:focus-visible {
    outline-offset: -2px;
    border-radius: 5px;
  }

  .trace-body {
    padding: 14px 24px 22px;
  }

  .trace-body:focus-visible {
    outline-offset: -4px;
  }

  .trace-fields {
    margin: 0;
    display: flex;
    flex-direction: column;
    gap: 9px;
  }

  .trace-row {
    display: grid;
    grid-template-columns: minmax(104px, 1fr) minmax(0, auto);
    align-items: baseline;
    gap: 14px;
  }

  .trace-row dt {
    color: var(--secondary);
    font-size: 14px;
    line-height: 1.45;
  }

  .trace-row dd {
    margin: 0;
    color: var(--text);
    font-family: var(--mono);
    font-size: 13.5px;
    font-weight: 500;
    line-height: 1.45;
    text-align: right;
    overflow-wrap: anywhere;
    font-variant-numeric: tabular-nums;
  }

  .confidence-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 14px;
    margin-top: 20px;
    margin-bottom: 4px;
  }

  .confidence-label {
    color: var(--text);
    font-size: 17px;
    font-weight: 600;
    letter-spacing: -0.01em;
  }

  .confidence-value {
    color: var(--accent);
    font-family: var(--mono);
    font-size: 30px;
    font-weight: 600;
    line-height: 1;
    letter-spacing: -0.03em;
    font-variant-numeric: tabular-nums;
  }

  .trace-rule {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 14px;
    margin-top: 19px;
    padding-top: 0;
    border-top: 0;
    color: var(--secondary);
    font-size: 14px;
  }

  .trace-rule code {
    color: var(--text);
    font-family: var(--mono);
    font-size: 13.5px;
    font-weight: 500;
    text-align: right;
    overflow-wrap: anywhere;
  }

  .rule-label-short {
    display: none;
  }

  .trace-foot {
    padding: 20px 24px 32px;
    border-top: 1px solid var(--border);
    background: #101a29;
  }

  .verdict-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }

  .verdict-group {
    display: inline-flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
  }

  .simulated {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--threshold);
    font-size: 13.5px;
    font-weight: 500;
    line-height: 1.2;
  }

  .why-link {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--accent);
    font-size: 14px;
    font-weight: 500;
    line-height: 1.3;
    text-decoration: none;
    border-radius: 4px;
  }

  .why-link :global(svg) {
    transition: transform var(--motion-quick) var(--easing);
  }

  .why-link:hover {
    color: var(--accent-hover);
    text-decoration: underline;
    text-underline-offset: 3px;
  }

  .why-link:hover :global(svg) {
    transform: translateX(2px);
  }

  .trace-explanation {
    margin-top: 22px;
    color: var(--secondary);
    font-size: 13.5px;
    line-height: 1.55;
  }

  @media (max-width: 760px) {
    .trace-head {
      padding: 21px 16px 20px;
    }

    .trace-tabs {
      gap: 24px;
      padding: 0 16px;
    }

    .trace-tab {
      min-height: 50px;
      padding: 16px 0 12px;
      font-size: 14px;
    }

    .trace-body {
      padding: 16px 16px 18px;
    }

    .trace-fields {
      gap: 11px;
    }

    .trace-row {
      grid-template-columns: minmax(0, 1fr) minmax(0, auto);
      gap: 10px;
    }

    .trace-row dt {
      font-size: 13.5px;
    }

    .trace-row dd {
      font-size: 12.5px;
    }

    .confidence-head {
      margin-top: 18px;
      margin-bottom: 11px;
    }

    .confidence-label {
      font-size: 15px;
    }

    .confidence-value {
      font-size: 28px;
    }

    .trace-rule {
      margin-top: 15px;
      padding-top: 0;
      font-size: 13.5px;
    }

    .trace-rule code {
      font-size: 12.5px;
    }

    .rule-label-long {
      display: none;
    }

    .rule-label-short {
      display: inline;
    }

    .trace-foot {
      padding: 20px 16px 22px;
    }

    .trace-explanation {
      margin-top: 14px;
      font-size: 13px;
      line-height: 1.5;
    }
  }

  @media (max-width: 360px) {
    .trace-row {
      grid-template-columns: minmax(0, 1fr);
      gap: 2px;
    }

    .trace-row dd {
      text-align: left;
    }

    .trace-rule {
      flex-direction: column;
      gap: 4px;
    }

    .trace-rule code {
      text-align: left;
    }
  }
</style>
