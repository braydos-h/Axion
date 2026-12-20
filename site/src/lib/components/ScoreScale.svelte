<script lang="ts">
  import { formatScore, percentPosition } from '#lib/demo/score';

  let {
    score,
    threshold,
    thresholdLabel = `Default threshold ${formatScore(threshold)}`,
    thresholdLabelShort = `Threshold ${formatScore(threshold)}`,
    ariaContext = ''
  }: {
    score: number;
    threshold: number;
    thresholdLabel?: string;
    thresholdLabelShort?: string;
    ariaContext?: string;
  } = $props();

  const ticks = Array.from({ length: 21 }, (_, index) => index * 5);
  const scorePos = $derived(percentPosition(score));
  const thresholdPos = $derived(percentPosition(threshold));
  const label = $derived(
    `${ariaContext ? `${ariaContext}: ` : ''}Proxy confidence ${formatScore(score)} on a linear scale from 0.00 to 1.00. Auto-block threshold ${formatScore(threshold)}.`
  );
</script>

<div class="score-scale" style:--score-pos={scorePos} style:--threshold-pos={thresholdPos} role="img" aria-label={label}>
  <div class="scale-rail" aria-hidden="true">
    <div class="scale-base"></div>
    <div class="scale-fill"></div>
    {#each ticks as tick (tick)}
      <span class="scale-tick" style:left={`${tick}%`}></span>
    {/each}
    <div class="scale-threshold"></div>
    <div class="scale-point"></div>
  </div>
  <div class="scale-labels" aria-hidden="true">
    <span class="label-min">0.00</span>
    <span class="label-threshold">
      <span class="label-long">{thresholdLabel}</span>
      <span class="label-short">{thresholdLabelShort}</span>
    </span>
    <span class="label-max">1.00</span>
  </div>
</div>

<style>
  .score-scale {
    width: 100%;
  }

  .scale-rail {
    position: relative;
    height: 21px;
  }

  .scale-base {
    position: absolute;
    left: 0;
    right: 0;
    top: 9px;
    height: 4px;
    border-radius: 99px;
    background: var(--edge);
  }

  .scale-fill {
    position: absolute;
    left: 0;
    top: 9px;
    height: 4px;
    width: var(--score-pos);
    border-radius: 99px;
    background: var(--accent);
    transition: width var(--motion-change) var(--easing);
  }

  .scale-tick {
    position: absolute;
    top: 16px;
    width: 1px;
    height: 5px;
    background: var(--edge);
    transform: translateX(-0.5px);
  }

  .scale-threshold {
    position: absolute;
    left: var(--threshold-pos);
    top: 0;
    width: 2px;
    height: 19px;
    border-radius: 1px;
    background: var(--threshold);
    transform: translateX(-50%);
    transition: left var(--motion-change) var(--easing);
  }

  .scale-point {
    position: absolute;
    left: var(--score-pos);
    top: 11px;
    width: 11px;
    height: 11px;
    border-radius: 50%;
    background: #ffffff;
    border: 2px solid var(--accent);
    box-shadow: 0 0 0 2px var(--panel);
    transform: translate(-50%, -50%);
    transition: left var(--motion-change) var(--easing);
  }

  .scale-labels {
    position: relative;
    height: 19px;
    margin-top: 16px;
    font-family: var(--mono);
    font-size: 11.5px;
    line-height: 1.3;
    font-variant-numeric: tabular-nums;
    color: var(--secondary);
  }

  .label-min,
  .label-max {
    position: absolute;
    top: 0;
    white-space: nowrap;
  }

  .label-min {
    left: 0;
  }

  .label-max {
    right: 0;
  }

  .label-threshold {
    position: absolute;
    top: 0;
    left: var(--threshold-pos);
    transform: translateX(calc(-100% - 16px));
    white-space: nowrap;
    color: var(--threshold);
    font-weight: 500;
    transition: left var(--motion-change) var(--easing);
  }

  .label-short {
    display: none;
  }

  @media (max-width: 760px) {
    .label-long {
      display: none;
    }

    .label-short {
      display: inline;
    }

    .label-threshold {
      transform: translateX(calc(-100% - 24px));
    }
  }
</style>
