<script lang="ts">
  import type { TraceStep } from './types';
  import { directionLabel, stageLabel } from './findings';
  import { percent, titleCase } from './format';

  let { steps = [] }: { steps?: TraceStep[] } = $props();
</script>

{#if steps.length === 0}
  <div class="notice info small"><span>No rule steps were recorded for this decision.</span></div>
{:else}
  <div class="trace-steps">
    {#each steps as step, index (step.rule + index)}
      <div class="trace-step {step.matched ? 'matched' : 'skipped'}">
        <span class="step-index">{index + 1}</span>
        <div class="step-body">
          <div class="row wrap" style="gap: 6px">
            <span class="step-rule">{step.rule}</span>
            <span class="badge plain">{step.source}</span>
            {#if step.source === 'rule'}<span class="faint small mono">priority {step.priority}</span>{/if}
            {#if step.matched}<span class="badge accent">matched</span>{:else}<span class="badge plain">did not match</span>{/if}
          </div>
          <div class="step-reason">
            {step.matched ? '' : 'Why this claim failed: '}{step.reason}
          </div>
          {#if step.finding_protocol}
            <div class="step-finding">
              <span class="pill">{step.finding_protocol}</span>
              {#if step.finding_confidence !== null && step.finding_confidence !== undefined}
                <span class="mono small">finding confidence {percent(step.finding_confidence, 1)} ({Number(step.finding_confidence).toFixed(2)})</span>
              {/if}
              {#if step.finding_stage}
                <span class="pill">stage: {stageLabel(step.finding_stage)}</span>
              {/if}
              {#if step.finding_direction}
                <span class="pill">{directionLabel(step.finding_direction)}</span>
              {/if}
            </div>
            {#if (step.evidence ?? []).length > 0}
              <ul class="step-evidence small">
                {#each step.evidence ?? [] as line}
                  <li>› {line}</li>
                {/each}
              </ul>
            {/if}
            {#if step.limitation}
              <div class="small muted step-limit"><strong>Limitation:</strong> {step.limitation}</div>
            {/if}
          {/if}
        </div>
        <span class="pill {step.action} {step.source === 'builtin' ? 'heuristic' : ''}">{titleCase(step.action)}{step.matched ? ' · matched' : ''}</span>
      </div>
    {/each}
  </div>
{/if}

<style>
  .trace-steps {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .step-body {
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .step-finding {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 5px;
    margin-top: 2px;
  }
  .step-evidence {
    list-style: none;
    margin: 2px 0 0;
    padding: 0;
    color: var(--text-2);
  }
  .step-evidence li {
    overflow-wrap: anywhere;
  }
  .step-limit {
    margin-top: 2px;
  }
</style>
