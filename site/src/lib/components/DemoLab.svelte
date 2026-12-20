<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { goto } from '$app/navigation';
  import {
    ArrowLeft,
    ArrowRight,
    ArrowUpRight,
    Check,
    ChevronDown,
    ChevronRight,
    Funnel,
    Info,
    RotateCcw,
    ShieldCheck,
    Terminal
  } from '@lucide/svelte';
  import CopyButton from './CopyButton.svelte';
  import DemoPolicyOrder from './DemoPolicyOrder.svelte';
  import HttpComparison from './HttpComparison.svelte';
  import ScoreScale from './ScoreScale.svelte';
  import VerdictBadge from './VerdictBadge.svelte';
  import { href, publicDemoUrl } from '#lib/config/site';
  import { PROFILES } from '#lib/demo/profiles';
  import {
    SCENARIOS,
    filterActionOptions,
    filterProtocolOptions,
    getScenario,
    nextScenario
  } from '#lib/demo/scenarios';
  import { formatFrameBytes, formatThreshold } from '#lib/demo/score';
  import type { CompareProfile, ScenarioId, StepId } from '#lib/demo/types';
  import { STEP_LABELS, STEP_ORDER, nextStep, previousStep, stepIndex } from '#lib/demo/types';
  import {
    canonicalSearch,
    clearFilters as clearFilterState,
    compareTargetFor,
    filteredFlows,
    reconcileState,
    restartScenario,
    selectFlow,
    selectScenario,
    selectStep,
    selectedFlow,
    serializeDemoState,
    setCompare as setCompareState,
    setCompareProfile as setCompareProfileState,
    setFilters as setFilterState,
    stateFromSearch,
    type DemoState
  } from '#lib/demo/url-state';
  import {
    effectContent,
    evidenceContent,
    policyDescription,
    policyHeading,
    policySummaryFields,
    stepAnnouncement,
    trafficObservations
  } from '#lib/demo/content';
  import { announce } from '#lib/utils/announce';

  let demoState = $state<DemoState>(stateFromSearch(''));
  let ready = $state(false);
  let stepTabEls = $state<Record<string, HTMLButtonElement | undefined>>({});

  const shareUrl = $derived(
    ready && typeof window !== 'undefined'
      ? `${window.location.origin}${window.location.pathname}${canonicalSearch(demoState)}`
      : href('/demo/')
  );

  const scenario = $derived(getScenario(demoState.scenarioId) ?? SCENARIOS[0]);
  const visible = $derived(filteredFlows(scenario, demoState.filters));
  const flow = $derived(selectedFlow(demoState));
  const step = $derived(demoState.step);
  const profile = $derived(PROFILES[scenario.profileId]);
  const filtersActive = $derived(Boolean(demoState.filters.protocol || demoState.filters.action));
  const protocolOptions = $derived(filterProtocolOptions(scenario));
  const actionOptions = $derived(filterActionOptions(scenario));
  const compareTarget = $derived(compareTargetFor(demoState));
  const nextInOrder = $derived(nextScenario(scenario.id));
  const effect = $derived(flow ? effectContent(flow, scenario, flow.trace) : null);
  const evidence = $derived(flow ? evidenceContent(flow, scenario) : null);
  const summaryFields = $derived(flow ? policySummaryFields(flow, flow.trace, profile.autoBlockThreshold) : []);
  const isCompareMode = $derived(Boolean(demoState.compare && scenario.supportsCompareHttp && flow?.id === 'http'));
  const nextStepId = $derived(nextStep(step));
  const prevStepId = $derived(previousStep(step));
  const nextStepLabel = $derived(nextStepId ? STEP_LABELS[nextStepId] : '');
  const flowSummaryText = $derived(
    flow
      ? `${scenario.title}. Selected flow ${flow.shortLabel}: ${flow.label}, outcome ${flow.action}${flow.action === 'DROP' ? ' (simulated)' : ''}.`
      : `${scenario.title}. No flows match the active filters.`
  );

  function setUrl(next: DemoState, replace = false): void {
    if (typeof window === 'undefined') return;
    const url = `${window.location.pathname}${canonicalSearch(next)}`;
    const current = `${window.location.pathname}${window.location.search}`;
    if (url === current) return;
    goto(url, { shallow: true, replace, reset: false }).catch(() => {
      // Fall back to the History API if shallow routing is unavailable.
      try {
        if (replace) window.history.replaceState(window.history.state, '', url);
        else window.history.pushState({ demo: true }, '', url);
      } catch {
        // ignore
      }
    });
  }

  function commit(nextState: DemoState, message?: string, options: { replace?: boolean } = {}): void {
    const normalized = reconcileState(nextState);
    if (serializeDemoState(normalized) === serializeDemoState(demoState)) return;
    demoState = normalized;
    setUrl(normalized, Boolean(options.replace));
    if (message) announce(message);
  }

  function stateChangeMessage(nextState: DemoState, prefix = ''): string {
    const nextScenarioObj = getScenario(nextState.scenarioId) ?? SCENARIOS[0];
    const nextFlow = selectedFlow(nextState);
    const base = stepAnnouncement(nextScenarioObj, nextFlow, nextState.step);
    return prefix ? `${prefix} ${base}` : base;
  }

  onMount(() => {
    const parsed = stateFromSearch(window.location.search);
    demoState = parsed;
    ready = true;
    if (window.location.search) {
      const canonical = canonicalSearch(parsed);
      if (window.location.search !== canonical) {
        setUrl(parsed, true);
      }
    }
    const onPopState = () => {
      const nextState = stateFromSearch(window.location.search);
      demoState = nextState;
      if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
        // keep scroll position untouched
      }
      const nextFlow = selectedFlow(nextState);
      if (nextFlow) {
        const nextScenarioObj = getScenario(nextState.scenarioId) ?? SCENARIOS[0];
        announce(stepAnnouncement(nextScenarioObj, nextFlow, nextState.step));
      } else {
        announce('No flows match the active filters.');
      }
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  });

  async function focusStepTab(target: StepId): Promise<void> {
    await tick();
    stepTabEls[target]?.focus();
  }

  async function goToStep(target: StepId, focusTab = false): Promise<void> {
    if (target === demoState.step) {
      if (focusTab) stepTabEls[target]?.focus();
      return;
    }
    const nextState = selectStep(demoState, target);
    demoState = nextState;
    setUrl(nextState);
    const nextFlow = selectedFlow(nextState);
    announce(stepAnnouncement(scenario, nextFlow, target));
    if (focusTab) await focusStepTab(target);
  }

  function onStepKeydown(event: KeyboardEvent, current: StepId): void {
    const index = STEP_ORDER.indexOf(current);
    let targetIndex = index;
    if (event.key === 'ArrowRight' || event.key === 'ArrowDown') targetIndex = (index + 1) % STEP_ORDER.length;
    else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') targetIndex = (index - 1 + STEP_ORDER.length) % STEP_ORDER.length;
    else if (event.key === 'Home') targetIndex = 0;
    else if (event.key === 'End') targetIndex = STEP_ORDER.length - 1;
    else return;
    event.preventDefault();
    const target = STEP_ORDER[targetIndex];
    void goToStep(target, true);
  }

  function chooseScenario(id: ScenarioId): void {
    if (id === demoState.scenarioId) return;
    const candidate = selectScenario(demoState, id);
    const nextScenarioObj = getScenario(candidate.scenarioId) ?? SCENARIOS[0];
    const nextFlow = selectedFlow(candidate);
    demoState = candidate;
    setUrl(candidate);
    announce(stepAnnouncement(nextScenarioObj, nextFlow, candidate.step));
  }

  function chooseFlow(flowId: string): void {
    if (flowId === demoState.flowId) return;
    const candidate = selectFlow(demoState, flowId);
    const nextFlow = selectedFlow(candidate);
    if (!nextFlow) return;
    demoState = candidate;
    setUrl(candidate);
    announce(
      `Flow ${nextFlow.shortLabel} selected. ${nextFlow.label}. Outcome ${nextFlow.action}${nextFlow.action === 'DROP' ? ' (simulated)' : ''}. ${STEP_LABELS[candidate.step]} step updated.`
    );
  }

  function updateFilter(field: 'protocol' | 'action', value: string): void {
    const candidate = setFilterState(demoState, { [field]: value });
    demoState = candidate;
    setUrl(candidate);
    const matching = filteredFlows(scenario, candidate.filters);
    const nextFlow = selectedFlow(candidate);
    if (matching.length === 0) {
      announce(`No flows match the active filters. Showing 0 of ${scenario.flows.length} flows.`);
    } else {
      announce(
        `Showing ${matching.length} of ${scenario.flows.length} flows.${nextFlow ? ` Selected ${nextFlow.shortLabel}, outcome ${nextFlow.action}${nextFlow.action === 'DROP' ? ' (simulated)' : ''}.` : ''}`
      );
    }
  }

  function handleClearFilters(): void {
    const candidate = clearFilterState(demoState);
    demoState = candidate;
    setUrl(candidate);
    announce(`Filters cleared. Showing ${scenario.flows.length} of ${scenario.flows.length} flows.`);
  }

  async function handleRestart(): Promise<void> {
    const candidate = restartScenario(demoState);
    demoState = candidate;
    setUrl(candidate);
    announce(`Restarted ${scenario.title} at the Traffic step.`);
    await focusStepTab('traffic');
  }

  function handleCompareWith(): void {
    const target = compareTarget.scenarioId;
    const candidate = selectScenario(demoState, target);
    const targetScenario = getScenario(candidate.scenarioId) ?? SCENARIOS[0];
    const targetFlow = selectedFlow(candidate);
    demoState = candidate;
    setUrl(candidate);
    announce(stepAnnouncement(targetScenario, targetFlow, candidate.step));
  }

  async function handleNextScenario(): Promise<void> {
    const target = nextInOrder;
    let candidate = selectScenario(demoState, target.id);
    candidate = selectStep(candidate, 'traffic');
    demoState = candidate;
    setUrl(candidate);
    announce(`Switched to ${target.title}. ${stepAnnouncement(target, selectedFlow(candidate), 'traffic')}`);
    await focusStepTab('traffic');
  }

  function handleCompareToggle(on: boolean): void {
    const candidate = setCompareState(demoState, on);
    if (serializeDemoState(candidate) === serializeDemoState(demoState)) return;
    demoState = candidate;
    setUrl(candidate);
    if (on) {
      announce('Comparison opened at the Policy step. The HTTP request stays the same; only policy-dependent fields change.');
    } else {
      const currentFlow = selectedFlow(candidate);
      announce(`Returned to the single-policy trace. ${currentFlow ? policyHeading(currentFlow.trace) : ''}`);
    }
  }

  function handleCompareProfile(nextProfile: CompareProfile): void {
    const candidate = setCompareProfileState(demoState, nextProfile);
    if (serializeDemoState(candidate) === serializeDemoState(demoState)) return;
    demoState = candidate;
    setUrl(candidate);
  }

  function onMobileScenarioChange(event: Event): void {
    const value = (event.currentTarget as HTMLSelectElement).value as ScenarioId;
    chooseScenario(value);
  }
</script>

<div class="demo-page">
  <div class="container">
    <div class="demo-header">
      <h1 class="demo-title">Demo Lab</h1>
      <p class="demo-sub">Follow a sample flow through the rules that decide its verdict.</p>
      <div class="demo-header-actions">
        {#if publicDemoUrl}
          <a class="btn btn-secondary btn-live" href={publicDemoUrl} target="_blank" rel="noopener noreferrer">
            Open live Demo Lab
            <ArrowUpRight size={16} strokeWidth={1.8} aria-hidden="true" />
          </a>
        {/if}
        <a class="btn btn-secondary run-local" href={href('/download/#run-locally')}>
          <Terminal size={17} strokeWidth={1.8} aria-hidden="true" />
          Run locally
        </a>
      </div>
    </div>

    <div class="demo-layout">
      <aside class="scenario-rail" aria-label="Scenarios">
        <div class="rail-head">
          <span class="rail-label">Scenarios</span>
          <span class="rail-count mono">{String(SCENARIOS.length).padStart(2, '0')}</span>
        </div>
        <ul class="rail-list">
          {#each SCENARIOS as item (item.id)}
            <li>
              <button
                type="button"
                class="rail-item"
                class:selected={demoState.scenarioId === item.id}
                aria-current={demoState.scenarioId === item.id ? 'true' : undefined}
                onclick={() => chooseScenario(item.id)}
              >
                <span class="rail-num">{item.number}</span>
                <span class="rail-name">{item.railLabel}</span>
                {#if demoState.scenarioId === item.id}
                  <ChevronRight class="rail-chevron" size={15} strokeWidth={2} aria-hidden="true" />
                {/if}
              </button>
            </li>
          {/each}
        </ul>

        <div class="rail-about">
          <h2 class="about-title">
            <Info size={15} strokeWidth={1.9} aria-hidden="true" />
            About these examples
          </h2>
          <p>
            Curated examples from Axion’s synthetic fixture files. The browser never captures your traffic.
          </p>
          <a class="link-arrow about-link" href="https://github.com/braydos-h/Axion/tree/main/tests/fixtures" target="_blank" rel="noopener noreferrer">
            See the fixtures
            <ArrowUpRight size={14} strokeWidth={1.9} aria-hidden="true" />
          </a>
        </div>
      </aside>

      <div class="demo-main">
        <div class="mobile-scenario">
          <label class="sr-only" for="demo-scenario-select">Scenario</label>
          <div class="select-shell">
            <select
              id="demo-scenario-select"
              value={demoState.scenarioId}
              onchange={onMobileScenarioChange}
            >
              {#each SCENARIOS as item (item.id)}
                <option value={item.id}>{`${item.number}\u2002\u2002${item.railLabel}`}</option>
              {/each}
            </select>
            <ChevronDown class="select-chevron" size={18} strokeWidth={1.9} aria-hidden="true" />
          </div>
        </div>

        <section class="reading-panel" aria-labelledby="demo-panel-title">
          <div class="panel-head">
            <div class="panel-heading">
              <h2 class="scenario-title" id="demo-panel-title">{scenario.railLabel}</h2>
              <span class="guided-label">
                <span class="guided-dot" aria-hidden="true"></span>
                Guided example
              </span>
            </div>
            <CopyButton
              text={shareUrl}
              label="Copy link"
              copiedLabel="Link copied"
              ariaLabel="Copy link to this walkthrough state"
              icon="link"
              variant="subtle"
            />
          </div>

          <div class="stepper" role="tablist" aria-label="Walkthrough steps">
            {#each STEP_ORDER as stepId, index (stepId)}
              {@const isActive = step === stepId}
              {@const isDone = index + 1 < stepIndex(step)}
              <button
                type="button"
                role="tab"
                id={`step-tab-${stepId}`}
                class="step-tab"
                class:active={isActive}
                class:done={isDone}
                aria-selected={isActive}
                aria-controls="demo-step-panel"
                aria-label={`${index + 1} ${STEP_LABELS[stepId]}`}
                tabindex={isActive ? 0 : -1}
                bind:this={stepTabEls[stepId]}
                onclick={() => void goToStep(stepId)}
                onkeydown={(event) => onStepKeydown(event, stepId)}
              >
                <span class="step-icon" aria-hidden="true">
                  {#if isDone}
                    <Check size={13} strokeWidth={2.3} />
                  {:else}
                    <span class="step-num">{index + 1}</span>
                  {/if}
                </span>
                <span class="step-label">
                  <span class="step-label-long">{STEP_LABELS[stepId]}</span>
                  <span class="step-label-short">{stepId === 'effect' ? 'Effect' : STEP_LABELS[stepId]}</span>
                </span>
              </button>
              {#if index < STEP_ORDER.length - 1}
                <span class="step-chevron" aria-hidden="true">
                  <ChevronRight size={15} strokeWidth={1.7} />
                </span>
              {/if}
            {/each}
          </div>

          <div
            id="demo-step-panel"
            class="panel-content"
            role="tabpanel"
            aria-labelledby={`step-tab-${step}`}
            aria-describedby="flow-summary"
            tabindex="0"
          >
            <p id="flow-summary" class="sr-only">{flowSummaryText}</p>

            {#if scenario.supportsFilters}
              <div class="filter-bar">
                <div class="filter-field">
                  <label for="filter-protocol">Protocol</label>
                  <div class="filter-select">
                    <select
                      id="filter-protocol"
                      value={demoState.filters.protocol}
                      onchange={(event) => updateFilter('protocol', (event.currentTarget as HTMLSelectElement).value)}
                    >
                      <option value="">All protocols</option>
                      {#each protocolOptions as option (option)}
                        <option value={option}>{option}</option>
                      {/each}
                    </select>
                    <ChevronDown size={15} strokeWidth={1.9} aria-hidden="true" />
                  </div>
                </div>
                <div class="filter-field">
                  <label for="filter-action">Action</label>
                  <div class="filter-select">
                    <select
                      id="filter-action"
                      value={demoState.filters.action}
                      onchange={(event) => updateFilter('action', (event.currentTarget as HTMLSelectElement).value)}
                    >
                      <option value="">All actions</option>
                      {#each actionOptions as option (option)}
                        <option value={option.toLowerCase()}>{option}</option>
                      {/each}
                    </select>
                    <ChevronDown size={15} strokeWidth={1.9} aria-hidden="true" />
                  </div>
                </div>
                <p class="filter-count" aria-live="off">
                  Showing {visible.length} of {scenario.flows.length} flows
                </p>
                <button
                  type="button"
                  class="btn btn-ghost btn-sm filter-clear"
                  disabled={!filtersActive}
                  onclick={handleClearFilters}
                >
                  Clear filters
                </button>
              </div>
            {/if}

            {#if scenario.isMultiFlow && visible.length > 0}
              <div class="flow-picker">
                <div class="flow-picker-head">
                  <span class="mini-label">Flows in this sample</span>
                  <span class="flow-picker-hint">Select a flow to update all four steps.</span>
                </div>
                <div class="flow-grid">
                  {#each visible as item (item.id)}
                    <button
                      type="button"
                      class="flow-item"
                      class:selected={demoState.flowId === item.id}
                      aria-pressed={demoState.flowId === item.id}
                      onclick={() => chooseFlow(item.id)}
                    >
                      <span class="flow-main">
                        <span class="flow-name">{item.shortLabel}</span>
                        <span class="flow-proto">{item.protocol}</span>
                      </span>
                      <span class="flow-outcome">
                        <VerdictBadge action={item.action} small />
                        {#if item.action === 'DROP'}
                          <span class="flow-sim">simulated</span>
                        {/if}
                      </span>
                    </button>
                  {/each}
                </div>
              </div>
            {/if}

            {#if !flow}
              <div class="demo-empty">
                <div class="empty-icon" aria-hidden="true">
                  <Funnel size={20} strokeWidth={1.8} />
                </div>
                <h2>No flows match these filters</h2>
                <p>
                  None of the {scenario.flows.length} flows in Mixed traffic match the selected protocol and
                  action. Clear the filters to continue through the walkthrough.
                </p>
                <button type="button" class="btn btn-primary" onclick={handleClearFilters}>Clear filters</button>
              </div>
            {:else if step === 'traffic'}
              <article class="step-article">
                <h2 class="step-heading">{scenario.title}</h2>
                <p class="step-lead">{scenario.description}</p>

                <div class="traffic-grid">
                  <div class="fact-card">
                    <span class="fact-label">Transport</span>
                    <code class="fact-value">{flow.fixture.transport}</code>
                  </div>
                  <div class="fact-card">
                    <span class="fact-label">Client</span>
                    <code class="fact-value">{flow.fixture.client}</code>
                  </div>
                  <div class="fact-card">
                    <span class="fact-label">Server</span>
                    <code class="fact-value">{flow.fixture.server}</code>
                  </div>
                  <div class="fact-card">
                    <span class="fact-label">Fixture</span>
                    <code class="fact-value">{flow.fixture.file}</code>
                  </div>
                </div>

                <div class="observed-block">
                  <div class="block-head">
                    <h3>Observed in this frame sequence</h3>
                    <code class="observation-chip">{flow.observation}</code>
                  </div>
                  <ul class="observed-list">
                    {#each flow.fixture.fields as field (field)}
                      <li>
                        <Check size={14} strokeWidth={2.1} aria-hidden="true" />
                        <span>{field}</span>
                      </li>
                    {/each}
                  </ul>
                  <p class="frame-meta mono">
                    {flow.fixture.frames} frame{flow.fixture.frames === 1 ? '' : 's'} · Frame bytes: {formatFrameBytes(flow.fixture.capturedFrameBytes)}{#if flow.fixture.fragmentOffsetsBytes} · Fragment offsets: {flow.fixture.fragmentOffsetsBytes.join(' → ')}{/if}
                  </p>
                </div>

                {#if flow.requestedTarget || flow.sni || flow.dnsName || flow.http}
                  <div class="target-callout">
                    <Info size={15} strokeWidth={1.8} aria-hidden="true" />
                    {#if flow.requestedTarget && flow.id === 'socks5'}
                      <p>
                        The observed TCP connection ends at the SOCKS5 server socket
                        <code>{flow.fixture.server}</code>. The host requested <em>inside</em> the handshake is
                        <code>{flow.requestedTarget}</code> — keep the server socket and the requested target distinct.
                      </p>
                    {:else if flow.requestedTarget}
                      <p>
                        The request inside this handshake names the target <code>{flow.requestedTarget}</code>,
                        while the observed TCP connection ends at <code>{flow.fixture.server}</code>.
                      </p>
                    {:else if flow.sni}
                      <p>
                        The visible ClientHello reveals SNI <code>{flow.sni}</code>. The server socket is
                        <code>{flow.fixture.server}</code>; application data after the handshake stays encrypted.
                      </p>
                    {:else if flow.dnsName}
                      <p>
                        The DNS message carries the queried name <code>{flow.dnsName}</code>
                        ({flow.dnsQtype ?? 'A'} record) to the resolver at <code>{flow.fixture.server}</code>.
                      </p>
                    {:else if flow.http}
                      <p>
                        The clear request <code>{flow.http.method} {flow.http.target} {flow.http.version}</code>
                        carries <code>Host: {flow.http.host}</code> to the HTTP server at
                        <code>{flow.fixture.server}</code>.
                      </p>
                    {/if}
                  </div>
                {/if}

                <div class="step-notes">
                  {#each trafficObservations(flow, scenario) as note (note)}
                    <p class="note-line">{note}</p>
                  {/each}
                </div>
              </article>
            {:else if step === 'evidence' && evidence}
              <article class="step-article">
                <h2 class="step-heading">Observed fields and derived confidence</h2>
                <p class="step-lead">
                  Observed fields come from the committed fixture bytes. Derived scores are computed by the
                  classifier and are not packet fields.
                </p>

                <div class="evidence-grid">
                  <section class="evidence-card" aria-labelledby="evidence-observed-title">
                    <div class="block-head">
                      <h3 id="evidence-observed-title">Observed from packets</h3>
                      <span class="evidence-tag mono">raw fields</span>
                    </div>
                    <div class="observed-chip-row">
                      <code class="observation-chip">{flow.observation}</code>
                      <span class="mono evidence-file">{flow.fixture.file}</span>
                    </div>
                    <ul class="observed-list evidence-observed-list">
                      {#each evidence.observedFields as field (field)}
                        <li>
                          <Check size={14} strokeWidth={2.1} aria-hidden="true" />
                          <span>{field}</span>
                        </li>
                      {/each}
                    </ul>
                    <p class="evidence-meta mono">
                      {flow.fixture.frames} frame{flow.fixture.frames === 1 ? '' : 's'} · {formatFrameBytes(flow.fixture.capturedFrameBytes)} captured{#if flow.fixture.fragmentOffsetsBytes} · arrival offsets {flow.fixture.fragmentOffsetsBytes.join(' → ')}{/if}
                    </p>
                  </section>

                  <section class="evidence-card" aria-labelledby="evidence-derived-title">
                    <div class="block-head">
                      <h3 id="evidence-derived-title">Derived by the classifier</h3>
                      <span class="evidence-tag evidence-tag--derived mono">derived</span>
                    </div>
                    <dl class="derived-list">
                      {#each evidence.derivedRows as row (row.label)}
                        <div class="derived-row">
                          <dt>{row.label}</dt>
                          <dd class={row.tone ? `tone-${row.tone}` : ''} class:mono={row.mono}>{row.value}</dd>
                        </div>
                      {/each}
                    </dl>
                    {#if evidence.showScore && evidence.score !== null}
                      <div class="evidence-scale">
                        <ScoreScale
                          score={evidence.score}
                          threshold={evidence.threshold}
                          thresholdLabel={`Default threshold ${formatThreshold(evidence.threshold)}`}
                          thresholdLabelShort={`Threshold ${formatThreshold(evidence.threshold)}`}
                          ariaContext={flow.observation}
                        />
                      </div>
                    {:else}
                      <p class="no-score-note">
                        <Info size={15} strokeWidth={1.8} aria-hidden="true" />
                        <span>
                          No proxy score is supplied for this observation, so the score scale is hidden. A
                          missing score is never plotted as zero.
                        </span>
                      </p>
                    {/if}
                  </section>
                </div>

                <div class="evidence-notes">
                  <h3>Reading notes and limits</h3>
                  <ul>
                    {#each evidence.notes as note (note)}
                      <li>{note}</li>
                    {/each}
                  </ul>
                </div>
              </article>
            {:else if step === 'policy' && flow}
              <article class="step-article">
                {#if isCompareMode}
                  <h2 class="step-heading">Same request, different policy</h2>
                  <p class="step-lead">
                    Keep the HTTP sample fixed and switch between the Inspection and Enforcement example
                    profiles. Only the policy-dependent fields change.
                  </p>
                  <div class="compare-embed">
                    <HttpComparison
                      context="demo-lab"
                      profile={demoState.compareProfile}
                      onprofilechange={handleCompareProfile}
                      showContextNote={true}
                    />
                  </div>
                  <div class="compare-exit">
                    <button type="button" class="btn btn-secondary btn-sm" onclick={() => handleCompareToggle(false)}>
                      <ArrowLeft size={14} strokeWidth={1.9} aria-hidden="true" />
                      Back to single-policy trace
                    </button>
                    <span class="compare-exit-note">The request and all four walkthrough steps stay in view.</span>
                  </div>
                {:else}
                  <h2 class="step-heading">{policyHeading(flow.trace)}</h2>
                  <p class="step-lead">{policyDescription(flow, scenario, flow.trace)}</p>

                  <div class="summary-strip" aria-label="Decision inputs">
                    {#each summaryFields as field (field.label)}
                      <div class="summary-cell">
                        <span class="summary-label">{field.label}</span>
                        <span class="summary-value {field.tone ? `tone-${field.tone}` : ''}" class:mono={field.mono}>{field.value}</span>
                      </div>
                    {/each}
                  </div>

                  <div class="policy-order-head">
                    <h3>
                      <a
                        class="precedence-link"
                        href={href('/docs/rules/#precedence')}
                        aria-label="Policy order — read rule precedence"
                      >Policy order</a>
                    </h3>
                    <span class="policy-order-meta">
                      <span class="policy-profile">{flow.trace.profileLabel}</span>
                    </span>
                  </div>
                  <DemoPolicyOrder trace={flow.trace} />

                  {#if scenario.supportsCompareHttp && flow.id === 'http'}
                    <div class="compare-prompt">
                      <div>
                        <strong>Same request, different policy</strong>
                        <p>Compare this HTTP sample under the Inspection and Enforcement example profiles.</p>
                      </div>
                      <button
                        type="button"
                        id="compare-toggle-button"
                        class="btn btn-secondary btn-sm"
                        onclick={() => handleCompareToggle(true)}
                      >
                        Compare profiles
                        <ArrowRight size={14} strokeWidth={1.9} aria-hidden="true" />
                      </button>
                    </div>
                  {/if}
                {/if}
              </article>
            {:else if step === 'effect' && flow && effect}
              <article class="step-article">
                <h2 class="step-heading">{effect.statusTitle}</h2>
                <div class="effect-banner">
                  <ShieldCheck size={22} strokeWidth={1.8} aria-hidden="true" />
                  <div class="effect-banner-text">
                    <p class="effect-lead">{effect.lead}</p>
                    <p class="effect-modes mono">monitor mode · dry run · demo engine can_enforce = false</p>
                  </div>
                </div>

                <ul class="effect-list">
                  {#each effect.bullets as bullet (bullet)}
                    <li>
                      <Info size={15} strokeWidth={1.8} aria-hidden="true" />
                      <span>{bullet}</span>
                    </li>
                  {/each}
                </ul>

                {#if effect.extraNote}
                  <p class="effect-extra">{effect.extraNote}</p>
                {/if}

                <div class="effect-links">
                  <a class="link-arrow" href={effect.guide.href}>
                    {effect.guide.label}
                    <ArrowRight size={15} strokeWidth={1.9} aria-hidden="true" />
                  </a>
                  <a class="link-arrow" href={effect.secondaryGuide.href}>
                    {effect.secondaryGuide.label}
                    <ArrowRight size={15} strokeWidth={1.9} aria-hidden="true" />
                  </a>
                </div>

                <div class="next-up">
                  <div>
                    <span class="mini-label">Another scenario</span>
                    <p>
                      {nextInOrder.number} · {nextInOrder.railLabel} — {nextInOrder.tagline}
                    </p>
                  </div>
                  <button type="button" class="btn btn-secondary btn-sm" onclick={() => void handleNextScenario()}>
                    Try {nextInOrder.railLabel}
                    <ArrowRight size={14} strokeWidth={1.9} aria-hidden="true" />
                  </button>
                </div>
              </article>
            {/if}
          </div>

          <div class="panel-foot">
            {#if prevStepId}
              <button type="button" class="foot-prev" onclick={() => void goToStep(prevStepId, true)}>
                <ArrowLeft size={15} strokeWidth={1.9} aria-hidden="true" />
                Previous
              </button>
            {:else}
              <button type="button" class="foot-prev" disabled>
                <ArrowLeft size={15} strokeWidth={1.9} aria-hidden="true" />
                Previous
              </button>
            {/if}

            <span class="foot-note">Simulated only. No packets were dropped.</span>

            {#if nextStepId}
              {#if flow}
                <button type="button" class="btn btn-primary foot-next" onclick={() => void goToStep(nextStepId, true)}>
                  {nextStepLabel}
                  <ArrowRight size={16} strokeWidth={2} aria-hidden="true" />
                </button>
              {:else}
                <button type="button" class="btn btn-primary foot-next" disabled>
                  {nextStepLabel}
                  <ArrowRight size={16} strokeWidth={2} aria-hidden="true" />
                </button>
              {/if}
            {:else}
              <a class="btn btn-primary foot-next" href={href('/download/#run-locally')}>
                Run locally
                <ArrowRight size={16} strokeWidth={2} aria-hidden="true" />
              </a>
            {/if}
          </div>
        </section>

        <div class="under-panel">
          <button type="button" class="pill-link" onclick={handleCompareWith}>
            {compareTarget.label}
            <ArrowRight size={15} strokeWidth={1.9} aria-hidden="true" />
          </button>
          <button type="button" class="restart-link" onclick={() => void handleRestart()}>
            <RotateCcw size={14} strokeWidth={1.9} aria-hidden="true" />
            Restart
          </button>
        </div>

        <div class="mobile-about">
          <h2 class="about-title">
            <Info size={15} strokeWidth={1.9} aria-hidden="true" />
            About these examples
          </h2>
          <p>
            These examples are curated from the synthetic sample files that ship with Axion. The browser never
            captures your traffic. The standalone walkthrough never connects to the console or asks for a token.
          </p>
          <a class="link-arrow about-link" href="https://github.com/braydos-h/Axion/tree/main/tests/fixtures" target="_blank" rel="noopener noreferrer">
            See the fixtures
            <ArrowUpRight size={14} strokeWidth={1.9} aria-hidden="true" />
          </a>
        </div>
      </div>
    </div>
  </div>
</div>

<style>
  .demo-page {
    background: var(--bg);
    padding-bottom: clamp(48px, 6vw, 80px);
  }

  .demo-header {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    grid-template-areas:
      'title actions'
      'sub sub';
    align-items: start;
    gap: 2px 20px;
    padding-top: clamp(30px, 3.5vw, 50px);
    margin-bottom: clamp(26px, 2.85vw, 41px);
  }

  .demo-title {
    grid-area: title;
    font-size: clamp(34px, 3.4vw, 46px);
    line-height: 1.08;
    letter-spacing: -0.035em;
  }

  .demo-sub {
    grid-area: sub;
    color: var(--body);
    font-size: 17px;
    line-height: 1.55;
  }

  .demo-header-actions {
    grid-area: actions;
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 10px;
    flex-wrap: wrap;
    padding-top: 22px;
  }

  .run-local {
    min-height: 44px;
    padding: 0 16px;
    font-size: 14.5px;
  }

  .btn-live {
    min-height: 44px;
    padding: 0 14px;
    font-size: 14px;
  }

  .demo-layout {
    display: grid;
    grid-template-columns: 266px minmax(0, 1fr);
    gap: 40px;
    align-items: start;
  }

  .scenario-rail {
    padding-top: 5px;
  }

  .rail-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 24px;
  }

  .rail-label,
  .rail-count {
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 500;
    letter-spacing: 0.13em;
    text-transform: uppercase;
    color: var(--secondary);
  }

  .rail-count {
    letter-spacing: 0.04em;
  }

  .rail-list {
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 9px;
  }

  .rail-item {
    width: 100%;
    display: flex;
    align-items: center;
    gap: 12px;
    min-height: 46px;
    padding: 8px 12px;
    border: 1px solid transparent;
    border-radius: 7px;
    background: transparent;
    color: var(--body);
    font-size: 14.5px;
    font-weight: 500;
    line-height: 1.3;
    text-align: left;
    transition:
      background-color var(--motion-quick) var(--easing),
      border-color var(--motion-quick) var(--easing),
      color var(--motion-quick) var(--easing);
  }

  .rail-item:hover {
    background: var(--raised);
    color: var(--text);
  }

  .rail-item.selected {
    background: var(--selected);
    border-color: rgba(110, 168, 255, 0.18);
    box-shadow: inset 3px 0 0 var(--accent);
    color: var(--text);
  }

  .rail-num {
    width: 20px;
    flex: none;
    font-family: var(--mono);
    font-size: 11.5px;
    font-weight: 500;
    color: var(--secondary);
    font-variant-numeric: tabular-nums;
  }

  .rail-item.selected .rail-num {
    color: var(--accent-hover);
  }

  .rail-name {
    flex: 1;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  :global(.rail-chevron) {
    flex: none;
    color: var(--accent);
  }

  .rail-about {
    margin-top: 30px;
    padding-top: 22px;
    border-top: 1px solid var(--border);
  }

  .about-title {
    display: flex;
    align-items: center;
    gap: 7px;
    font-size: 13.5px;
    font-weight: 600;
    letter-spacing: -0.005em;
    color: var(--text);
  }

  .about-title :global(svg) {
    color: var(--secondary);
  }

  .rail-about p,
  .mobile-about p {
    margin-top: 8px;
    color: var(--body);
    font-size: 13px;
    line-height: 1.72;
  }

  .about-link {
    margin-top: 22px;
    font-size: 13.5px;
  }

  .mobile-scenario {
    display: none;
    margin-bottom: 22px;
  }

  .select-shell {
    position: relative;
  }

  .select-shell select {
    width: 100%;
    height: 52px;
    padding: 0 42px 0 14px;
    border: 1px solid var(--border);
    border-radius: 9px;
    background: var(--panel);
    color: var(--text);
    font-size: 15px;
    font-weight: 500;
    appearance: none;
    cursor: pointer;
    font-variant-numeric: tabular-nums;
  }

  .select-shell select:hover {
    border-color: var(--edge);
  }

  :global(.select-chevron) {
    position: absolute;
    right: 14px;
    top: 50%;
    transform: translateY(-50%);
    color: var(--secondary);
    pointer-events: none;
  }

  .reading-panel {
    --panel-pad: 34px;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: var(--radius-panel);
    box-shadow: var(--shadow-panel);
    overflow: hidden;
  }

  .panel-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 20px var(--panel-pad) 12px;
  }

  .panel-heading {
    display: flex;
    align-items: center;
    gap: 14px;
    min-width: 0;
    flex-wrap: wrap;
  }

  .scenario-title {
    font-size: 22px;
    font-weight: 600;
    letter-spacing: -0.025em;
    line-height: 1.25;
    color: var(--text);
  }

  .guided-label {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--threshold);
    font-family: var(--mono);
    font-size: 12px;
    line-height: 1.2;
    white-space: nowrap;
  }

  .guided-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--threshold);
  }

  .stepper {
    display: flex;
    align-items: stretch;
    padding: 0 var(--panel-pad);
    border-bottom: 1px solid var(--border);
  }

  .step-tab {
    position: relative;
    flex: 1 1 0;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    min-height: 59px;
    padding: 15px 8px 16px;
    border: 0;
    background: transparent;
    color: var(--secondary);
    font-family: var(--sans);
    font-size: 14px;
    font-weight: 500;
    line-height: 1.2;
    transition: color var(--motion-quick) var(--easing);
  }

  .step-tab:hover {
    color: var(--text);
  }

  .step-tab.active {
    color: var(--text);
    font-weight: 600;
  }

  .step-tab.active::after {
    content: '';
    position: absolute;
    left: 10px;
    right: 10px;
    bottom: -1px;
    height: 2px;
    border-radius: 2px 2px 0 0;
    background: var(--accent);
  }

  .step-tab:focus-visible {
    outline-offset: -3px;
    border-radius: 6px;
  }

  .step-icon {
    flex: none;
    display: grid;
    place-items: center;
    width: 19px;
    height: 19px;
    border-radius: 50%;
    border: 1.5px solid var(--edge);
    color: var(--secondary);
    font-family: var(--mono);
    font-size: 10.5px;
    line-height: 1;
  }

  .step-tab.done .step-icon {
    border-color: rgba(110, 168, 255, 0.42);
    color: var(--accent);
  }

  .step-tab.active .step-icon {
    border-color: var(--accent);
    background: var(--accent);
    color: var(--accent-ink);
    font-weight: 500;
  }

  .step-num {
    transform: translateY(0.5px);
  }

  .step-chevron {
    flex: none;
    display: grid;
    place-items: center;
    align-self: center;
    color: var(--secondary);
    opacity: 0.7;
  }

  .step-label-short {
    display: none;
  }

  .panel-content {
    padding: 32px var(--panel-pad) 17px;
  }

  .panel-content:focus-visible {
    outline-offset: -4px;
  }

  .step-article {
    min-width: 0;
  }

  .step-heading {
    font-size: clamp(23px, 2vw, 26px);
    line-height: 1.2;
    letter-spacing: -0.022em;
    color: var(--text);
  }

  .step-lead {
    margin-top: 10px;
    color: var(--body);
    font-size: 15.5px;
    line-height: 1.58;
    max-width: 760px;
  }

  /* Filters + flow picker */
  .filter-bar {
    display: flex;
    align-items: flex-end;
    gap: 10px;
    flex-wrap: wrap;
    padding: 12px;
    margin-bottom: 14px;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--strip);
  }

  .filter-field {
    display: flex;
    flex-direction: column;
    gap: 5px;
    flex: 1 1 140px;
    min-width: 128px;
  }

  .filter-field label {
    font-family: var(--mono);
    font-size: 10.5px;
    font-weight: 500;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: var(--secondary);
  }

  .filter-select {
    position: relative;
  }

  .filter-select select {
    width: 100%;
    height: 38px;
    padding: 0 32px 0 10px;
    border: 1px solid var(--border);
    border-radius: 7px;
    background: var(--bg);
    color: var(--text);
    font-size: 13.5px;
    appearance: none;
    cursor: pointer;
  }

  .filter-select select:hover {
    border-color: var(--edge);
  }

  .filter-select :global(svg) {
    position: absolute;
    right: 10px;
    top: 50%;
    transform: translateY(-50%);
    color: var(--secondary);
    pointer-events: none;
  }

  .filter-count {
    flex: 1 1 auto;
    padding-bottom: 10px;
    color: var(--secondary);
    font-size: 12.5px;
    text-align: right;
    white-space: nowrap;
  }

  .filter-clear {
    min-height: 38px;
    flex: none;
  }

  .flow-picker {
    margin-bottom: 20px;
  }

  .flow-picker-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 8px 14px;
    flex-wrap: wrap;
    margin-bottom: 8px;
  }

  .mini-label {
    font-family: var(--mono);
    font-size: 10.5px;
    font-weight: 500;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    color: var(--secondary);
  }

  .flow-picker-hint {
    color: var(--secondary);
    font-size: 12.5px;
  }

  .flow-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }

  .flow-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    min-height: 48px;
    padding: 7px 10px 7px 12px;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--bg);
    color: var(--text);
    text-align: left;
    transition:
      border-color var(--motion-quick) var(--easing),
      background-color var(--motion-quick) var(--easing);
  }

  .flow-item:hover {
    border-color: var(--edge);
    background: var(--raised);
  }

  .flow-item.selected {
    border-color: var(--accent);
    background: var(--selected);
  }

  .flow-main {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
  }

  .flow-name {
    color: var(--text);
    font-size: 13.5px;
    font-weight: 600;
    line-height: 1.3;
  }

  .flow-proto {
    color: var(--secondary);
    font-family: var(--mono);
    font-size: 11px;
    line-height: 1.35;
    overflow-wrap: anywhere;
  }

  .flow-outcome {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 5px;
    flex-wrap: wrap;
    flex: none;
  }

  .flow-sim {
    color: var(--threshold);
    font-family: var(--mono);
    font-size: 10px;
    letter-spacing: 0.02em;
  }

  /* Traffic step */
  .traffic-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 8px;
    margin-top: 18px;
  }

  .fact-card {
    display: flex;
    flex-direction: column;
    gap: 5px;
    min-width: 0;
    padding: 10px 12px;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--strip);
  }

  .fact-label {
    font-family: var(--mono);
    font-size: 10.5px;
    font-weight: 500;
    letter-spacing: 0.09em;
    text-transform: uppercase;
    color: var(--secondary);
  }

  .fact-value {
    color: var(--text);
    font-family: var(--mono);
    font-size: 12.5px;
    font-weight: 500;
    line-height: 1.45;
    overflow-wrap: anywhere;
  }

  .observed-block {
    margin-top: 18px;
  }

  .block-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    margin-bottom: 10px;
  }

  .block-head h3,
  .evidence-notes h3 {
    font-size: 14px;
    font-weight: 600;
    letter-spacing: -0.005em;
    color: var(--text);
  }

  .observation-chip {
    display: inline-flex;
    align-items: center;
    padding: 3px 8px;
    border: 1px solid rgba(110, 168, 255, 0.35);
    border-radius: 6px;
    background: var(--accent-soft);
    color: var(--accent-hover);
    font-family: var(--mono);
    font-size: 12px;
    font-weight: 500;
    line-height: 1.35;
  }

  .observed-list {
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 7px;
  }

  .observed-list li {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    color: var(--text);
    font-size: 14px;
    line-height: 1.5;
    overflow-wrap: anywhere;
  }

  .observed-list :global(svg) {
    flex: none;
    margin-top: 3px;
    color: var(--accent);
  }

  .frame-meta,
  .evidence-meta {
    margin-top: 10px;
    color: var(--secondary);
    font-family: var(--mono);
    font-size: 11.5px;
    line-height: 1.55;
    overflow-wrap: anywhere;
  }

  .target-callout {
    display: flex;
    align-items: flex-start;
    gap: 9px;
    margin-top: 16px;
    padding: 12px 13px;
    border: 1px solid var(--border);
    border-radius: 9px;
    background: var(--panel);
    color: var(--body);
    font-size: 13.5px;
    line-height: 1.58;
  }

  .target-callout :global(svg) {
    flex: none;
    margin-top: 2px;
    color: var(--accent);
  }

  .target-callout code {
    color: var(--text);
    font-family: var(--mono);
    font-size: 12.5px;
    overflow-wrap: anywhere;
  }

  .target-callout em {
    color: var(--text);
    font-style: normal;
    font-weight: 600;
  }

  .step-notes {
    display: flex;
    flex-direction: column;
    gap: 7px;
    margin-top: 16px;
  }

  .note-line {
    color: var(--secondary);
    font-size: 12.5px;
    line-height: 1.58;
  }

  /* Evidence step */
  .evidence-grid {
    display: grid;
    grid-template-columns: minmax(0, 0.95fr) minmax(0, 1.05fr);
    gap: 12px;
    align-items: start;
    margin-top: 18px;
  }

  .evidence-card {
    min-width: 0;
    padding: 14px 15px 15px;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--strip);
  }

  .evidence-tag {
    padding: 2px 6px;
    border: 1px solid var(--border);
    border-radius: 5px;
    color: var(--secondary);
    font-size: 10px;
    letter-spacing: 0.06em;
    text-transform: uppercase;
  }

  .evidence-tag--derived {
    color: var(--accent-hover);
    border-color: rgba(110, 168, 255, 0.32);
    background: var(--accent-soft);
  }

  .observed-chip-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    margin-bottom: 11px;
  }

  .evidence-file {
    color: var(--secondary);
    font-size: 11.5px;
    overflow-wrap: anywhere;
  }

  .evidence-observed-list {
    gap: 8px;
  }

  .derived-list {
    margin: 0;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--panel);
    overflow: hidden;
  }

  .derived-row {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 12px;
    padding: 8px 11px;
  }

  .derived-row + .derived-row {
    border-top: 1px solid rgba(29, 42, 59, 0.72);
  }

  .derived-row dt {
    color: var(--secondary);
    font-size: 12.5px;
    line-height: 1.45;
    flex: none;
  }

  .derived-row dd {
    margin: 0;
    color: var(--text);
    font-size: 12.5px;
    line-height: 1.45;
    text-align: right;
    overflow-wrap: anywhere;
    min-width: 0;
  }

  .derived-row dd.mono {
    font-family: var(--mono);
    font-size: 12px;
    font-weight: 500;
  }

  .tone-accent {
    color: var(--accent) !important;
  }

  .tone-threshold {
    color: var(--threshold) !important;
  }

  .tone-allow {
    color: var(--allow) !important;
  }

  .tone-monitor {
    color: var(--monitor) !important;
  }

  .tone-log {
    color: var(--log) !important;
  }

  .tone-drop {
    color: var(--drop) !important;
  }

  .evidence-scale {
    margin-top: 14px;
    padding: 0 2px;
  }

  .no-score-note {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    margin-top: 12px;
    padding: 10px 11px;
    border: 1px dashed var(--edge);
    border-radius: 8px;
    color: var(--secondary);
    font-size: 12.5px;
    line-height: 1.55;
  }

  .no-score-note :global(svg) {
    flex: none;
    margin-top: 2px;
  }

  .evidence-notes {
    margin-top: 16px;
    padding: 14px 15px;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--panel);
  }

  .evidence-notes ul {
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 7px;
    margin-top: 9px;
  }

  .evidence-notes li {
    position: relative;
    padding-left: 14px;
    color: var(--body);
    font-size: 13px;
    line-height: 1.58;
  }

  .evidence-notes li::before {
    content: '';
    position: absolute;
    left: 0;
    top: 0.62em;
    width: 4px;
    height: 4px;
    border-radius: 50%;
    background: var(--secondary);
  }

  /* Policy step */
  .summary-strip {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    margin-top: 22px;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--strip);
    overflow: hidden;
  }

  .summary-cell {
    display: flex;
    flex-direction: column;
    gap: 9px;
    min-width: 0;
    padding: 15px 14px 14px;
  }

  .summary-cell + .summary-cell {
    border-left: 1px solid var(--border);
  }

  .summary-label {
    font-family: var(--mono);
    font-size: 10.5px;
    font-weight: 500;
    letter-spacing: 0.09em;
    text-transform: uppercase;
    color: var(--secondary);
    line-height: 1.35;
  }

  .summary-value {
    color: var(--text);
    font-size: 15.5px;
    font-weight: 500;
    line-height: 1.35;
    overflow-wrap: anywhere;
  }

  .summary-value.mono {
    font-family: var(--mono);
    font-size: 14.5px;
    font-weight: 500;
  }

  .policy-order-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    margin-top: 25px;
    margin-bottom: 16px;
  }

  .policy-order-head h3 {
    font-size: 15px;
    font-weight: 600;
    letter-spacing: -0.005em;
    color: var(--text);
  }

  .policy-order-head h3 .precedence-link {
    color: var(--text);
    text-decoration: none;
    border-radius: 4px;
    transition: color var(--motion-quick) var(--easing);
  }

  .policy-order-head h3 .precedence-link:hover {
    color: var(--accent-hover);
    text-decoration: underline;
    text-decoration-color: var(--accent);
    text-underline-offset: 3px;
  }

  .policy-order-meta {
    display: inline-flex;
    align-items: baseline;
    gap: 6px;
    flex-wrap: wrap;
    font-size: 12.5px;
  }

  .policy-profile {
    color: var(--secondary);
  }

  .compare-prompt {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px 18px;
    flex-wrap: wrap;
    margin-top: 18px;
    padding: 13px 14px;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--strip);
  }

  .compare-prompt strong {
    display: block;
    color: var(--text);
    font-size: 14px;
    font-weight: 600;
  }

  .compare-prompt p {
    margin-top: 3px;
    color: var(--secondary);
    font-size: 12.5px;
    line-height: 1.5;
  }

  .compare-embed {
    margin-top: 16px;
  }

  .compare-exit {
    display: flex;
    align-items: center;
    gap: 10px 14px;
    flex-wrap: wrap;
    margin-top: 14px;
  }

  .compare-exit-note {
    color: var(--secondary);
    font-size: 12.5px;
  }

  /* Effect step */
  .effect-banner {
    display: flex;
    align-items: flex-start;
    gap: 12px;
    margin-top: 16px;
    padding: 15px 16px;
    border: 1px solid var(--border);
    border-left: 3px solid var(--accent);
    border-radius: 10px;
    background: var(--strip);
  }

  .effect-banner > :global(svg) {
    flex: none;
    margin-top: 1px;
    color: var(--accent);
  }

  .effect-lead {
    color: var(--text);
    font-size: 14.5px;
    line-height: 1.58;
  }

  .effect-modes {
    margin-top: 6px;
    color: var(--secondary);
    font-size: 11.5px;
    line-height: 1.5;
  }

  .effect-list {
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 9px;
    margin-top: 16px;
  }

  .effect-list li {
    display: flex;
    align-items: flex-start;
    gap: 9px;
    color: var(--body);
    font-size: 13.5px;
    line-height: 1.6;
  }

  .effect-list :global(svg) {
    flex: none;
    margin-top: 3px;
    color: var(--secondary);
  }

  .effect-extra {
    margin-top: 12px;
    color: var(--secondary);
    font-size: 12.5px;
    line-height: 1.58;
  }

  .effect-links {
    display: flex;
    align-items: center;
    gap: 10px 22px;
    flex-wrap: wrap;
    margin-top: 16px;
  }

  .effect-links .link-arrow {
    font-size: 13.5px;
  }

  .next-up {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px 18px;
    flex-wrap: wrap;
    margin-top: 20px;
    padding: 13px 14px;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--panel);
  }

  .next-up p {
    margin-top: 4px;
    color: var(--body);
    font-size: 13.5px;
    line-height: 1.5;
  }

  .demo-empty {
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
    gap: 8px;
    padding: 40px 16px 34px;
  }

  .empty-icon {
    display: grid;
    place-items: center;
    width: 46px;
    height: 46px;
    margin-bottom: 4px;
    border: 1px solid var(--border);
    border-radius: 12px;
    background: var(--strip);
    color: var(--secondary);
  }

  .demo-empty h2 {
    font-size: 22px;
    letter-spacing: -0.02em;
  }

  .demo-empty p {
    max-width: 440px;
    color: var(--body);
    font-size: 14px;
    line-height: 1.58;
  }

  .demo-empty .btn {
    margin-top: 8px;
  }

  /* Panel footer */
  .panel-foot {
    display: grid;
    grid-template-columns: 1fr auto 1fr;
    grid-template-areas: 'prev note next';
    align-items: center;
    gap: 10px 16px;
    padding: 15px var(--panel-pad) 14px;
    border-top: 1px solid var(--border);
  }

  .foot-prev {
    grid-area: prev;
    justify-self: start;
    display: inline-flex;
    align-items: center;
    gap: 7px;
    min-height: 38px;
    padding: 4px 6px;
    border: 0;
    border-radius: 6px;
    background: transparent;
    color: var(--text);
    font-size: 14px;
    font-weight: 500;
    transition: color var(--motion-quick) var(--easing), background-color var(--motion-quick) var(--easing);
  }

  .foot-prev:hover:not(:disabled) {
    color: var(--accent-hover);
    background: var(--raised);
  }

  .foot-prev:disabled {
    color: var(--secondary);
    opacity: 0.45;
  }

  .foot-note {
    grid-area: note;
    color: var(--body);
    font-size: 12.5px;
    text-align: center;
    white-space: nowrap;
  }

  .panel-foot .btn-primary {
    grid-area: next;
    justify-self: end;
    min-height: 42px;
    padding: 0 18px;
    font-size: 14.5px;
  }

  .under-panel {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    margin-top: 22px;
    padding-inline: 34px;
  }

  .pill-link {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    min-height: 40px;
    padding: 4px 4px;
    border: 0;
    border-radius: 6px;
    background: transparent;
    color: var(--accent);
    font-size: 14px;
    font-weight: 500;
    transition: color var(--motion-quick) var(--easing);
  }

  .pill-link :global(svg) {
    transition: transform var(--motion-quick) var(--easing);
  }

  .pill-link:hover {
    color: var(--accent-hover);
    text-decoration: underline;
    text-underline-offset: 3px;
  }

  .pill-link:hover :global(svg) {
    transform: translateX(2px);
  }

  .restart-link {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    min-height: 40px;
    padding: 4px 6px;
    border: 0;
    border-radius: 6px;
    background: transparent;
    color: var(--body);
    font-size: 13.5px;
    font-weight: 500;
    transition: color var(--motion-quick) var(--easing);
  }

  .restart-link:hover {
    color: var(--accent-hover);
  }

  .mobile-about {
    display: none;
    margin-top: 26px;
    padding-top: 20px;
    border-top: 1px solid var(--border);
  }

  @media (max-width: 1024px) {
    .demo-layout {
      grid-template-columns: minmax(0, 1fr);
      gap: 0;
    }

    .scenario-rail {
      display: none;
    }

    .mobile-scenario {
      display: block;
      margin-bottom: 0;
    }

    .mobile-about {
      display: block;
    }
  }

  @media (max-width: 760px) {
    .demo-page {
      padding-bottom: 44px;
    }

    .demo-header {
      gap: 15px 12px;
      padding-top: 26px;
      margin-bottom: 24px;
    }

    .demo-header-actions {
      padding-top: 0;
    }

    .demo-title {
      align-self: center;
      font-size: 36px;
    }

    .run-local {
      min-height: 42px;
      padding: 0 14px;
      font-size: 14px;
      gap: 6px;
    }

    .demo-sub {
      font-size: 17px;
      line-height: 1.5;
      margin-top: 0;
    }

    .reading-panel {
      --panel-pad: 0px;
      background: transparent;
      border: 0;
      border-radius: 0;
      box-shadow: none;
      overflow: visible;
    }

    .panel-head {
      padding: 22px var(--panel-pad) 5px;
    }

    .panel-heading {
      gap: 0;
    }

    .scenario-title {
      position: absolute;
      width: 1px;
      height: 1px;
      margin: -1px;
      padding: 0;
      overflow: hidden;
      clip: rect(0, 0, 0, 0);
      white-space: nowrap;
      border: 0;
    }

    .stepper {
      padding: 0 var(--panel-pad);
    }

    .stepper {
      padding-inline: 0;
    }

    .step-tab {
      min-height: 47px;
      padding: 10px 4px 11px;
      font-size: 13.5px;
    }

    .step-icon,
    .step-chevron {
      display: none;
    }

    .step-tab.active::after {
      left: 4px;
      right: 4px;
    }

    .step-label-long {
      display: none;
    }

    .step-label-short {
      display: inline;
    }

    .panel-content {
      padding: 26px 0 20px;
    }

    .step-heading {
      font-size: 23px;
    }

    .step-lead {
      font-size: 15px;
    }

    .summary-strip {
      display: flex;
      flex-direction: column;
      gap: 16px;
      margin-top: 22px;
      padding: 16px;
      background: var(--panel);
    }

    .summary-cell {
      flex-direction: row;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      min-height: 20px;
      padding: 0;
    }

    .summary-cell + .summary-cell {
      border-left: 0;
      border-top: 0;
    }

    .summary-label {
      font-family: var(--sans);
      font-size: 14px;
      font-weight: 400;
      letter-spacing: 0;
      line-height: 20px;
      text-transform: none;
      color: var(--body);
    }

    .summary-value {
      font-size: 14px;
      line-height: 20px;
      text-align: right;
    }

    .summary-value.mono {
      font-size: 13px;
    }

    .policy-order-head {
      margin-top: 28px;
      margin-bottom: 8px;
      flex-wrap: nowrap;
      gap: 8px;
    }

    .policy-order-meta {
      flex-wrap: nowrap;
      gap: 4px;
      font-size: 11.5px;
      white-space: nowrap;
    }

    .panel-foot {
      grid-template-columns: auto minmax(0, 1fr);
      grid-template-areas:
        'note note'
        'prev next';
      gap: 20px 12px;
      padding: 6px 0 0;
      border-top: 0;
    }

    .foot-note {
      text-align: left;
      white-space: normal;
      font-size: 12.5px;
    }

    .panel-foot .btn-primary {
      min-height: 46px;
      padding: 0 18px;
      font-size: 14.5px;
    }

    .foot-prev {
      font-size: 13.5px;
      padding-left: 0;
    }

    .under-panel {
      padding-inline: 0;
      margin-top: 20px;
    }

    .traffic-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }

    .evidence-grid {
      grid-template-columns: minmax(0, 1fr);
    }

    .flow-grid {
      grid-template-columns: minmax(0, 1fr);
    }

    .filter-bar {
      background: var(--panel);
    }

    .flow-item {
      background: var(--panel);
    }

    .flow-item.selected {
      background: var(--selected);
    }

    .filter-count {
      flex-basis: 100%;
      text-align: left;
      padding-bottom: 0;
      order: 5;
    }

    .filter-clear {
      order: 4;
    }

    .step-notes {
      margin-top: 14px;
    }

    .effect-banner {
      padding: 13px 13px;
    }

    .effect-links {
      flex-direction: column;
      align-items: flex-start;
      gap: 8px;
    }
  }

  @media (max-width: 420px) {
    .flow-item {
      padding: 8px 10px;
    }

    .derived-row {
      flex-direction: column;
      gap: 2px;
    }

    .derived-row dd {
      text-align: left;
    }
  }

  @media (max-width: 360px) {
    .traffic-grid {
      grid-template-columns: minmax(0, 1fr);
    }

    .summary-cell {
      flex-direction: column;
      align-items: flex-start;
      gap: 4px;
    }

    .summary-value {
      text-align: left;
    }
  }
</style>
