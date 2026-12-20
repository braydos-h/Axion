import { href } from '#lib/config/site';
import {
  DEFAULT_SCENARIO_ID,
  FILTER_ACTIONS,
  SCENARIOS,
  filterActionOptions,
  filterProtocolOptions,
  getFlow,
  getScenario
} from './scenarios';
import { STEP_IDS, type CompareProfile, type Flow, type Scenario, type ScenarioId, type StepId } from './types';

export interface DemoFilters {
  protocol: string;
  action: string;
}

export interface DemoState {
  scenarioId: ScenarioId;
  flowId: string | null;
  step: StepId;
  compare: boolean;
  compareProfile: CompareProfile;
  filters: DemoFilters;
}

export const EMPTY_FILTERS: DemoFilters = { protocol: '', action: '' };

export function emptyFilters(): DemoFilters {
  return { protocol: '', action: '' };
}

export function filteredFlows(scenario: Scenario, filters: DemoFilters): Flow[] {
  if (!scenario.supportsFilters) return scenario.flows;
  const protocol = filters.protocol.toLowerCase();
  const action = filters.action.toLowerCase();
  return scenario.flows.filter((flow) => {
    if (protocol && flow.protocol.toLowerCase() !== protocol) return false;
    if (action && flow.action.toLowerCase() !== action) return false;
    return true;
  });
}

export function canCompareHttp(scenario: Scenario, flowId: string | null): boolean {
  return scenario.supportsCompareHttp && flowId === 'http';
}

export function defaultState(): DemoState {
  const scenario = getScenario(DEFAULT_SCENARIO_ID) ?? SCENARIOS[0];
  return {
    scenarioId: scenario.id,
    flowId: scenario.flows[0]?.id ?? null,
    step: 'traffic',
    compare: false,
    compareProfile: 'inspection',
    filters: emptyFilters()
  };
}

export function reconcileState(candidate: DemoState): DemoState {
  const scenario = getScenario(candidate.scenarioId) ?? getScenario(DEFAULT_SCENARIO_ID)!;
  const filters = emptyFilters();
  if (scenario.supportsFilters) {
    const protocol = String(candidate.filters?.protocol ?? '').toLowerCase();
    const action = String(candidate.filters?.action ?? '').toLowerCase();
    const validProtocols = filterProtocolOptions(scenario).map((value) => value.toLowerCase());
    const validActions = filterActionOptions(scenario).map((value) => value.toLowerCase());
    if (validProtocols.includes(protocol)) filters.protocol = protocol;
    if (validActions.includes(action)) filters.action = action;
  }
  const matching = filteredFlows(scenario, filters);
  let flowId: string | null = null;
  if (matching.length > 0) {
    if (candidate.flowId && matching.some((flow) => flow.id === candidate.flowId)) {
      flowId = candidate.flowId;
    } else {
      flowId = matching[0].id;
    }
  }
  const step: StepId = (STEP_IDS as string[]).includes(candidate.step) ? candidate.step : 'traffic';
  const compare = Boolean(candidate.compare) && canCompareHttp(scenario, flowId);
  const compareProfile: CompareProfile = compare && candidate.compareProfile === 'enforcement' ? 'enforcement' : 'inspection';
  return {
    scenarioId: scenario.id,
    flowId,
    step,
    compare,
    compareProfile,
    filters
  };
}

export function stateFromSearch(search: string): DemoState {
  let params: URLSearchParams;
  try {
    params = new URLSearchParams(search.startsWith('?') ? search.slice(1) : search);
  } catch {
    return defaultState();
  }
  const scenario = getScenario(params.get('scenario')) ?? getScenario(DEFAULT_SCENARIO_ID)!;
  const stepRaw = params.get('step') ?? '';
  const step: StepId = (STEP_IDS as string[]).includes(stepRaw) ? (stepRaw as StepId) : 'traffic';
  const filters = emptyFilters();
  if (scenario.supportsFilters) {
    const protocol = (params.get('protocol') ?? '').toLowerCase();
    const action = (params.get('action') ?? '').toLowerCase();
    const validProtocols = filterProtocolOptions(scenario).map((value) => value.toLowerCase());
    const validActions = filterActionOptions(scenario).map((value) => value.toLowerCase());
    if (validProtocols.includes(protocol)) filters.protocol = protocol;
    if (validActions.includes(action)) filters.action = action;
  }
  const matching = filteredFlows(scenario, filters);
  const rawFlow = params.get('flow') ?? '';
  let flowId: string | null = null;
  if (matching.length > 0) {
    flowId = rawFlow && matching.some((flow) => flow.id === rawFlow) ? rawFlow : matching[0].id;
  }
  const compareRequested = params.get('compare') === '1';
  const compare = Boolean(compareRequested && canCompareHttp(scenario, flowId));
  const profileRaw = (params.get('profile') ?? '').toLowerCase();
  const compareProfile: CompareProfile = compare && profileRaw === 'enforcement' ? 'enforcement' : 'inspection';
  return {
    scenarioId: scenario.id,
    flowId,
    step,
    compare,
    compareProfile,
    filters
  };
}

export function serializeDemoState(state: DemoState): string {
  const normalized = reconcileState(state);
  const scenario = getScenario(normalized.scenarioId)!;
  const params = new URLSearchParams();
  params.set('scenario', scenario.id);
  if (scenario.isMultiFlow && normalized.flowId) params.set('flow', normalized.flowId);
  params.set('step', normalized.step);
  if (normalized.compare && canCompareHttp(scenario, normalized.flowId)) {
    params.set('compare', '1');
    if (normalized.compareProfile === 'enforcement') params.set('profile', 'enforcement');
  }
  if (scenario.supportsFilters) {
    if (normalized.filters.protocol) params.set('protocol', normalized.filters.protocol);
    if (normalized.filters.action) params.set('action', normalized.filters.action);
  }
  return params.toString();
}

export function canonicalSearch(state: DemoState): string {
  return `?${serializeDemoState(state)}`;
}

export function demoPath(state: DemoState): string {
  return `${href('/demo/')}?${serializeDemoState(state)}`;
}

export function selectScenario(state: DemoState, scenarioId: ScenarioId): DemoState {
  if (state.scenarioId === scenarioId) return state;
  const scenario = getScenario(scenarioId);
  if (!scenario) return state;
  return reconcileState({
    scenarioId: scenario.id,
    flowId: scenario.flows[0]?.id ?? null,
    step: state.step,
    compare: false,
    compareProfile: 'inspection',
    filters: emptyFilters()
  });
}

export function selectStep(state: DemoState, step: StepId): DemoState {
  if (!(STEP_IDS as string[]).includes(step)) return state;
  return { ...state, step };
}

export function selectFlow(state: DemoState, flowId: string): DemoState {
  const scenario = getScenario(state.scenarioId);
  if (!scenario) return state;
  const visible = filteredFlows(scenario, state.filters);
  if (!visible.some((flow) => flow.id === flowId)) return state;
  const nextCompare = Boolean(state.compare && canCompareHttp(scenario, flowId));
  return reconcileState({
    ...state,
    flowId,
    compare: nextCompare,
    compareProfile: nextCompare ? state.compareProfile : 'inspection'
  });
}

export function setFilters(state: DemoState, patch: Partial<DemoFilters>): DemoState {
  const scenario = getScenario(state.scenarioId);
  if (!scenario || !scenario.supportsFilters) return state;
  const merged = { ...state.filters, ...patch };
  const validProtocols = filterProtocolOptions(scenario).map((value) => value.toLowerCase());
  const validActions = filterActionOptions(scenario).map((value) => value.toLowerCase());
  const protocol = validProtocols.includes(merged.protocol.toLowerCase()) ? merged.protocol.toLowerCase() : '';
  const action = validActions.includes(merged.action.toLowerCase()) ? merged.action.toLowerCase() : '';
  const filters = { protocol, action };
  const matching = filteredFlows(scenario, filters);
  const flowId =
    matching.length === 0 ? null : state.flowId && matching.some((flow) => flow.id === state.flowId) ? state.flowId : matching[0].id;
  return reconcileState({ ...state, filters, flowId, compare: false, compareProfile: 'inspection' });
}

export function clearFilters(state: DemoState): DemoState {
  return setFilters(state, emptyFilters());
}

export function setCompare(state: DemoState, on: boolean): DemoState {
  const scenario = getScenario(state.scenarioId);
  if (!scenario || !canCompareHttp(scenario, state.flowId)) return state;
  if (on === state.compare) return state;
  return {
    ...state,
    compare: on,
    compareProfile: on ? state.compareProfile : 'inspection'
  };
}

export function setCompareProfile(state: DemoState, profile: CompareProfile): DemoState {
  if (!state.compare) return state;
  if (profile !== 'inspection' && profile !== 'enforcement') return state;
  return { ...state, compareProfile: profile };
}

export function restartScenario(state: DemoState): DemoState {
  const scenario = getScenario(state.scenarioId) ?? SCENARIOS[0];
  return reconcileState({
    scenarioId: scenario.id,
    flowId: scenario.flows[0]?.id ?? null,
    step: 'traffic',
    compare: false,
    compareProfile: 'inspection',
    filters: emptyFilters()
  });
}

export function compareWithScenario(state: DemoState, targetScenarioId: ScenarioId): DemoState {
  const next = selectScenario(state, targetScenarioId);
  return next;
}

export function compareTargetFor(state: DemoState): { scenarioId: ScenarioId; label: string } {
  if (state.scenarioId === 'normal-https') {
    return { scenarioId: 'socks5-proxy', label: 'Compare with SOCKS5 proxy' };
  }
  return { scenarioId: 'normal-https', label: 'Compare with normal HTTPS' };
}

export function isDefaultState(state: DemoState): boolean {
  const base = defaultState();
  return serializeDemoState(state) === serializeDemoState(base);
}

export function visibleFlows(state: DemoState): Flow[] {
  const scenario = getScenario(state.scenarioId);
  if (!scenario) return [];
  return filteredFlows(scenario, state.filters);
}

export function selectedFlow(state: DemoState): Flow | null {
  const scenario = getScenario(state.scenarioId);
  if (!scenario || !state.flowId) return null;
  const flow = getFlow(scenario, state.flowId);
  if (!flow) return null;
  const visible = filteredFlows(scenario, state.filters);
  return visible.some((item) => item.id === flow.id) ? flow : null;
}

export const FILTER_ACTION_VALUES: string[] = FILTER_ACTIONS.map((action) => action.toLowerCase());
