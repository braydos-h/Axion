import { formatBytes } from './format';

export interface VpsProfileInput {
  memoryBytes?: number | null;
  activeFlows?: number | null;
  maxFlows?: number | null;
  maxReassemblyBytes?: number | null;
  queueCapacity?: number | null;
  eventCapacity?: number | null;
  maxFragmentBytes?: number | null;
  maxFragmentSets?: number | null;
  historySeconds?: number | null;
  captureDrops?: number | null;
  queueDrops?: number | null;
  enforcementErrors?: number | null;
  budgetExhaustions?: number | null;
  parserTruncations?: number | null;
  reassemblyTruncations?: number | null;
  flowExpirations?: number | null;
  ambiguities?: number | null;
  flowReuses?: number | null;
  state?: string | null;
}

export interface VpsProfile {
  severity: 'ok' | 'warn' | 'danger';
  memoryTone: 'ok' | 'warn' | 'danger';
  memoryLabel: string;
  flowUtilization: number | null;
  reassemblyBudgetUpperBoundBytes: number | null;
  degradedVisibility: boolean;
  degradedReasons: string[];
  notes: string[];
}

export function buildVpsProfile(input: VpsProfileInput): VpsProfile {
  const memory = input.memoryBytes ?? null;
  let memoryTone: VpsProfile['memoryTone'] = 'ok';
  let memoryLabel = 'Low';
  if (memory !== null) {
    if (memory >= 384 * 1024 * 1024) {
      memoryTone = 'danger';
      memoryLabel = 'High process RSS';
    } else if (memory >= 192 * 1024 * 1024) {
      memoryTone = 'warn';
      memoryLabel = 'Elevated process RSS';
    }
  }

  const maxFlows = input.maxFlows ?? null;
  const activeFlows = input.activeFlows ?? 0;
  const flowUtilization =
    maxFlows && maxFlows > 0 ? Math.max(0, Math.min(1, activeFlows / maxFlows)) : null;
  const reassemblyBytes = input.maxReassemblyBytes ?? null;
  const reassemblyBudgetUpperBoundBytes =
    maxFlows && maxFlows > 0 && reassemblyBytes && reassemblyBytes > 0
      ? maxFlows * reassemblyBytes * 2
      : null;

  const degradedReasons: string[] = [];
  const captureDrops = input.captureDrops ?? 0;
  const queueDrops = input.queueDrops ?? 0;
  const enforcementErrors = input.enforcementErrors ?? 0;
  const budgetExhaustions = input.budgetExhaustions ?? 0;
  const parserTruncations = input.parserTruncations ?? 0;
  const reassemblyTruncations = input.reassemblyTruncations ?? 0;
  if (captureDrops > 0) degradedReasons.push(`${captureDrops} capture drop(s)`);
  if (queueDrops > 0) degradedReasons.push(`${queueDrops} queue drop(s)`);
  if (enforcementErrors > 0) degradedReasons.push(`${enforcementErrors} enforcement error(s)`);
  if (budgetExhaustions > 0) degradedReasons.push(`${budgetExhaustions} budget exhaustion(s)`);
  if (parserTruncations > 0) degradedReasons.push(`${parserTruncations} parser truncation(s)`);
  if (reassemblyTruncations > 0) degradedReasons.push(`${reassemblyTruncations} reassembly truncation(s)`);
  if (input.state === 'degraded') degradedReasons.push('readiness state is degraded');
  if (input.state === 'error') degradedReasons.push('capture reported an error');
  const degradedVisibility = degradedReasons.length > 0;

  const notes: string[] = [];
  if (memory !== null) {
    notes.push(
      `Current process RSS is ${formatBytes(memory)}. On a small VPS (~1 GiB RAM) keep the RSS well below the host budget so capture, TLS parsing and the console are not swapped or OOM-killed.`,
    );
  } else {
    notes.push('Current process RSS is not available yet; metrics arrive with the live status stream.');
  }
  if (maxFlows !== null) {
    notes.push(
      `Active flows ${activeFlows.toLocaleString()} of ${maxFlows.toLocaleString()} configured max_flows${
        flowUtilization !== null ? ` (${(flowUtilization * 100).toFixed(1)}% used)` : ''
      }.`,
    );
  }
  if (reassemblyBudgetUpperBoundBytes !== null) {
    notes.push(
      `Worst-case upper bound for flow reassembly buffers is ${formatBytes(reassemblyBudgetUpperBoundBytes)} ` +
        `(max_flows × max_reassembly_bytes × 2 directions). Actual use tracks active flows and observed bytes; ` +
        'lower max_flows or max_reassembly_bytes on a small VPS if RSS, budget_exhaustions or truncations rise.',
    );
  }
  if (input.queueCapacity) {
    notes.push(
      `Capture queue capacity is ${input.queueCapacity.toLocaleString()} frames; full queues drop frames and increment capture_drops instead of growing memory.`,
    );
  }
  if (input.eventCapacity) {
    notes.push(
      `Event history is bounded to ${input.eventCapacity.toLocaleString()} events${
        input.historySeconds ? ` with ${input.historySeconds}s of rate history` : ''
      }; finalized flow records and metrics stay bounded.`,
    );
  }
  if (degradedVisibility) {
    notes.push(
      'Degraded visibility: dropped or truncated samples mean classifications and policy previews can miss traffic. Reduce load, narrow capture scope, or raise bounded limits deliberately.',
    );
  }

  let severity: VpsProfile['severity'] = 'ok';
  if (memoryTone === 'danger' || input.state === 'error' || input.state === 'degraded') severity = 'danger';
  else if (memoryTone === 'warn' || degradedVisibility || (flowUtilization !== null && flowUtilization >= 0.85)) {
    severity = 'warn';
  }

  return {
    severity,
    memoryTone,
    memoryLabel,
    flowUtilization,
    reassemblyBudgetUpperBoundBytes,
    degradedVisibility,
    degradedReasons,
    notes,
  };
}
