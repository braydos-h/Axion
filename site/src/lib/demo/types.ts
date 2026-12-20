export type Action = 'ALLOW' | 'MONITOR' | 'LOG' | 'DROP';
export type StepId = 'traffic' | 'evidence' | 'policy' | 'effect';
export type ScenarioId =
  | 'normal-https'
  | 'socks5-proxy'
  | 'http-connect'
  | 'vless-trojan'
  | 'dns-http'
  | 'traffic-enforcement'
  | 'mixed-traffic';
export type ProfileId = 'default' | 'inspection' | 'enforcement' | 'mixed';
export type CompareProfile = 'inspection' | 'enforcement';

export const STEP_IDS: StepId[] = ['traffic', 'evidence', 'policy', 'effect'];
export const STEP_LABELS: Record<StepId, string> = {
  traffic: 'Traffic',
  evidence: 'Evidence',
  policy: 'Policy',
  effect: 'Network effect'
};

export interface FixtureInfo {
  file: string;
  transport: string;
  client: string;
  server: string;
  frames: number;
  protocol: string;
  observation: string;
  fields: string[];
  proxyScore: number | null;
  limitation: string;
  capturedFrameBytes: number[];
  fragmentOffsetsBytes?: number[];
}

export interface HttpRequestFacts {
  method: string;
  target: string;
  host: string;
  version: string;
}

export interface FlowFacts {
  proxyScore: number | null;
  protocols: string[];
  categories: string[];
  categoryScores: Record<string, number>;
  ports: number[];
  sni: string | null;
  securityScore: number;
}

export interface Flow {
  id: string;
  fixtureFile: string;
  fixture: FixtureInfo;
  label: string;
  shortLabel: string;
  observation: string;
  protocol: string;
  requestedTarget?: string;
  sni?: string;
  dnsName?: string;
  dnsQtype?: string;
  http?: HttpRequestFacts;
  facts: FlowFacts;
  expectedAction: Action;
  expectedMatchedRule: string | null;
  blocked: false;
  /** Action + rule computed from the built-in demo profile. */
  action: Action;
  matchedRule: string | null;
  trace: import('./profiles').PolicyTrace;
  compareTrace?: import('./profiles').PolicyTrace;
}

export interface Scenario {
  id: ScenarioId;
  number: string;
  order: number;
  title: string;
  railLabel: string;
  profileId: ProfileId;
  profileLabel: string;
  tagline: string;
  description: string;
  flows: Flow[];
  isMultiFlow: boolean;
  supportsCompareHttp: boolean;
  supportsFilters: boolean;
  whatToNotice: string;
}

export const STEP_ORDER: StepId[] = ['traffic', 'evidence', 'policy', 'effect'];

export function nextStep(step: StepId): StepId | null {
  const index = STEP_ORDER.indexOf(step);
  return index >= 0 && index < STEP_ORDER.length - 1 ? STEP_ORDER[index + 1] : null;
}

export function previousStep(step: StepId): StepId | null {
  const index = STEP_ORDER.indexOf(step);
  return index > 0 ? STEP_ORDER[index - 1] : null;
}

export function stepIndex(step: StepId): number {
  return STEP_ORDER.indexOf(step) + 1;
}
