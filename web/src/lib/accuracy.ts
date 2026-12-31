import { parseQualitySummary, type QualityCounts } from './quality';

export interface EvalFlow {
  key: string; duplicate: string; session: string; browser: string; browserVersion: string | null;
  scenario: string; protocol: string | null; observed: string[] | null; evidence: string | null;
  confidence: number | null; latency: number | null; expectedDecision: string | null;
  simulatedDecision: string | null; eligible: boolean; reason: string | null;
}
export interface AccuracyRun {
  run: string; origin: string; cohort: string; version: string | null; sessions: number | null;
  completed: number | null; excludedSessions: number | null; flows: EvalFlow[]; policy: QualityCounts | null;
  source: 'browser' | 'legacy'; warnings: string[];
}
export interface Filters { browser: string; scenario: string; protocol: string; evidence: string; min: string; max: string; expectedDecision: string; observedDecision: string }
const object = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x);
const count = (x: unknown): x is number => typeof x === 'number' && Number.isSafeInteger(x) && x >= 0;
const str = (x: unknown): x is string => typeof x === 'string' && x.length > 0 && x.length <= 256;
const nullableStr = (x: unknown): x is string | null => x === null || x === undefined || str(x);
const nullableScore = (x: unknown): x is number | null => x === null || x === undefined || (typeof x === 'number' && Number.isFinite(x) && x >= 0 && x <= 1);
const id = (x: unknown): x is string => str(x) && /^[\w.:-]+$/.test(x);
const text = (x: unknown): string | null => str(x) ? x : null;

export function wilson(successes: number, total: number): [number, number] | null {
  if (!count(successes) || !count(total) || !total || successes > total) return null;
  const z = 1.959963984540054, p = successes / total, d = 1 + z * z / total;
  const c = (p + z*z/(2*total))/d, h = z*Math.sqrt(p*(1-p)/total + z*z/(4*total*total))/d;
  return [Math.max(0,c-h), Math.min(1,c+h)];
}
export function ratio(n: number, d: number): number | null { return d ? n / d : null; }

/** Index bounded origin records by the independently observed socket. */
function originRecords(session: Record<string, unknown>): Map<string, Record<string, unknown>[]> {
  const groups = new Map<string, Record<string, unknown>[]>();
  if (session.requests === undefined) return groups;
  if (!Array.isArray(session.requests) || session.requests.length > 10000) throw new Error('Invalid or oversized origin request list.');
  for (const event of session.requests) {
    if (!object(event) || event.session_id !== session.session_id || !str(event.connection_id) || !count(event.server_port) || event.server_port < 1 || event.server_port > 65535 || !count(event.status) || event.status < 100 || event.status > 599) throw new Error('Invalid origin request record.');
    const key = `${session.run_id}:${event.connection_id}:${event.server_port}`;
    const group = groups.get(key) ?? [];
    group.push(event);
    groups.set(key, group);
  }
  return groups;
}
/** Verify this specific origin socket's independently recorded protocol and response. */
function verified(protocol: string | null, events: Record<string, unknown>[]): boolean {
  if (!events.length) return false;
  return events.every(event => {
    if (!count(event.status) || event.status >= 400) return false;
    if (protocol === 'http1') return event.http_version === 'HTTP/1.1' && (event.tls_version === null || event.tls_version === undefined);
    if (protocol === 'tls') return event.tls_version === 'TLSv1.2' || event.tls_version === 'TLSv1.3';
    return false;
  });
}

export function importAccuracy(input: string): AccuracyRun {
  if (new TextEncoder().encode(input).length > 64 * 1024 * 1024) throw new Error('Report exceeds 64 MiB.');
  let root: unknown;
  try { root = JSON.parse(input); } catch { throw new Error('Report is not valid JSON.'); }
  if (!object(root)) throw new Error('Report must be a JSON object.');
  if (root.kind !== 'axion-browser-evaluation') return importLegacy(root);
  if (root.schema !== 1 || !id(root.run_id) || !str(root.cohort) || !str(root.dataset_origin) ||
      !count(root.total_sessions) || !count(root.completed_sessions) || !count(root.excluded_sessions) ||
      root.completed_sessions + root.excluded_sessions !== root.total_sessions ||
      !Array.isArray(root.sessions) || root.sessions.length !== root.total_sessions || root.sessions.length > 20000) {
    throw new Error('Invalid browser report schema or session counts.');
  }
  const seen = new Set<string>(), flows: EvalFlow[] = [], versions = new Set<string>();
  let completed = 0;
  for (const item of root.sessions) {
    if (!object(item) || item.run_id !== root.run_id || !id(item.session_id) || seen.has(item.session_id) ||
        !str(item.browser) || !str(item.scenario_id) || !['completed','unsupported','blocked','skipped','failed'].includes(String(item.status)) || !count(item.sequence) ||
        !nullableStr(item.browser_version) || !nullableStr(item.axion_version) ||
        (item.flows !== undefined && !Array.isArray(item.flows))) throw new Error('Invalid or duplicated browser session.');
    seen.add(item.session_id);
    if (item.status === 'completed') completed++;
    if (str(item.axion_version)) versions.add(item.axion_version);
    const origins = originRecords(item);
    for (const flow of (item.flows ?? []) as unknown[]) {
      if (flows.length >= 100000 || !object(flow) || !nullableStr(flow.flow_id) || !nullableStr(flow.source_capture_id) ||
          !nullableStr(flow.duplicate_group) || !nullableStr(flow.correlation_status) || !nullableStr(flow.capture_completeness) || !nullableStr(flow.policy_decision_source) || !nullableStr(flow.expected_protocol) || !nullableStr(flow.finding_evidence_strength) ||
          !nullableScore(flow.classification_confidence) ||
          !(flow.classification_time_ms === null || flow.classification_time_ms === undefined || count(flow.classification_time_ms)) ||
          !nullableStr(flow.expected_policy_outcome) || !nullableStr(flow.simulated_policy_decision) || !nullableStr(flow.exclusion_reason) ||
          !(flow.observed_protocols === null || (Array.isArray(flow.observed_protocols) && flow.observed_protocols.length <= 128 && flow.observed_protocols.every(id)))) {
        throw new Error('Invalid browser flow record or numeric range.');
      }
      const identity = str(flow.source_capture_id) && str(flow.flow_id) ? JSON.stringify([flow.source_capture_id, flow.flow_id]) : '';
      const dup = text(flow.duplicate_group) ?? '';
      const protocol = text(flow.expected_protocol);
      const eligible = !!identity && item.status === 'completed' && item.server_confirmed_outcome === true &&
        flow.correlation_status === 'matched' && flow.capture_completeness === 'complete' && !flow.exclusion_reason &&
        flow.observed_protocols !== null && verified(protocol, origins.get(dup) ?? []);
      flows.push({key: identity || `missing:${item.session_id}:${flows.length}`, duplicate: dup,
        session:item.session_id, browser:item.browser, browserVersion:text(item.browser_version), scenario:item.scenario_id,
        protocol, observed:flow.observed_protocols as string[] | null, evidence:text(flow.finding_evidence_strength),
        confidence:typeof flow.classification_confidence === 'number' ? flow.classification_confidence : null,
        latency:typeof flow.classification_time_ms === 'number' ? flow.classification_time_ms : null,
        expectedDecision:text(flow.expected_policy_outcome), simulatedDecision: flow.policy_decision_source === 'offline_simulated' ? text(flow.simulated_policy_decision) : null,
        eligible, reason:eligible ? null : (text(flow.exclusion_reason) ?? 'Missing independent labels, capture or correlation') });
    }
  }
  if (completed !== root.completed_sessions) throw new Error('Session status counts are inconsistent.');
  return {run:root.run_id, origin:root.dataset_origin, cohort:root.cohort, version:versions.size === 1 ? [...versions][0] : null,
    sessions:root.total_sessions, completed:root.completed_sessions, excludedSessions:root.excluded_sessions, flows, policy:null, source:'browser',
    warnings:['Sessions, requests and flows are different units; reuse and shared workloads can correlate observations.',
      'Offline replay policy is simulated and does not establish actual policy or enforcement.',
      ...(root.offline_loopback_override === true ? ['Offline replay overrides the default loopback bypass; this does not represent default live loopback monitoring.'] : [])]};
}
function importLegacy(root: Record<string, unknown>): AccuracyRun {
  const parsed = parseQualitySummary(root);
  if (!parsed.summary) throw new Error(parsed.errors.join(' ') || 'Unsupported laboratory report.');
  let policy: QualityCounts | null = null;
  if (object(root.hosts)) {
    const hosts=Object.values(root.hosts);
    if (hosts.length && hosts.every(h => object(h) && object(h.evaluations) && object(h.evaluations.binary_default_block) && ['tp','fp','tn','fn'].every(k => count((h.evaluations as Record<string, unknown>).binary_default_block && ((h.evaluations as Record<string, any>).binary_default_block as Record<string,unknown>)[k])))) {
      const c=parsed.summary.candidate.counts;
      if (Object.values(c).every(count)) policy=c;
    }
  }
  return {run:text(root.run_id) ?? 'Legacy report', origin:parsed.summary.sourceLabel, cohort:'Not recorded', version:null,
    sessions:parsed.summary.candidate.sessions, completed:null, excludedSessions:null, flows:[], policy, source:'legacy',
    warnings:['Legacy binary default-block metrics describe policy decisions, not protocol detection or actual enforcement.', ...parsed.summary.warnings]};
}

export function uniqueFlows(flows: EvalFlow[]) {
  const parent=new Map<string,string>(), ranks=new Map<string,number>();
  function find(k:string):string { if (!parent.has(k)) { parent.set(k,k); ranks.set(k,0); } let r=k; while(parent.get(r)!==r) r=parent.get(r)!; while(parent.get(k)!==k){const n=parent.get(k)!;parent.set(k,r);k=n;} return r; }
  function union(a:string,b:string){const x=find(a),y=find(b);if(x===y)return;const xr=ranks.get(x)!,yr=ranks.get(y)!;if(xr<yr)parent.set(x,y);else{parent.set(y,x);if(xr===yr)ranks.set(x,xr+1);}}
  for (const f of flows){find(`c:${f.key}`);if(f.duplicate) union(`c:${f.key}`,`d:${f.duplicate}`);}
  const map=new Map<string,EvalFlow>(), conflicts=new Set<string>(); let duplicates=0;
  for(const f of flows){const k=find(`c:${f.key}`), old=map.get(k); if(!old){map.set(k,f);continue;} duplicates++;
    if (old.protocol!==f.protocol || JSON.stringify(old.observed)!==JSON.stringify(f.observed) || old.eligible!==f.eligible || old.expectedDecision!==f.expectedDecision || old.simulatedDecision!==f.simulatedDecision) conflicts.add(k);
  }
  return {flows:[...map.entries()].map(([k,f])=>conflicts.has(k)?{...f,eligible:false,reason:'Conflicting duplicate observations'}:f), duplicates, conflicts:conflicts.size};
}
export function summarize(run: AccuracyRun, filter?: Filters) {
  const dedup=uniqueFlows(run.flows);
  const values=dedup.flows.filter(f=>!filter || ((!filter.browser || f.browser===filter.browser) && (!filter.scenario || f.scenario===filter.scenario) && (!filter.protocol || f.protocol===filter.protocol) && (!filter.evidence || f.evidence===filter.evidence) && (!filter.expectedDecision || f.expectedDecision===filter.expectedDecision) && (!filter.observedDecision || f.simulatedDecision===filter.observedDecision) && (!filter.min || (f.confidence!==null && f.confidence>=Number(filter.min))) && (!filter.max || (f.confidence!==null && f.confidence<=Number(filter.max)))));
  const scored=values.filter(f=>f.eligible), recognized=scored.filter(f=>f.protocol && f.observed?.includes(f.protocol)).length;
  const unclassified=scored.filter(f=>!f.observed?.length).length;
  const policy={tp:0,fp:0,tn:0,fn:0};
  const d=(s:string|null)=>s==='allow'||s==='accept'?'allow':s==='drop'||s==='reject'||s==='block'||s==='deny'?'block':null;
  for(const f of scored){const e=d(f.expectedDecision),o=d(f.simulatedDecision);if(e==='allow'&&o==='allow')policy.tn++;else if(e==='allow'&&o==='block')policy.fp++;else if(e==='block'&&o==='allow')policy.fn++;else if(e==='block'&&o==='block')policy.tp++;}
  return {values,scored,recognized,unclassified,otherOnly:scored.length-recognized-unclassified,excluded:values.length-scored.length,duplicates:dedup.duplicates,conflicts:dedup.conflicts,policy};
}

/** Only compare matching compositions; never claim causality from independent runs. */
export function compareRuns(a:AccuracyRun,b:AccuracyRun): {difference:number; baseline:number; candidate:number} | null {
  if(a.source!=='browser'||b.source!=='browser'||a.run===b.run||a.origin!==b.origin||a.cohort!==b.cohort||!a.version||!b.version)return null;
  const x=summarize(a), y=summarize(b); if(!x.scored.length||!y.scored.length)return null;
  const captures=new Set(x.values.map(f=>f.key)); const groups=new Set(x.values.map(f=>f.duplicate).filter(Boolean));
  if(y.values.some(f=>captures.has(f.key)||(f.duplicate && groups.has(f.duplicate))))return null;
  const composition=(rows:EvalFlow[])=>{const m=new Map<string,number>();for(const f of rows){if(!f.browserVersion)return null;const k=JSON.stringify([f.browser,f.browserVersion,f.scenario,f.protocol]);m.set(k,(m.get(k)||0)+1);}return JSON.stringify([...m.entries()].sort(([p],[q])=>p.localeCompare(q)));};
  const ca=composition(x.scored),cb=composition(y.scored);if(!ca||ca!==cb)return null;
  const baseline=x.recognized/x.scored.length,candidate=y.recognized/y.scored.length;
  return {baseline,candidate,difference:candidate-baseline};
}
export function csv(run:AccuracyRun, filter?: Filters) {const r=summarize(run,filter),p=run.source==='legacy' ? (run.policy ?? {tp:null,fp:null,tn:null,fn:null}) : r.policy;return `sessions,eligible,recognized,unclassified,other_only,excluded,policy_kind,policy_tp,policy_fp,policy_tn,policy_fn\n${run.sessions??''},${run.source==='legacy'?'':r.scored.length},${run.source==='legacy'?'':r.recognized},${run.source==='legacy'?'':r.unclassified},${run.source==='legacy'?'':r.otherOnly},${run.source==='legacy'?'':r.excluded},${run.source==='legacy'?'legacy_binary_default_block':'offline_simulated'},${p.tp??''},${p.fp??''},${p.tn??''},${p.fn??''}\n`;}
