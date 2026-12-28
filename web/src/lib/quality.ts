export type QualitySourceKind = 'demo' | 'live' | 'synthetic' | 'lab' | 'unlabeled' | 'other';

export interface QualityCounts {
  tp: number | null;
  fp: number | null;
  tn: number | null;
  fn: number | null;
}

export interface QualityMetrics {
  counts: QualityCounts;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  precisionComputed: boolean;
  recallComputed: boolean;
  f1Computed: boolean;
  sessions: number | null;
  flows: number | null;
}

export interface QualityItem {
  label: string;
  detail: string | null;
}

export interface QualityFamilyRow {
  family: string;
  counts: QualityCounts;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  /** Human-readable detail for schemas whose family rows are not confusion matrices (e.g. Axion lab). */
  note: string | null;
}

export interface QualitySummary {
  source: QualitySourceKind;
  sourceRaw: string | null;
  sourceLabel: string;
  sourceBadge: 'demo' | 'ok' | 'accent' | 'info' | 'warn' | 'danger';
  sourceRecognized: boolean;
  warnings: string[];
  baseline: QualityMetrics;
  candidate: QualityMetrics;
  baselineFamilies: QualityFamilyRow[];
  candidateFamilies: QualityFamilyRow[];
  misses: QualityItem[];
  falseAlarms: QualityItem[];
}

type JsonObject = Record<string, unknown>;

function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function asNumber(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Number(value);
    if (Number.isFinite(parsed)) return parsed;
  }
  return null;
}

function normalizeSource(raw: string | null): {
  source: QualitySourceKind;
  sourceLabel: string;
  sourceBadge: QualitySummary['sourceBadge'];
  sourceRecognized: boolean;
  warning: string | null;
} {
  if (!raw || !raw.trim()) {
    return {
      source: 'unlabeled',
      sourceLabel: 'Unlabeled data source',
      sourceBadge: 'danger',
      sourceRecognized: false,
      warning: 'Data source is unlabeled. Label summaries as demo, live, synthetic or lab before drawing conclusions.',
    };
  }
  const text = raw.trim();
  const lower = text.toLowerCase();
  if (lower.includes('demo')) {
    return { source: 'demo', sourceLabel: 'Demo data', sourceBadge: 'demo', sourceRecognized: true, warning: null };
  }
  if (lower.includes('live') || lower.includes('production') || lower.includes('field')) {
    return { source: 'live', sourceLabel: 'Live data', sourceBadge: 'ok', sourceRecognized: true, warning: null };
  }
  if (lower.includes('synthetic') || lower.includes('fixture') || lower.includes('simulated')) {
    return { source: 'synthetic', sourceLabel: 'Synthetic data', sourceBadge: 'info', sourceRecognized: true, warning: null };
  }
  if (lower.includes('lab') || lower.includes('laboratory')) {
    return { source: 'lab', sourceLabel: 'Lab data', sourceBadge: 'accent', sourceRecognized: true, warning: null };
  }
  return {
    source: 'other',
    sourceLabel: `Other source: ${text}`,
    sourceBadge: 'warn',
    sourceRecognized: false,
    warning: `Data source "${text}" is not one of the recognised labels (demo, live, synthetic, lab).`,
  };
}

function findSource(root: JsonObject): string | null {
  const directKeys = [
    'source',
    'data_source',
    'dataset_source',
    'origin',
    'evaluation_source',
    'result_source',
    'label',
  ];
  for (const key of directKeys) {
    const value = root[key];
    if (typeof value === 'string' && value.trim()) return value;
  }
  const dataset = root.dataset;
  if (typeof dataset === 'string' && dataset.trim()) return dataset;
  if (isObject(dataset)) {
    for (const key of ['source', 'label', 'type', 'kind', 'name']) {
      const value = dataset[key];
      if (typeof value === 'string' && value.trim()) return value;
    }
  }
  for (const container of ['meta', 'metadata', 'labels', 'provenance', 'evaluation', 'report']) {
    const nested = root[container];
    if (!isObject(nested)) continue;
    for (const key of ['source', 'data_source', 'dataset_source', 'origin', 'label']) {
      const value = nested[key];
      if (typeof value === 'string' && value.trim()) return value;
    }
  }
  return null;
}

function metricObjects(obj: unknown): JsonObject[] {
  if (!isObject(obj)) return [];
  const list: JsonObject[] = [obj];
  for (const key of ['metrics', 'overall', 'summary', 'results']) {
    if (isObject(obj[key])) list.push(obj[key] as JsonObject);
  }
  return list;
}

function pickFromObjects(objects: JsonObject[], keys: string[]): number | null {
  for (const obj of objects) {
    for (const key of keys) {
      if (key in obj) {
        const value = asNumber(obj[key]);
        if (value !== null) return value;
      }
    }
  }
  return null;
}

function parseCounts(objects: JsonObject[]): QualityCounts {
  const countContainers: JsonObject[] = [];
  for (const obj of objects) {
    for (const key of ['confusion_matrix', 'confusion', 'confusion_counts', 'counts', 'matrix']) {
      const value = obj[key];
      if (isObject(value)) countContainers.push(value);
    }
  }
  countContainers.push(...objects);
  const pick = (aliases: string[]): number | null => {
    for (const container of countContainers) {
      const lowerMap = new Map<string, unknown>();
      for (const [key, value] of Object.entries(container)) lowerMap.set(key.toLowerCase(), value);
      for (const alias of aliases) {
        const value = lowerMap.get(alias);
        const num = asNumber(value);
        if (num !== null) return num;
      }
    }
    return null;
  };
  return {
    tp: pick(['tp', 'true_positive', 'true_positives']),
    fp: pick(['fp', 'false_positive', 'false_positives']),
    tn: pick(['tn', 'true_negative', 'true_negatives']),
    fn: pick(['fn', 'false_negative', 'false_negatives']),
  };
}

function normalizeRatio(value: number | null): number | null {
  if (value === null || !Number.isFinite(value) || value < 0) return null;
  if (value <= 1) return value;
  if (value <= 100) return value / 100;
  return null;
}

function ratioOrNull(numerator: number | null, denominator: number | null): number | null {
  if (numerator === null || denominator === null) return null;
  if (denominator <= 0) return null;
  return numerator / denominator;
}

function parseMetrics(obj: unknown): QualityMetrics {
  const objects = metricObjects(obj);
  const counts = parseCounts(objects);
  const providedPrecision = normalizeRatio(pickFromObjects(objects, ['precision']));
  const providedRecall = normalizeRatio(pickFromObjects(objects, ['recall', 'tpr', 'true_positive_rate']));
  const providedF1 = normalizeRatio(pickFromObjects(objects, ['f1', 'f1_score', 'f1score']));

  const precisionFromCounts = ratioOrNull(counts.tp, counts.tp !== null && counts.fp !== null ? counts.tp + counts.fp : null);
  const recallFromCounts = ratioOrNull(counts.tp, counts.tp !== null && counts.fn !== null ? counts.tp + counts.fn : null);
  const f1FromCounts = (() => {
    if (precisionFromCounts === null || recallFromCounts === null) return null;
    const sum = precisionFromCounts + recallFromCounts;
    return sum > 0 ? (2 * precisionFromCounts * recallFromCounts) / sum : null;
  })();

  const precision = providedPrecision ?? precisionFromCounts;
  const recall = providedRecall ?? recallFromCounts;
  const computedF1 = (() => {
    if (precision === null || recall === null) return null;
    const sum = precision + recall;
    return sum > 0 ? (2 * precision * recall) / sum : null;
  })();
  const f1 = providedF1 ?? computedF1 ?? f1FromCounts;

  return {
    counts,
    precision,
    recall,
    f1,
    precisionComputed: providedPrecision === null && precision !== null,
    recallComputed: providedRecall === null && recall !== null,
    f1Computed: providedF1 === null && f1 !== null,
    sessions: pickFromObjects(objects, ['sessions', 'total_sessions', 'sessions_total']),
    flows: pickFromObjects(objects, ['flows', 'total_flows', 'flows_total']),
  };
}

function parseFamilies(obj: unknown): QualityFamilyRow[] {
  if (!isObject(obj)) return [];
  const objects = metricObjects(obj);
  let source: unknown = null;
  for (const container of objects) {
    for (const key of ['confusion_matrices', 'families', 'by_family', 'family_metrics', 'per_family']) {
      const value = container[key];
      if (value && (Array.isArray(value) || isObject(value))) {
        source = value;
        break;
      }
    }
    if (source) break;
  }
  if (!source) return [];
  const entries: { family: string; value: JsonObject }[] = [];
  if (Array.isArray(source)) {
    for (const item of source) {
      if (!isObject(item)) continue;
      const family = item.family ?? item.protocol ?? item.name ?? item.id;
      if (typeof family === 'string' && family.trim()) {
        entries.push({ family: family.trim(), value: item });
      }
    }
  } else if (isObject(source)) {
    const looksLikeSingleMatrix =
      ['tp', 'fp', 'tn', 'fn'].some((key) => key in source) ||
      ['TP', 'FP', 'TN', 'FN'].some((key) => key in source);
    if (!looksLikeSingleMatrix) {
      for (const [family, value] of Object.entries(source)) {
        if (isObject(value)) entries.push({ family, value });
      }
    }
  }
  return entries.map(({ family, value }) => {
    const metrics = parseMetrics(value);
    return {
      family,
      counts: metrics.counts,
      precision: metrics.precision,
      recall: metrics.recall,
      f1: metrics.f1,
      note: null,
    };
  });
}

function firstString(obj: JsonObject, keys: string[]): string | null {
  for (const key of keys) {
    const value = obj[key];
    if (typeof value === 'string' && value.trim()) return value.trim();
    if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  }
  return null;
}

function normalizeQualityItems(value: unknown): QualityItem[] {
  if (!Array.isArray(value)) return [];
  return value.map((item) => {
    if (typeof item === 'string') return { label: item, detail: null };
    if (!isObject(item)) return { label: String(item), detail: null };
    const id = firstString(item, ['session_id', 'sessionId', 'id', 'case', 'case_id', 'name', 'scenario', 'flow_id', 'flowId', 'key']);
    const expected = firstString(item, ['expected', 'expected_protocol', 'expected_label', 'truth', 'ground_truth']);
    const predicted = firstString(item, ['predicted', 'predicted_protocol', 'prediction', 'actual', 'observed']);
    const protocol = firstString(item, ['protocol', 'family', 'category']);
    const parts: string[] = [];
    if (id) parts.push(id);
    if (protocol) parts.push(protocol);
    if (expected && predicted) parts.push(`${expected} → ${predicted}`);
    else if (predicted) parts.push(predicted);
    if (parts.length === 0) {
      const truncated = JSON.stringify(item);
      parts.push(truncated.length > 140 ? `${truncated.slice(0, 137)}…` : truncated);
    }
    const detail =
      firstString(item, ['reason', 'detail', 'note', 'summary', 'description', 'status', 'outcome', 'limitation']) ??
      (expected || predicted ? [expected ? `expected ${expected}` : '', predicted ? `predicted ${predicted}` : ''].filter(Boolean).join(' · ') || null : null);
    return { label: parts.join(' · '), detail: detail || null };
  });
}

function listFrom(objects: (JsonObject | undefined)[], keys: string[]): unknown[] {
  for (const obj of objects) {
    if (!obj) continue;
    for (const key of keys) {
      const value = obj[key];
      if (Array.isArray(value)) return value;
    }
  }
  return [];
}

function getSide(root: JsonObject, name: 'baseline' | 'candidate'): JsonObject | undefined {
  const aliases = name === 'baseline' ? ['baseline', 'baseline_metrics', 'current'] : ['candidate', 'candidate_metrics', 'proposed'];
  for (const key of aliases) {
    if (isObject(root[key])) return root[key] as JsonObject;
  }
  const results = root.results;
  if (isObject(results)) {
    for (const key of aliases) {
      if (isObject(results[key])) return results[key] as JsonObject;
    }
  }
  return undefined;
}

interface LabFamilyStats {
  total: number;
  expected_protocol_present: number;
  client_success: number;
  origin_success: number;
  unintended_block: number;
}

function labHostEntries(root: JsonObject): [string, JsonObject][] {
  const hosts = root.hosts;
  if (!isObject(hosts)) return [];
  return Object.entries(hosts).filter(
    (entry): entry is [string, JsonObject] => isObject(entry[1]) && isObject(entry[1].evaluations),
  );
}

function isLabSummary(root: JsonObject): boolean {
  const hosts = labHostEntries(root);
  if (hosts.length === 0) return false;
  return hosts.every(([, host]) => {
    const ev = host.evaluations as JsonObject;
    return isObject(ev.binary_default_block) || isObject(ev.families);
  });
}

function sumLabFamilyStats(hosts: [string, JsonObject][]): Record<string, LabFamilyStats> {
  const out: Record<string, LabFamilyStats> = {};
  for (const [, host] of hosts) {
    const ev = host.evaluations as JsonObject;
    const families = ev.families;
    if (!isObject(families)) continue;
    for (const [family, raw] of Object.entries(families)) {
      if (!isObject(raw)) continue;
      const row = out[family] ?? {
        total: 0,
        expected_protocol_present: 0,
        client_success: 0,
        origin_success: 0,
        unintended_block: 0,
      };
      for (const key of Object.keys(row) as (keyof LabFamilyStats)[]) {
        row[key] += asNumber(raw[key]) ?? 0;
      }
      out[family] = row;
    }
  }
  return out;
}

function labFamilyRow(family: string, stats: LabFamilyStats): QualityFamilyRow {
  return {
    family,
    counts: { tp: null, fp: null, tn: null, fn: null },
    precision: null,
    recall: null,
    f1: null,
    note: `expected finding ${stats.expected_protocol_present}/${stats.total} · client ok ${stats.client_success} · origin ok ${stats.origin_success} · unintended blocks ${stats.unintended_block}`,
  };
}

function sumLabHostMatrix(hosts: [string, JsonObject][]): QualityCounts {
  const out = { tp: 0, fp: 0, tn: 0, fn: 0 };
  for (const [, host] of hosts) {
    const ev = host.evaluations as JsonObject;
    const matrix = ev.binary_default_block;
    if (!isObject(matrix)) continue;
    out.tp += asNumber(matrix.tp) ?? 0;
    out.fp += asNumber(matrix.fp) ?? 0;
    out.tn += asNumber(matrix.tn) ?? 0;
    out.fn += asNumber(matrix.fn) ?? 0;
  }
  return out;
}

function labMetricsFromCounts(counts: QualityCounts, flows: number | null): QualityMetrics {
  return parseMetrics({ confusion_matrix: counts, flows });
}

export function formatQualityRatio(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return 'insufficient data';
  return `${(Math.max(0, Math.min(1, value)) * 100).toFixed(1)}%`;
}

export function formatQualityCount(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '—';
  return String(Math.round(value));
}

export function parseQualitySummary(input: string | unknown): { summary: QualitySummary | null; errors: string[] } {
  let root: unknown = input;
  if (typeof input === 'string') {
    try {
      root = JSON.parse(input);
    } catch (err) {
      return {
        summary: null,
        errors: [`Could not parse JSON: ${err instanceof Error ? err.message : 'invalid JSON'}`],
      };
    }
  }
  if (!isObject(root)) {
    return { summary: null, errors: ['Evaluation summary must be a JSON object.'] };
  }
  const labSchema = isLabSummary(root);
  const baselineObj = getSide(root, 'baseline');
  const candidateObj = getSide(root, 'candidate');
  if (!labSchema && !baselineObj && !candidateObj) {
    return {
      summary: null,
      errors: ['No baseline or candidate metrics were found in the summary JSON.'],
    };
  }

  const warnings: string[] = [];
  if (labSchema) {
    const hosts = labHostEntries(root);
    const rawSource = findSource(root) ?? 'lab';
    const source = normalizeSource(rawSource);
    if (source.warning) warnings.push(source.warning);
    if (findSource(root) === null) {
      warnings.push('Source label inferred as lab from the Axion two-VPS summary schema.');
    }
    warnings.push(
      `Parsed Axion two-VPS lab summary: aggregated ${hosts.length} host(s) of real controlled lab sessions; bounded sample, not Internet-wide accuracy.`,
    );
    const exactCases = hosts.reduce((sum, [, host]) => sum + (asNumber(host.case_count) ?? 0), 0);
    const hostFamilies = sumLabFamilyStats(hosts);
    const candidateFamilies = Object.entries(hostFamilies)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([family, stats]) => labFamilyRow(family, stats));

    let candidateCounts = sumLabHostMatrix(hosts);
    let baselineCounts: QualityCounts | null = null;
    let baselineFamilyRows: QualityFamilyRow[] = [];
    const comparison = root.baseline_comparison;
    if (isObject(comparison)) {
      if (isObject(comparison.confusion)) {
        const confusion = comparison.confusion;
        if (isObject(confusion.baseline)) {
          baselineCounts = parseCounts([{ confusion_matrix: confusion.baseline }]);
        }
        if (isObject(confusion.candidate)) {
          candidateCounts = parseCounts([{ confusion_matrix: confusion.candidate }]);
        }
      }
      if (isObject(comparison.families)) {
        const rows: QualityFamilyRow[] = [];
        for (const [family, raw] of Object.entries(comparison.families)) {
          if (!isObject(raw) || !isObject(raw.baseline)) continue;
          const base = raw.baseline;
          rows.push(
            labFamilyRow(family, {
              total: asNumber(base.total) ?? 0,
              expected_protocol_present: asNumber(base.expected_protocol_present) ?? 0,
              client_success: asNumber(base.client_success) ?? 0,
              origin_success: asNumber(base.origin_success) ?? 0,
              unintended_block: asNumber(base.unintended_block) ?? 0,
            }),
          );
        }
        baselineFamilyRows = rows.sort((a, b) => a.family.localeCompare(b.family));
      }
    }
    if (!baselineCounts) warnings.push('No baseline metrics were present in the summary.');
    const regressions = Array.isArray(root.regressions) ? root.regressions : [];
    const falseAlarmKinds = new Set(['unintended_auto_block', 'false_positive', 'false_alarm']);
    const regressionsAsItems = regressions.map((item) => {
      if (!isObject(item)) return item;
      return {
        ...item,
        reason: item.reason ?? item.reproduction ?? item.kind,
        note: item.kind ? String(item.kind).replaceAll('_', ' ') : item.note,
      };
    });
    const misses = normalizeQualityItems(
      regressionsAsItems.filter((item) => {
        if (!isObject(item)) return true;
        const kind = typeof item.kind === 'string' ? item.kind : '';
        return !falseAlarmKinds.has(kind);
      }),
    );
    const falseAlarms = normalizeQualityItems(
      regressionsAsItems.filter((item) => {
        if (!isObject(item)) return false;
        const kind = typeof item.kind === 'string' ? item.kind : '';
        return falseAlarmKinds.has(kind);
      }),
    );
    return {
      errors: [],
      summary: {
        source: source.source,
        sourceRaw: rawSource,
        sourceLabel: source.sourceLabel,
        sourceBadge: source.sourceBadge,
        sourceRecognized: source.sourceRecognized,
        warnings,
        baseline: baselineCounts
          ? labMetricsFromCounts(baselineCounts, null)
          : parseMetrics(undefined),
        candidate: labMetricsFromCounts(candidateCounts, exactCases > 0 ? exactCases : null),
        baselineFamilies: baselineFamilyRows,
        candidateFamilies,
        misses,
        falseAlarms,
      },
    };
  }

  const rawSource = findSource(root);
  const source = normalizeSource(rawSource);
  if (source.warning) warnings.push(source.warning);
  if (!baselineObj) warnings.push('No baseline metrics were present in the summary.');
  if (!candidateObj) warnings.push('No candidate metrics were present in the summary.');

  const metricsSource = isObject(root.candidate) ? root.candidate : undefined;
  const misses = normalizeQualityItems(
    listFrom([candidateObj, baselineObj, root, metricsSource], [
      'misses',
      'false_negatives',
      'missed',
      'false_negative_cases',
      'missed_positives',
    ]),
  );
  const falseAlarms = normalizeQualityItems(
    listFrom([candidateObj, baselineObj, root, metricsSource], [
      'false_alarms',
      'false_positives',
      'false_alarm_cases',
      'false_positive_cases',
      'false_alarms_cases',
    ]),
  );

  return {
    errors: [],
    summary: {
      source: source.source,
      sourceRaw: rawSource,
      sourceLabel: source.sourceLabel,
      sourceBadge: source.sourceBadge,
      sourceRecognized: source.sourceRecognized,
      warnings,
      baseline: parseMetrics(baselineObj),
      candidate: parseMetrics(candidateObj),
      baselineFamilies: parseFamilies(baselineObj),
      candidateFamilies: parseFamilies(candidateObj),
      misses,
      falseAlarms,
    },
  };
}
