export const comparisonLabels = {
  match: 'Exact matches',
  confirmed_axion_discrepancy: 'Confirmed Axion discrepancies',
  reference_engine_disagreement: 'Reference-engine disagreements',
  unsupported_field: 'Unsupported fields',
  expected_semantic_difference: 'Expected differences',
  invalid_or_incomplete_capture: 'Invalid or incomplete captures',
  test_execution_failure: 'Test execution failures',
} as const;

export type ComparisonOutcome = keyof typeof comparisonLabels;
export const comparisonOutcomes = Object.keys(comparisonLabels) as ComparisonOutcome[];
export const COMPATIBILITY_MAX_BYTES = 2 * 1024 * 1024;

interface FieldSummary {
  protocol: string;
  field: string;
  counts: Partial<Record<ComparisonOutcome, number>>;
}

interface CorpusEntry {
  id: string;
  source_repository: string;
  commit: string;
  path: string;
  sha256: string;
  license: string;
  limitations: string[];
  protocols?: string[];
  redistribution?: string;
  reference_versions?: Record<string, string>;
}

interface Regression {
  fixture: string;
  protocol: string;
  field: string;
  engine: string;
  previous: ComparisonOutcome;
  current: ComparisonOutcome;
  minimum_matches?: number;
  observed_matches?: number;
}

export interface CompatibilityReport {
  schema_version: 1;
  report_type: 'axion-parser-compatibility';
  sanitized: true;
  generated_at: string;
  engines: Record<string, string>;
  corpus: CorpusEntry[];
  fields: FieldSummary[];
  regressions: Regression[];
  baseline?: { label: string; reviewed_at: string } | null;
  totals?: Partial<Record<ComparisonOutcome, number>>;
}

function record(value: unknown, allowed?: readonly string[]): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).every((key) => !allowed || allowed.includes(key));
}

function boundedString(value: unknown, max = 256): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= max &&
    !/[\u0000-\u001F\u007F\u202A-\u202E\u2066-\u2069]/u.test(value);
}

function stringList(value: unknown) {
  return Array.isArray(value) && value.length <= 32 && value.every((item) => boundedString(item));
}

function versions(value: unknown) {
  return record(value) && Object.keys(value).length <= 16 &&
    Object.entries(value).every(([name, version]) => /^[a-z0-9_-]{1,32}$/i.test(name) && boundedString(version));
}

function count(value: unknown) {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= 1_000_000_000;
}

function utcDate(value: unknown) {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)$/.test(value) &&
    Number.isFinite(Date.parse(value));
}

function field(value: unknown) {
  return record(value, ['protocol', 'field', 'counts']) &&
    boundedString(value.protocol, 64) && boundedString(value.field, 128) &&
    record(value.counts, comparisonOutcomes) && Object.values(value.counts).every(count);
}

function corpusEntry(value: unknown) {
  return record(value, ['id', 'source_repository', 'commit', 'path', 'sha256', 'license', 'limitations', 'protocols', 'redistribution', 'reference_versions']) &&
    boundedString(value.id, 128) && boundedString(value.source_repository) && boundedString(value.commit, 64) &&
    boundedString(value.path, 512) && boundedString(value.license, 128) &&
    typeof value.sha256 === 'string' && /^[a-f0-9]{64}$/i.test(value.sha256) &&
    stringList(value.limitations) && (value.protocols === undefined || stringList(value.protocols)) &&
    (value.redistribution === undefined || boundedString(value.redistribution)) &&
    (value.reference_versions === undefined || versions(value.reference_versions));
}

function outcome(value: unknown): value is ComparisonOutcome {
  return comparisonOutcomes.some((entry) => entry === value);
}

function regression(value: unknown) {
  return record(value, ['fixture', 'protocol', 'field', 'engine', 'previous', 'current', 'minimum_matches', 'observed_matches']) &&
    boundedString(value.fixture, 128) && boundedString(value.protocol, 64) && boundedString(value.field, 128) &&
    boundedString(value.engine, 64) && outcome(value.previous) && outcome(value.current) &&
    (value.minimum_matches === undefined || count(value.minimum_matches)) &&
    (value.observed_matches === undefined || count(value.observed_matches));
}

function baseline(value: unknown) {
  return value == null || (record(value, ['label', 'reviewed_at']) && boundedString(value.label) && utcDate(value.reviewed_at));
}

export function parseCompatibilityReport(json: string): CompatibilityReport {
  if (new TextEncoder().encode(json).byteLength > COMPATIBILITY_MAX_BYTES) {
    throw new Error('Select a sanitized report no larger than 2 MiB.');
  }
  let value: unknown;
  try {
    value = JSON.parse(json);
  } catch {
    throw new Error('The report is not valid JSON.');
  }
  if (!record(value, ['schema_version', 'report_type', 'sanitized', 'generated_at', 'engines', 'corpus', 'fields', 'regressions', 'baseline', 'totals']) ||
      value.schema_version !== 1 || value.report_type !== 'axion-parser-compatibility' || value.sanitized !== true) {
    throw new Error('Select a sanitized Axion parser compatibility report (schema version 1).');
  }
  if (!utcDate(value.generated_at) || !versions(value.engines) || !baseline(value.baseline) ||
      !Array.isArray(value.fields) || value.fields.length > 1024 || !value.fields.every(field) ||
      !Array.isArray(value.corpus) || value.corpus.length > 512 || !value.corpus.every(corpusEntry) ||
      !Array.isArray(value.regressions) || value.regressions.length > 1024 || !value.regressions.every(regression)) {
    throw new Error('The compatibility report has invalid or unsupported entries.');
  }
  const report = value as unknown as CompatibilityReport;
  if (value.totals !== undefined) {
    const totals = comparisonTotals(report);
    if (!record(value.totals, comparisonOutcomes) ||
        comparisonOutcomes.some((key) => (report.totals?.[key] ?? 0) !== totals[key])) {
      throw new Error('The report totals do not match its field summaries.');
    }
  }
  return report;
}

export function comparisonTotals(report: CompatibilityReport) {
  const totals = Object.fromEntries(comparisonOutcomes.map((outcome) => [outcome, 0])) as Record<ComparisonOutcome, number>;
  for (const field of report.fields) {
    for (const outcome of comparisonOutcomes) totals[outcome] += field.counts[outcome] ?? 0;
  }
  return totals;
}

export function addCompatibilityRun(history: CompatibilityReport[], report: CompatibilityReport) {
  return [report, ...history].slice(0, 6);
}
