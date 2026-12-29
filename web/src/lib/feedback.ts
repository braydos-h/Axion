export type FeedbackStatus = 'pending_review' | 'confirmed_false_positive' | 'dismissed';

export interface FalsePositiveFeedback {
  id: string;
  key: string;
  kind: 'event' | 'flow';
  eventId: number | null;
  flowId: number;
  createdAt: number;
  protocols: string[];
  summary: string;
  note: string;
  status: FeedbackStatus;
  reviewedAt: number | null;
}

export const FEEDBACK_STORAGE_KEY = 'axion.falsePositiveFeedback.v1';

export function feedbackCounts(items: Pick<FalsePositiveFeedback, 'status'>[]) {
  const counts = { schema_version: 1, pending_review: 0, confirmed_false_positive: 0, dismissed: 0 };
  for (const item of items) counts[item.status] += 1;
  return counts;
}

function resolveStorage(storage?: Storage | null): Storage | null {
  if (storage !== undefined) return storage;
  try {
    return typeof localStorage !== 'undefined' ? localStorage : null;
  } catch {
    return null;
  }
}

export function feedbackStatusLabel(status: FeedbackStatus | string | null | undefined): string {
  switch (status) {
    case 'pending_review':
      return 'pending review';
    case 'confirmed_false_positive':
      return 'reviewed · confirmed false positive';
    case 'dismissed':
      return 'reviewed · dismissed';
    default:
      return status ? String(status) : 'pending review';
  }
}

export function feedbackStatusTone(status: FeedbackStatus | string | null | undefined): 'warn' | 'ok' | 'neutral' {
  switch (status) {
    case 'pending_review':
      return 'warn';
    case 'confirmed_false_positive':
      return 'ok';
    case 'dismissed':
      return 'neutral';
    default:
      return 'warn';
  }
}

export function loadFeedback(storage?: Storage | null): FalsePositiveFeedback[] {
  const store = resolveStorage(storage);
  if (!store) return [];
  try {
    const raw = store.getItem(FEEDBACK_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((item): item is FalsePositiveFeedback => Boolean(item && typeof item === 'object' && typeof item.key === 'string'))
      .map((item) => ({
        ...item,
        protocols: Array.isArray(item.protocols) ? item.protocols.filter((p): p is string => typeof p === 'string') : [],
        status: item.status === 'confirmed_false_positive' || item.status === 'dismissed' ? item.status : 'pending_review',
      }));
  } catch {
    return [];
  }
}

export function saveFeedback(items: FalsePositiveFeedback[], storage?: Storage | null): void {
  const store = resolveStorage(storage);
  if (!store) return;
  try {
    store.setItem(FEEDBACK_STORAGE_KEY, JSON.stringify(items));
  } catch {
    // Storage may be full or disabled; feedback is a best-effort local note.
  }
}

export interface FeedbackInput {
  kind: 'event' | 'flow';
  eventId?: number | null;
  flowId: number;
  protocols: string[];
  summary: string;
  note?: string;
}

export function addFeedback(
  input: FeedbackInput,
  storage?: Storage | null,
  nowMs = Date.now(),
): { items: FalsePositiveFeedback[]; added: boolean; entry: FalsePositiveFeedback | null } {
  const items = loadFeedback(storage);
  const key = input.kind === 'event' ? `event:${input.eventId ?? input.flowId}` : `flow:${input.flowId}`;
  const existing = items.find((item) => item.key === key);
  if (existing) return { items, added: false, entry: existing };
  const entry: FalsePositiveFeedback = {
    id: `${key}-${nowMs}`,
    key,
    kind: input.kind,
    eventId: input.eventId ?? null,
    flowId: input.flowId,
    createdAt: nowMs,
    protocols: [...(input.protocols ?? [])],
    summary: input.summary,
    note: (input.note ?? '').trim(),
    status: 'pending_review',
    reviewedAt: null,
  };
  const next = [entry, ...items];
  saveFeedback(next, storage);
  return { items: next, added: true, entry };
}

export function updateFeedbackStatus(
  id: string,
  status: FeedbackStatus,
  storage?: Storage | null,
  nowMs = Date.now(),
): FalsePositiveFeedback[] {
  const items = loadFeedback(storage).map((item) =>
    item.id === id
      ? {
          ...item,
          status,
          reviewedAt: status === 'pending_review' ? null : nowMs,
        }
      : item,
  );
  saveFeedback(items, storage);
  return items;
}

export function removeFeedback(id: string, storage?: Storage | null): FalsePositiveFeedback[] {
  const items = loadFeedback(storage).filter((item) => item.id !== id);
  saveFeedback(items, storage);
  return items;
}
