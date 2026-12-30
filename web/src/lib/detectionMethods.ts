import type { DetectionEvent, ProtocolRegistryEntry } from './types';

export interface DetectionMethodCategory {
  protocol: string;
  category: string;
}

/**
 * Pair each detected method with its finding category. Findings are the source
 * of truth; legacy events fall back to registry categories and event-level
 * categories when a single category is present.
 */
export function detectionMethodCategories(
  event: Pick<DetectionEvent, 'findings' | 'protocols' | 'categories'>,
  registry: ProtocolRegistryEntry[] = [],
): DetectionMethodCategory[] {
  const registryCategories = new Map(registry.map((entry) => [entry.id, entry.category]));
  const entries: DetectionMethodCategory[] = [];
  const seen = new Set<string>();

  function add(protocol: string, explicitCategory?: string) {
    if (!protocol) return;
    const category = (explicitCategory || registryCategories.get(protocol) || '').trim();
    const key = `${protocol}\u0000${category}`;
    if (seen.has(key)) return;
    seen.add(key);
    entries.push({ protocol, category });
  }

  for (const finding of event.findings ?? []) {
    add(finding.protocol, finding.category);
  }
  if (entries.length === 0) {
    const eventCategories = event.categories ?? [];
    const onlyCategory = eventCategories.length === 1 ? eventCategories[0] : undefined;
    for (const protocol of event.protocols ?? []) {
      add(protocol, onlyCategory);
    }
  }
  if (entries.some((entry) => !entry.category) && (event.categories ?? []).length === 1) {
    const onlyCategory = event.categories[0];
    for (const entry of entries) {
      if (!entry.category) entry.category = onlyCategory;
    }
  }
  return entries;
}
