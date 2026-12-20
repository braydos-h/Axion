export interface SearchEntry {
  g: string;
  gt: string;
  h: string;
  hid: string;
  lv: number;
  t: string;
}

export interface SearchIndex {
  version: number;
  docsVersion: string;
  entries: SearchEntry[];
}

export interface SearchResult {
  guideSlug: string;
  guideTitle: string;
  heading: string;
  headingId: string;
  level: number;
  excerpt: string;
  score: number;
  order: number;
}

export function tokenizeQuery(query: string): string[] {
  const seen = new Set<string>();
  const tokens: string[] = [];
  for (const raw of String(query ?? '').toLowerCase().trim().split(/\s+/)) {
    const token = raw.replace(/[^\p{L}\p{N}_+-]/gu, '');
    if (!token) continue;
    if (seen.has(token)) continue;
    seen.add(token);
    tokens.push(token);
    if (tokens.length >= 8) break;
  }
  return tokens;
}

function makeExcerpt(text: string, tokens: string[], queryPhrase: string): string {
  if (!text) return '';
  const lower = text.toLowerCase();
  let index = -1;
  if (queryPhrase) {
    const phraseIndex = lower.indexOf(queryPhrase);
    if (phraseIndex !== -1) index = phraseIndex;
  }
  if (index === -1) {
    for (const token of tokens) {
      const found = lower.indexOf(token);
      if (found !== -1 && (index === -1 || found < index)) index = found;
    }
  }
  if (index === -1) {
    return text.length > 170 ? `${text.slice(0, 167).replace(/\s+\S*$/, '')}…` : text;
  }
  const start = Math.max(0, index - 64);
  const end = Math.min(text.length, index + 150);
  const slice = text.slice(start, end).trim();
  const prefix = start > 0 ? '…' : '';
  const suffix = end < text.length ? '…' : '';
  return `${prefix}${slice}${suffix}`;
}

export function searchDocs(index: SearchIndex | null | undefined, query: string, limit = 12): SearchResult[] {
  if (!index || !Array.isArray(index.entries)) return [];
  const tokens = tokenizeQuery(query);
  if (tokens.length === 0) return [];
  const phrase = tokens.join(' ');
  const scored: SearchResult[] = [];

  index.entries.forEach((entry, order) => {
    const guideTitle = entry.gt.toLowerCase();
    const heading = entry.h.toLowerCase();
    const body = entry.t.toLowerCase();
    const haystack = `${guideTitle} ${heading} ${body}`;
    if (!tokens.every((token) => haystack.includes(token))) return;

    let score = 0;
    if (heading === phrase) score += 60;
    else if (heading.includes(phrase)) score += 26;
    if (guideTitle === phrase) score += 36;
    else if (guideTitle.includes(phrase)) score += 14;
    if (body.includes(phrase)) score += 10;

    for (const token of tokens) {
      if (heading === token) score += 16;
      else if (heading.includes(token)) score += 9;
      if (guideTitle.includes(token)) score += 5;
      if (body.includes(token)) score += 1;
    }

    // Prefer heading sections over guide intros slightly when scores tie.
    if (entry.hid) score += 1;

    scored.push({
      guideSlug: entry.g,
      guideTitle: entry.gt,
      heading: entry.h,
      headingId: entry.hid,
      level: entry.lv,
      excerpt: makeExcerpt(entry.t, tokens, phrase),
      score,
      order
    });
  });

  scored.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    return a.order - b.order;
  });
  return scored.slice(0, limit);
}

export function highlightParts(text: string, query: string): Array<{ text: string; match: boolean }> {
  const tokens = tokenizeQuery(query).sort((a, b) => b.length - a.length);
  if (tokens.length === 0 || !text) return [{ text, match: false }];
  const escaped = tokens.map((token) => token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  const regex = new RegExp(`(${escaped.join('|')})`, 'gi');
  const parts: Array<{ text: string; match: boolean }> = [];
  let last = 0;
  for (const match of text.matchAll(regex)) {
    const start = match.index ?? 0;
    if (start > last) parts.push({ text: text.slice(last, start), match: false });
    parts.push({ text: match[0], match: true });
    last = start + match[0].length;
  }
  if (last < text.length) parts.push({ text: text.slice(last), match: false });
  return parts.length > 0 ? parts : [{ text, match: false }];
}
