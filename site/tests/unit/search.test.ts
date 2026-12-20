import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import searchIndex from '../../static/docs/search-index.json';
import { guidesManifest } from './helpers';
import { highlightParts, searchDocs, tokenizeQuery, type SearchIndex } from '#lib/content/search';

const index = searchIndex as SearchIndex;
const generatedGuidesDir = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../src/lib/content/generated/guides'
);

describe('documentation search index', () => {
  it('contains section-level entries for every guide with valid heading anchors', () => {
    expect(index.version).toBe(1);
    expect(index.entries.length).toBeGreaterThan(100);
    const slugs = new Set(guidesManifest.guides.map((guide) => guide.slug));
    const seenGuides = new Set<string>();
    for (const entry of index.entries) {
      expect(slugs.has(entry.g), `unknown guide ${entry.g}`).toBe(true);
      seenGuides.add(entry.g);
      const guide = JSON.parse(fs.readFileSync(path.join(generatedGuidesDir, `${entry.g}.json`), 'utf8'));
      if (entry.hid) {
        expect(
          guide.toc.some((item: { id: string }) => item.id === entry.hid),
          `heading ${entry.hid} missing in ${entry.g}`
        ).toBe(true);
      } else {
        expect(entry.h).toBe(guide.title);
      }
      expect(entry.h.length).toBeGreaterThan(0);
      expect(entry.gt.length).toBeGreaterThan(0);
    }
    expect(seenGuides.size).toBe(guidesManifest.guides.length);
  });

  it('tokenizes queries and ignores punctuation and duplicates', () => {
    expect(tokenizeQuery('  Policy   PRECEDENCE ')).toEqual(['policy', 'precedence']);
    expect(tokenizeQuery('NFQUEUE, demo!')).toEqual(['nfqueue', 'demo']);
    expect(tokenizeQuery('a a a b c d e f g h i')).toHaveLength(8);
    expect(tokenizeQuery('...')).toEqual([]);
    expect(tokenizeQuery(null as unknown as string)).toEqual([]);
  });

  it('returns heading-level results with excerpts for the required queries', () => {
    const policy = searchDocs(index, 'policy precedence');
    expect(policy.length).toBeGreaterThan(0);
    expect(policy[0].guideSlug).toBe('rules');
    expect(policy[0].headingId).toBe('precedence');
    expect(policy[0].heading).toBe('Precedence');
    expect(policy[0].excerpt.toLowerCase()).toContain('policy');
    expect(policy[0].excerpt.length).toBeGreaterThan(30);

    const nfqueue = searchDocs(index, 'NFQUEUE');
    expect(nfqueue.length).toBeGreaterThan(0);
    expect(nfqueue.some((result) => ['deployment', 'console', 'architecture', 'security', 'rules'].includes(result.guideSlug))).toBe(true);
    expect(nfqueue.every((result) => result.excerpt.length > 0)).toBe(true);

    const demo = searchDocs(index, 'demo');
    expect(demo.length).toBeGreaterThan(0);
    expect(demo.some((result) => result.guideSlug === 'demos')).toBe(true);
  });

  it('requires every token and handles empty or unmatched queries', () => {
    expect(searchDocs(index, '')).toEqual([]);
    expect(searchDocs(index, '   ')).toEqual([]);
    expect(searchDocs(null, 'NFQUEUE')).toEqual([]);
    expect(searchDocs(index, 'quantum-flux-capacitor')).toEqual([]);
    const both = searchDocs(index, 'quic initial');
    expect(both.length).toBeGreaterThan(0);
    expect(both.every((r) => /quic/i.test(`${r.heading} ${r.excerpt}`) || /initial/i.test(`${r.heading} ${r.excerpt}`))).toBe(true);
    expect(searchDocs(index, 'NFQUEUE', 3).length).toBeLessThanOrEqual(3);
  });

  it('splits excerpt text into safe highlight parts', () => {
    const parts = highlightParts('Proxy confidence and proxy threshold', 'proxy');
    expect(parts.map((part) => part.text).join('')).toBe('Proxy confidence and proxy threshold');
    expect(parts.filter((part) => part.match).map((part) => part.text)).toEqual(['Proxy', 'proxy']);
    expect(highlightParts('No match', '')).toEqual([{ text: 'No match', match: false }]);
    const safe = highlightParts('Use a<b>c', '<b>');
    expect(safe.map((part) => part.text).join('')).toBe('Use a<b>c');
    expect(safe.filter((part) => part.match).map((part) => part.text)).toEqual(['b']);
  });
});
