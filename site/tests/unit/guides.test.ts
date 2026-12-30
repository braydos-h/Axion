import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  adjacentGuides,
  docsIndexPath,
  docsReleaseMismatch,
  docsRevision,
  getGuide,
  groupedGuides,
  guides,
  guidePath
} from '#lib/content/guides';
import { basePath } from '#lib/config/site';
import repoMeta from '#lib/content/generated/repo.json';
import { guidesManifest, siteRoot } from './helpers';

const guideDir = path.join(siteRoot, 'src/lib/content/generated/guides');
const guideRecords = fs
  .readdirSync(guideDir)
  .filter((name) => name.endsWith('.json'))
  .map((name) => JSON.parse(fs.readFileSync(path.join(guideDir, name), 'utf8')));

describe('documentation guide preparation', () => {
  it('includes every baseline guide plus current-checkout additions', () => {
    expect(guides).toHaveLength(21);
    const files = guides.map((guide) => guide.file);
    for (const baseline of [
      'CONSOLE.md',
      'DEMOS.md',
      'ARCHITECTURE.md',
      'DETECTION.md',
      'RULES.md',
      'DEPLOYMENT.md',
      'SECURITY.md',
      'UPGRADING.md',
      'API.md',
      'TESTING.md',
      'DEVELOPMENT.md',
      'RELEASING.md'
    ]) {
      expect(files).toContain(baseline);
    }
    expect(files).toContain('INTEGRATIONS.md');
    expect(files).toContain('WIREGUARD.md');
    expect(files).toContain('COMPATIBILITY.md');
    expect(files).toContain('RELEASE_NOTES_v1.2.0.md');
    expect(files).toContain('RELEASE_NOTES_v2.0.0.md');
    expect(files).not.toContain('GATEWAY.md');
    expect(files).toContain('HISTORY.md');
    expect(files).not.toContain('DEVICES.md');
    expect(files).toContain('BENCHMARKS.md');
    expect(files).toContain('RELEASE_NOTES_v2.4.0.md');
    expect(files).toContain('RELEASE_NOTES_v2.3.0.md');
    expect(files).not.toContain('AXION_2_PROGRESS.md');
    const sourceFiles = fs
      .readdirSync(path.resolve(siteRoot, '../docs'))
      .filter((name) => name.endsWith('.md') && name !== 'AXION_2_PROGRESS.md');
    expect(guides).toHaveLength(sourceFiles.length);
    expect(guidesManifest.guides.map((g: { slug: string }) => g.slug)).toEqual(guides.map((g) => g.slug));
  });

  it('groups guides and provides stable slugs, paths, and neighbours', () => {
    expect(groupedGuides().map((entry) => entry.group.id)).toEqual([
      'start',
      'understand',
      'operate',
      'integrate',
      'release'
    ]);
    expect(getGuide('rules')?.slug).toBe('rules');
    expect(getGuide('integrations')?.group).toBe('operate');
    expect(getGuide('wireguard')?.group).toBe('operate');
    expect(getGuide('compatibility')?.group).toBe('integrate');
    expect(adjacentGuides('compatibility').previous?.slug).toBe('testing');
    expect(getGuide('release-notes-v1-2-0')?.title).toContain('v1.2.0');
    expect(getGuide('release-notes-v2-0-0')?.title).toContain('v2.0.0');
    expect(getGuide('release-notes-v2-4-0')?.title).toContain('v2.4.0');
    expect(getGuide('release-notes-v2-3-0')?.title).toContain('v2.3.0');
    expect(getGuide('missing-guide')).toBeUndefined();
    expect(guidePath('api')).toBe(`${basePath}/docs/api/`);
    expect(guidePath('rules', 'precedence')).toBe(`${basePath}/docs/rules/#precedence`);
    expect(docsIndexPath()).toBe(`${basePath}/docs/`);
    expect(adjacentGuides('console').previous).toBeNull();
    expect(adjacentGuides('console').next?.slug).toBe('demos');
    expect(adjacentGuides('rules').previous?.slug).toBe('detection');
    expect(adjacentGuides('rules').next?.slug).toBe('deployment');
    expect(adjacentGuides('release-notes-v1-2-0').next).toBeNull();
    for (const guide of guides) {
      expect(guide.slug).toMatch(/^[a-z0-9-]+$/);
      expect(guide.description.length).toBeGreaterThan(20);
      expect(guide.sourceUrl).toBe(`https://github.com/braydos-h/Axion/blob/main/docs/${guide.file}`);
    }
  });

  it('labels the docs revision and matches the current published release tag', () => {
    expect(docsRevision.version).toBe('2.4.0');
    expect(docsRevision.ref).toBe('main');
    expect(docsRevision.label).toContain('2.4.0');
    expect(repoMeta.sourceVersion).toBe('2.4.0');
    expect(repoMeta.latestStableTag).toBe('v2.4.0');
    expect(docsReleaseMismatch.differs).toBe(false);
    expect(docsReleaseMismatch.releaseTag).toBe('v2.4.0');
    expect(docsReleaseMismatch.releaseDocsUrl).toBe('https://github.com/braydos-h/Axion/tree/v2.4.0/docs');
    expect(docsReleaseMismatch.docsVersion).toBe('2.4.0');
  });

  it('renders sanitized HTML with anchored headings, safe links and preserved code/tables/images', () => {
    const prefix = basePath;
    expect(guideRecords).toHaveLength(21);
    for (const guide of guideRecords) {
      expect(guide.title.length).toBeGreaterThan(2);
      expect(guide.html.length).toBeGreaterThan(200);
      expect(guide.toc.length).toBeGreaterThan(0);
      expect(guide.html).not.toMatch(/<script/i);
      expect(guide.html).not.toMatch(/javascript:/i);
      expect(guide.html).not.toMatch(/data:text\/html/i);
      expect(guide.html).not.toMatch(/<iframe/i);

      // Heading ids are unique and every TOC entry has a matching id.
      const ids = [...guide.html.matchAll(/<h[234] id="([^"]+)"/g)].map((match) => match[1]);
      expect(new Set(ids).size).toBe(ids.length);
      for (const item of guide.toc) {
        expect(ids).toContain(item.id);
        expect(guide.html).toContain(`href="#${item.id}"`);
      }

      // Internal and rewritten links resolve to allowed schemes / base-prefixed site paths.
      for (const match of guide.html.matchAll(/<a [^>]*href="([^"]+)"/g)) {
        const href = match[1].replace(/&amp;/g, '&');
        const allowed =
          href.startsWith('#') ||
          href.startsWith('https://') ||
          href.startsWith('http://127.0.0.1') ||
          href.startsWith('http://localhost') ||
          href.startsWith('mailto:') ||
          (prefix ? href.startsWith(`${prefix}/`) : href.startsWith('/'));
        expect(allowed, `${guide.slug}: ${href}`).toBe(true);
        if (!/^https?:\/\//i.test(href)) {
          expect(href).not.toMatch(/\.md(?:#|$)/);
        }
      }

      // Images are the allowed console assets with explicit dimensions / lazy loading.
      for (const match of guide.html.matchAll(/<img [^>]*>/g)) {
        expect(match[0]).toContain('loading="lazy"');
        expect(match[0]).toContain('width="1440"');
        expect(match[0]).toContain('height="1000"');
        expect(match[0]).toMatch(/alt="[^"]+"/);
        expect(match[0]).toContain(`src="${prefix}/console/console-`);
      }
    }
  });

  it('preserves fenced code languages, tables, and rewrites relative links correctly', () => {
    const consoleGuide = guideRecords.find((guide) => guide.slug === 'console');
    expect(consoleGuide.html).toContain('data-lang="bash"');
    expect(consoleGuide.html).toContain('<span class="code-lang">bash</span>');
    expect(consoleGuide.html).toContain('tabindex="0"');
    expect(consoleGuide.html).toContain(`href="${basePath}/docs/api/#authentication-and-safety-model"`);
    expect(consoleGuide.html.match(/<img /g)).toHaveLength(5);
    expect(consoleGuide.html).toContain('Am I seeing traffic?');
    expect(consoleGuide.html).toContain('small-VPS');
    expect(consoleGuide.html).toMatch(/two-VPS lab\s+summary schema/);

    const rules = guideRecords.find((guide) => guide.slug === 'rules');
    expect(rules.html).toContain('data-lang="toml"');
    expect(rules.html).toContain('class="table-wrap"');
    expect(rules.html).toContain('role="region"');
    expect(rules.html).toContain('id="precedence"');
    expect(rules.html).toContain('expires_ms');
    expect(rules.html).toContain('Time-limited rules and temporary allow exceptions');

    const security = guideRecords.find((guide) => guide.slug === 'security');
    expect(security.html).toContain(
      'href="https://github.com/braydos-h/Axion/blob/main/SECURITY.md"'
    );
    expect(security.html).toContain('/var/lib/axion-install-backups');
    expect(security.html).toContain('webhook');
    expect(security.html).toContain('getrandom');

    const deploymentGuide = guideRecords.find((guide) => guide.slug === 'deployment');
    expect(deploymentGuide.html).toContain('/var/lib/axion-nft');
    expect(deploymentGuide.html).toContain('tcp dport');
    const api = guideRecords.find((guide) => guide.slug === 'api');
    expect(api.html).toContain('&lt;api.token&gt;');
    expect(api.html).not.toContain('<api.token>');
    expect(api.html).toContain('data-lang="json"');
    const compatibility = guideRecords.find((guide) => guide.slug === 'compatibility');
    expect(compatibility.html).toContain('id="measured-field-comparisons"');
    expect(compatibility.html).toContain(`href="${basePath}/docs/testing/#offline-parser-compatibility"`);
  });
});
