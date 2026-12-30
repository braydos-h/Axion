import { describe, expect, it } from 'vitest';
import rawSnapshot from '../../data/release.snapshot.json';
import repoMeta from '#lib/content/generated/repo.json';
import rawReleaseData from '#lib/content/generated/release-data.json';
import {
  buildVerifyCommands,
  compareVersions,
  formatBytes,
  formatCheckedLabel,
  formatDateLong,
  formatDateShort,
  formatExactBytes,
  getBuildSelection,
  isDevelopmentAhead,
  normalizeRelease,
  normalizeReleaseData,
  parseVersion,
  releaseModel,
  releaseSummary,
  sanitizePlainSummary,
  validateAssetUrl
} from '#lib/content/releases';

function snapshotModel() {
  return normalizeReleaseData({
    source: 'snapshot',
    checkedAt: rawSnapshot.asOf,
    releases: [rawSnapshot.release]
  });
}

function asset(tag: string, name: string, size = 1234) {
  return {
    name,
    size,
    browser_download_url: `https://github.com/braydos-h/Axion/releases/download/${tag}/${name}`
  };
}

function release(overrides: Record<string, unknown> = {}) {
  const tag = (overrides.tag_name as string) ?? 'v2.0.0';
  return {
    tag_name: tag,
    name: `Axion ${tag}`,
    published_at: '2026-12-20T10:00:00Z',
    html_url: `https://github.com/braydos-h/Axion/releases/tag/${tag}`,
    prerelease: false,
    draft: false,
    assets: [
      asset(tag, `axion-${tag}-linux-x86_64.tar.gz`, 1000),
      asset(tag, `axion-${tag}-linux-aarch64.tar.gz`, 2000),
      asset(tag, 'SHA256SUMS', 199)
    ],
    ...overrides
  };
}

describe('release data normalization', () => {
  it('normalizes the bundled snapshot and labels its check date', () => {
    const model = snapshotModel();
    expect(model.source).toBe('snapshot');
    expect(model.failed).toBe(false);
    expect(model.checkedAt).toBe('2026-12-30');
    expect(model.checkedLabel).toBe('30 Dec 2026, 00:00 UTC');
    expect(model.releases).toHaveLength(1);
    expect(model.stable).toHaveLength(1);
    expect(model.prereleases).toHaveLength(0);
    expect(model.latestStable?.tag).toBe('v2.4.0');
    expect(model.latestStable?.version).toBe('2.4.0');
    expect(model.latestStable?.publishedAt).toBe('2026-12-30T08:07:18Z');
    expect(model.latestStable?.assets.map((item) => item.name)).toEqual([
      'install.sh',
      'manifest.json',
      'manifest.json.sig',
      'SHA256SUMS',
      'axion-v2.4.0-linux-x86_64.tar.gz',
      'axion-v2.4.0-linux-aarch64.tar.gz'
    ]);
    expect(model.latestStable?.assets.find((item) => item.name === 'axion-v2.4.0-linux-x86_64.tar.gz')?.size).toBe(8013401);
    expect(model.latestStable?.checksums?.name).toBe('SHA256SUMS');
    expect(model.truncated).toBe(false);

    // Generated build data uses the committed live release refresh and must match.
    expect(rawReleaseData.source).toBe('live');
    expect(releaseModel.latestStable?.tag).toBe('v2.4.0');
    expect(releaseModel.source).toBe('live');
    expect(releaseModel.releases).toHaveLength(5);
  });

  it('validates both architectures and builds exact verification commands', () => {
    const model = snapshotModel();
    const latest = model.latestStable!;

    const x86 = getBuildSelection(latest, 'x86_64');
    expect(x86.archive).toMatchObject({
      name: 'axion-v2.4.0-linux-x86_64.tar.gz',
      size: 8013401,
      url: 'https://github.com/braydos-h/Axion/releases/download/v2.4.0/axion-v2.4.0-linux-x86_64.tar.gz'
    });
    expect(x86.manifest?.url).toMatch(/\/v2\.4\.0\/SHA256SUMS$/);
    const x86Commands = buildVerifyCommands(latest.tag, 'x86_64', true);
    expect(x86Commands.archiveName).toBe('axion-v2.4.0-linux-x86_64.tar.gz');
    expect(x86Commands.expectedCheckLine).toBe('axion-v2.4.0-linux-x86_64.tar.gz: OK');
    expect(x86Commands.verified).toBe(true);
    expect(x86Commands.commands).toBe(
      "archive='axion-v2.4.0-linux-x86_64.tar.gz'\nawk -v name=\"$archive\" '$2 == name {print}' SHA256SUMS | sha256sum --check - &&\n  tar -xzf \"$archive\" &&\n  ./axion demo"
    );

    const arm = getBuildSelection(latest, 'aarch64');
    expect(arm.archive?.name).toBe('axion-v2.4.0-linux-aarch64.tar.gz');
    expect(arm.archive?.size).toBe(7559790);
    const armCommands = buildVerifyCommands(latest.tag, 'aarch64', true);
    expect(armCommands.archiveName).toBe('axion-v2.4.0-linux-aarch64.tar.gz');
    expect(armCommands.expectedCheckLine).toBe('axion-v2.4.0-linux-aarch64.tar.gz: OK');
    expect(armCommands.commands).toContain("archive='axion-v2.4.0-linux-aarch64.tar.gz'");
    expect(armCommands.commands).not.toContain('x86_64');
  });

  it('handles a missing archive and missing checksum manifest safely', () => {
    const raw = release({
      tag_name: 'v2.0.0',
      assets: [asset('v2.0.0', 'axion-v2.0.0-linux-x86_64.tar.gz', 1000)]
    });
    const model = normalizeReleaseData({ source: 'live', checkedAt: '2026-12-20T10:00:00Z', releases: [raw] });
    const rel = model.latestStable!;
    expect(rel.tag).toBe('v2.0.0');
    expect(getBuildSelection(rel, 'x86_64').archive?.name).toBe('axion-v2.0.0-linux-x86_64.tar.gz');
    expect(getBuildSelection(rel, 'aarch64').archive).toBeNull();
    expect(rel.checksums).toBeNull();
    expect(getBuildSelection(rel, 'x86_64').manifest).toBeNull();

    const commands = buildVerifyCommands('v2.0.0', 'x86_64', false);
    expect(commands.verified).toBe(false);
    expect(commands.expectedCheckLine).toBe('');
    expect(commands.commands).toBe("tar -xzf 'axion-v2.0.0-linux-x86_64.tar.gz' &&\n  ./axion demo");
    expect(commands.commands).not.toContain('SHA256SUMS');
    expect(commands.commands).not.toContain('sha256sum');
    expect(() => buildVerifyCommands('v2.0.0; rm -rf /', 'x86_64', true)).toThrow();
  });

  it('separates drafts, pre-releases and stable releases newest first', () => {
    const model = normalizeReleaseData({
      source: 'live',
      checkedAt: '2026-12-21T12:30:00Z',
      releases: [
        release({ tag_name: 'v1.0.0', published_at: '2026-12-01T00:00:00Z' }),
        release({ tag_name: 'v2.0.0-rc.1', prerelease: true, published_at: '2026-12-25T00:00:00Z' }),
        release({ tag_name: 'v9.9.9', draft: true, published_at: '2026-12-26T00:00:00Z' }),
        release({ tag_name: 'v1.5.0', published_at: '2026-12-10T00:00:00Z' })
      ]
    });
    expect(model.source).toBe('live');
    expect(model.checkedLabel).toBe('21 Dec 2026, 12:30 UTC');
    expect(model.releases.map((item) => item.tag)).toEqual(['v2.0.0-rc.1', 'v1.5.0', 'v1.0.0']);
    expect(model.stable.map((item) => item.tag)).toEqual(['v1.5.0', 'v1.0.0']);
    expect(model.prereleases.map((item) => item.tag)).toEqual(['v2.0.0-rc.1']);
    expect(model.latestStable?.tag).toBe('v1.5.0');
    expect(model.releases.some((item) => item.tag === 'v9.9.9')).toBe(false);

    // Pre-release only list leaves latestStable empty.
    const preOnly = normalizeReleaseData({
      source: 'live',
      checkedAt: '2026-12-21T12:30:00Z',
      releases: [release({ tag_name: 'v3.0.0-beta.1', prerelease: true })]
    });
    expect(preOnly.stable).toHaveLength(0);
    expect(preOnly.latestStable).toBeNull();
    expect(preOnly.prereleases).toHaveLength(1);
    expect(preOnly.failed).toBe(false);
  });

  it('handles one release, empty lists and malformed data gracefully', () => {
    const one = snapshotModel();
    expect(one.releases).toHaveLength(1);
    expect(one.stable).toHaveLength(1);

    const empty = normalizeReleaseData({ source: 'live', checkedAt: '2026-12-21T00:00:00Z', releases: [] });
    expect(empty.failed).toBe(false);
    expect(empty.releases).toEqual([]);
    expect(empty.stable).toEqual([]);
    expect(empty.latestStable).toBeNull();

    for (const malformed of [null, undefined, 'oops', {}, { releases: 'nope' }, { source: 'live' }]) {
      const model = normalizeReleaseData(malformed);
      expect(model.failed).toBe(true);
      expect(model.source).toBe('fallback');
      expect(model.releases).toEqual([]);
      expect(model.latestStable).toBeNull();
    }

    // A list containing only invalid entries degrades to an empty valid list, not a crash.
    const invalidOnly = normalizeReleaseData({
      source: 'snapshot',
      checkedAt: '2026-12-19',
      releases: [{ tag_name: 'not-a-tag' }, null, { tag_name: 'v1.0.0', draft: true }]
    });
    expect(invalidOnly.failed).toBe(false);
    expect(invalidOnly.releases).toEqual([]);
  });

  it('rejects untrusted tags, names, URLs and asset names', () => {
    const malicious = {
      tag_name: 'v7.7.7',
      name: '<script>alert(1)</script>',
      published_at: 'not-a-date',
      html_url: 'https://evil.example/releases/tag/v7.7.7',
      prerelease: false,
      draft: false,
      body: '<script>alert(1)</script> **Notes** [link](https://evil.example) ' + 'x'.repeat(400),
      assets: [
        asset('v7.7.7', 'axion-v7.7.7-linux-x86_64.tar.gz'),
        { name: 'axion-v7.7.7-linux-aarch64.tar.gz', size: 10, browser_download_url: 'https://github.com/evil/Axion/releases/download/v7.7.7/axion-v7.7.7-linux-aarch64.tar.gz' },
        { name: 'axion-v1.9.0-linux-x86_64.tar.gz', size: 10, browser_download_url: 'https://github.com/braydos-h/Axion/releases/download/v7.7.7/axion-v1.9.0-linux-x86_64.tar.gz' },
        { name: '../evil.tar.gz', size: 10, browser_download_url: 'https://github.com/braydos-h/Axion/releases/download/v7.7.7/../evil.tar.gz' },
        { name: 'SHA256SUMS', size: 'huge', browser_download_url: 'http://github.com/braydos-h/Axion/releases/download/v7.7.7/SHA256SUMS' }
      ]
    };
    const normalized = normalizeRelease(malicious)!;
    expect(normalized.name).toBe('Axion v7.7.7');
    expect(normalized.htmlUrl).toBe('https://github.com/braydos-h/Axion/releases/tag/v7.7.7');
    expect(normalized.publishedAt).toBe('');
    expect(normalized.assets.map((item) => item.name)).toEqual(['axion-v7.7.7-linux-x86_64.tar.gz']);
    expect(normalized.checksums).toBeNull();
    expect(normalized.summary).not.toContain('<script>');
    expect(normalized.summary).not.toContain('**');
    expect(normalized.summary.length).toBeLessThanOrEqual(280);
    expect(normalized.summary).toContain('Notes');

    expect(normalizeRelease({ ...release(), tag_name: 'v2.0.0; rm -rf /' })).toBeNull();
    expect(normalizeRelease({ ...release(), draft: true })).toBeNull();
    expect(validateAssetUrl('javascript:alert(1)', 'v2.0.0', 'SHA256SUMS')).toBeNull();
    expect(validateAssetUrl('https://github.com/other/Axion/releases/download/v2.0.0/SHA256SUMS', 'v2.0.0', 'SHA256SUMS')).toBeNull();
    expect(validateAssetUrl('https://github.com/braydos-h/Axion/releases/download/v1.0.0/SHA256SUMS', 'v2.0.0', 'SHA256SUMS')).toBeNull();
    expect(validateAssetUrl('https://github.com/braydos-h/Axion/releases/download/v2.0.0/other', 'v2.0.0', 'SHA256SUMS')).toBeNull();
  });

  it('deduplicates repeated tags and keeps curated/plain summaries bounded', () => {
    const model = normalizeReleaseData({
      source: 'live',
      checkedAt: '2026-12-21T00:00:00Z',
      releases: [release({ tag_name: 'v2.0.0' }), release({ tag_name: 'v2.0.0' })]
    });
    expect(model.releases).toHaveLength(1);
    expect(sanitizePlainSummary('  **Hello**   [world](https://x)  ')).toBe('Hello world');
    expect(sanitizePlainSummary('a'.repeat(400), 100)).toHaveLength(100);
    expect(sanitizePlainSummary(123)).toBe('');
    expect(releaseSummary('v1.0.0', null)).toContain('First production release');
    expect(releaseSummary('v7.7.7', 'Some live notes')).toBe('Some live notes');
    expect(releaseSummary('v7.7.7', '')).toContain('See the GitHub release');
  });

  it('formats sizes, dates and checked timestamps deterministically', () => {
    expect(formatBytes(199)).toBe('199 B');
    expect(formatBytes(4440959)).toBe('4.24 MiB');
    expect(formatBytes(4225869)).toBe('4.03 MiB');
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(null)).toBe('Size not supplied');
    expect(formatExactBytes(4440959)).toBe('4,440,959 bytes');
    expect(formatDateLong('2026-12-18T02:22:36Z')).toBe('18 Dec 2026');
    expect(formatDateShort('2026-12-18T02:22:36Z')).toBe('18 Dec 2026');
    expect(formatDateShort('bad')).toBe('Date not supplied');
    expect(formatCheckedLabel('bad')).toBe('check date not recorded');
  });

  it('compares development versions against the published release', () => {
    expect(parseVersion('v1.2.3')).toEqual({ major: 1, minor: 2, patch: 3, prerelease: null });
    expect(parseVersion('nope')).toBeNull();
    expect(compareVersions('1.2.0', 'v1.0.0')).toBeGreaterThan(0);
    expect(compareVersions('v1.0.0', 'v1.0.0')).toBe(0);
    expect(compareVersions('v1.0.0-rc.1', 'v1.0.0')).toBeLessThan(0);
    expect(isDevelopmentAhead('1.2.0', 'v1.0.0')).toBe(true);
    expect(isDevelopmentAhead('v1.0.0', 'v1.0.0')).toBe(false);
    expect(isDevelopmentAhead('1.0.0', 'v1.2.0')).toBe(false);
    expect(isDevelopmentAhead('1.2.0', null)).toBe(true);
    expect(repoMeta.sourceVersion).toBe('2.4.0');
    expect(repoMeta.latestStableTag).toBe('v2.4.0');
    expect(repoMeta.versionsDiffer).toBe(false);
    expect(releaseSummary('v2.0.0', null)).toContain('one-file verified installer');
    expect(releaseSummary('v2.3.0', null)).toContain('opaque-encrypted-stream');
    expect(releaseSummary('v2.4.0', null)).toContain('Managed gateway');
  });
});
