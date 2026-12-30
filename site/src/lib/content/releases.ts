import rawReleaseData from '#lib/content/generated/release-data.json';
import repoMeta from '#lib/content/generated/repo.json';

export type Arch = 'x86_64' | 'aarch64';
export const ARCHITECTURES: Arch[] = ['x86_64', 'aarch64'];

export interface ReleaseAsset {
  name: string;
  size: number | null;
  url: string;
}

export interface Release {
  tag: string;
  version: string;
  name: string;
  publishedAt: string;
  htmlUrl: string;
  prerelease: boolean;
  summary: string;
  assets: ReleaseAsset[];
  checksums: ReleaseAsset | null;
}

export interface ReleaseModel {
  source: 'snapshot' | 'live' | 'fallback';
  checkedAt: string;
  checkedLabel: string;
  snapshotNote: string;
  truncated: boolean;
  releases: Release[];
  stable: Release[];
  prereleases: Release[];
  latestStable: Release | null;
  failed: boolean;
}

export interface RawAsset {
  name?: unknown;
  size?: unknown;
  browser_download_url?: unknown;
  digest?: unknown;
}

export interface RawRelease {
  tag_name?: unknown;
  name?: unknown;
  published_at?: unknown;
  html_url?: unknown;
  prerelease?: unknown;
  draft?: unknown;
  body?: unknown;
  assets?: unknown;
}

export interface RawReleaseData {
  source?: unknown;
  checkedAt?: unknown;
  truncated?: unknown;
  snapshotNote?: unknown;
  releases?: unknown;
}

const REPO_OWNER = 'braydos-h';
const REPO_NAME = 'Axion';
const TAG_RE = /^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$/;
const ASSET_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]*$/;
const SAFE_PUBLIC_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 ._+-]*$/;

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

const KNOWN_SUMMARIES: Record<string, string> = {
  'v1.0.0':
    'First production release: the embedded Svelte 5 operator console, management API, passive capture, PCAP Lab and inline NFQUEUE enforcement.',
  'v1.1.0':
    'Maintenance release refreshing the Rust, console and CI toolchain; configuration, CLI and runtime behaviour stay compatible with 1.0.',
  'v1.2.0':
    'Unified Network Intelligence: optional read-only Pi-hole v6 DNS integration, DNS-to-flow correlation and a new console Integrations screen.',
  'v2.0.0':
    'Prepared 2.0.0 release: hardened one-file verified installer, Quick Monitor, honest readiness with derived small-VPS guidance, structured findings, time-limited rules, endpoint policies, browser console E2E and a real-traffic lab.',
  'v2.1.0':
    'Accuracy and compatibility update: corrected JA3 GREASE filtering, JA3S/JA4/QUIC JA4, four-engine differential validation, console progressive disclosure and operational diagnostics.',
  'v2.3.0':
    'Encrypted proxy coverage and in-console updates: protocol-neutral opaque-encrypted-stream analysis for V2Ray/Xray/Shadowsocks, transport-scoped endpoint policies with counters and audit, expanded two-VPS lab evidence and a signed update checker/updater.',
  'v2.4.0':
    'Managed gateway, SQLite traffic history, passive device inventory and multi-queue NFQUEUE, with mandatory signed releases and live conntrack portability.'
};

export function isValidTag(value: string): boolean {
  return TAG_RE.test(value);
}

export function buildArchiveFilename(tag: string, arch: Arch): string {
  return `axion-${tag}-linux-${arch}.tar.gz`;
}

export function parseVersion(value: string): { major: number; minor: number; patch: number; prerelease: string | null } | null {
  const match = String(value ?? '')
    .trim()
    .replace(/^v/i, '')
    .match(/^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$/);
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] ?? null
  };
}

export function compareVersions(a: string, b: string): number {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  if (!pa || !pb) return 0;
  for (const key of ['major', 'minor', 'patch'] as const) {
    if (pa[key] !== pb[key]) return pa[key] - pb[key];
  }
  if (pa.prerelease && !pb.prerelease) return -1;
  if (!pa.prerelease && pb.prerelease) return 1;
  if (pa.prerelease && pb.prerelease) return pa.prerelease.localeCompare(pb.prerelease, 'en');
  return 0;
}

export function isDevelopmentAhead(sourceVersion: string, releaseTag: string | null | undefined): boolean {
  if (!releaseTag) return true;
  const source = parseVersion(sourceVersion);
  const release = parseVersion(releaseTag);
  if (!source || !release) return false;
  return compareVersions(sourceVersion, releaseTag) > 0;
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) return 'Size not supplied';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ['KiB', 'MiB', 'GiB'];
  let value = bytes;
  let unitIndex = -1;
  do {
    value /= 1024;
    unitIndex += 1;
  } while (value >= 1024 && unitIndex < units.length - 1);
  const rounded = value >= 100 ? value.toFixed(0) : value.toFixed(2);
  return `${Number(rounded)} ${units[unitIndex]}`;
}

export function formatExactBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) return '';
  return `${Math.round(bytes).toLocaleString('en-US')} bytes`;
}

function parseDate(value: string): Date | null {
  if (!value) return null;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  return date;
}

export function formatDateShort(iso: string): string {
  const date = parseDate(iso);
  if (!date) return 'Date not supplied';
  return `${String(date.getUTCDate()).padStart(2, '0')} ${MONTHS[date.getUTCMonth()]} ${date.getUTCFullYear()}`;
}

export function formatDateLong(iso: string): string {
  const date = parseDate(iso);
  if (!date) return 'Date not supplied';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getUTCDate()} ${MONTHS[date.getUTCMonth()]} ${date.getUTCFullYear()}`;
}

export function formatCheckedLabel(checkedAt: string): string {
  const date = parseDate(checkedAt);
  if (!date) return 'check date not recorded';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getUTCDate()} ${MONTHS[date.getUTCMonth()]} ${date.getUTCFullYear()}, ${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())} UTC`;
}

export function sanitizePlainSummary(raw: unknown, maxLength = 280): string {
  if (typeof raw !== 'string') return '';
  let text = raw
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
    .replace(/<[^>]*>/g, ' ')
    .replace(/^#{1,6}\s+/gm, '')
    .replace(/^\s*[-*+]\s+/gm, '')
    .replace(/[`*_~]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
  if (!text) return '';
  if (text.length > maxLength) {
    text = `${text.slice(0, maxLength - 1).replace(/[\s,.;:-]+$/, '')}…`;
  }
  return text;
}

export function releaseSummary(tag: string, rawBody: unknown): string {
  const known = KNOWN_SUMMARIES[tag];
  if (known) return known;
  const fromBody = sanitizePlainSummary(rawBody);
  if (fromBody) return fromBody;
  return 'See the GitHub release for the full notes and asset details.';
}

export function validateAssetUrl(rawUrl: unknown, tag: string, name: string): string | null {
  if (typeof rawUrl !== 'string' || !rawUrl) return null;
  if (!ASSET_NAME_RE.test(name) || name.includes('..')) return null;
  try {
    const url = new URL(rawUrl);
    if (url.protocol !== 'https:') return null;
    if (url.hostname !== 'github.com') return null;
    if (url.username || url.password || url.search || url.hash) return null;
    const prefix = `/${REPO_OWNER}/${REPO_NAME}/releases/download/${tag}/`;
    if (!url.pathname.startsWith(prefix)) return null;
    const remainder = url.pathname.slice(prefix.length);
    if (remainder.includes('/')) return null;
    let decoded: string;
    try {
      decoded = decodeURIComponent(remainder);
    } catch {
      return null;
    }
    if (decoded !== name) return null;
    if (!url.pathname.endsWith(`/${name}`)) return null;
    return url.toString();
  } catch {
    return null;
  }
}

function normalizeAsset(raw: RawAsset, tag: string): ReleaseAsset | null {
  if (!raw || typeof raw !== 'object') return null;
  const name = typeof raw.name === 'string' ? raw.name : '';
  if (!name) return null;
  const allowed =
    name === 'SHA256SUMS' ||
    name === 'install.sh' ||
    name === 'manifest.json' ||
    name === 'manifest.json.sig' ||
    name === buildArchiveFilename(tag, 'x86_64') ||
    name === buildArchiveFilename(tag, 'aarch64');
  if (!allowed) return null;
  const url = validateAssetUrl(raw.browser_download_url, tag, name);
  if (!url) return null;
  const size =
    typeof raw.size === 'number' && Number.isFinite(raw.size) && raw.size >= 0 ? Math.round(raw.size) : null;
  return { name, size, url };
}

function validateReleaseHtmlUrl(raw: unknown, tag: string): string {
  const canonical = `${repoMeta.links.releases}/tag/${tag}`;
  if (typeof raw !== 'string') return canonical;
  try {
    const url = new URL(raw);
    if (
      url.protocol === 'https:' &&
      url.hostname === 'github.com' &&
      url.pathname === `/${REPO_OWNER}/${REPO_NAME}/releases/tag/${tag}` &&
      !url.search &&
      !url.hash
    ) {
      return url.toString();
    }
  } catch {
    // fall through
  }
  return canonical;
}

function validateReleaseName(raw: unknown, tag: string): string {
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (trimmed && trimmed.length <= 120 && SAFE_PUBLIC_NAME_RE.test(trimmed)) return trimmed;
  }
  return `Axion ${tag}`;
}

export function normalizeRelease(raw: RawRelease): Release | null {
  if (!raw || typeof raw !== 'object') return null;
  if (raw.draft === true) return null;
  const tag = typeof raw.tag_name === 'string' ? raw.tag_name.trim() : '';
  if (!isValidTag(tag)) return null;
  const publishedAt =
    typeof raw.published_at === 'string' && parseDate(raw.published_at) ? raw.published_at : '';
  const rawAssets = Array.isArray(raw.assets) ? (raw.assets as RawAsset[]) : [];
  const assets: ReleaseAsset[] = [];
  const seen = new Set<string>();
  for (const item of rawAssets) {
    const asset = normalizeAsset(item, tag);
    if (!asset || seen.has(asset.name)) continue;
    seen.add(asset.name);
    assets.push(asset);
  }
  const order = [
    'install.sh',
    'manifest.json',
    'manifest.json.sig',
    'SHA256SUMS',
    buildArchiveFilename(tag, 'x86_64'),
    buildArchiveFilename(tag, 'aarch64')
  ];
  assets.sort((a, b) => order.indexOf(a.name) - order.indexOf(b.name));
  const checksums = assets.find((asset) => asset.name === 'SHA256SUMS') ?? null;
  return {
    tag,
    version: tag.replace(/^v/, ''),
    name: validateReleaseName(raw.name, tag),
    publishedAt,
    htmlUrl: validateReleaseHtmlUrl(raw.html_url, tag),
    prerelease: raw.prerelease === true,
    summary: releaseSummary(tag, raw.body),
    assets,
    checksums
  };
}

function compareReleases(a: Release, b: Release): number {
  const aTime = parseDate(a.publishedAt)?.getTime() ?? -Infinity;
  const bTime = parseDate(b.publishedAt)?.getTime() ?? -Infinity;
  if (aTime !== bTime) return bTime - aTime;
  const versionCmp = compareVersions(b.version, a.version);
  if (versionCmp !== 0) return versionCmp;
  return a.tag.localeCompare(b.tag, 'en');
}

export function emptyReleaseModel(failed = true): ReleaseModel {
  return {
    source: 'fallback',
    checkedAt: '',
    checkedLabel: 'no release data available',
    snapshotNote: '',
    truncated: false,
    releases: [],
    stable: [],
    prereleases: [],
    latestStable: null,
    failed
  };
}

export function normalizeReleaseData(raw: unknown): ReleaseModel {
  if (!raw || typeof raw !== 'object') return emptyReleaseModel(true);
  const data = raw as RawReleaseData;
  if (!Array.isArray(data.releases)) return emptyReleaseModel(true);
  const source = data.source === 'live' ? 'live' : 'snapshot';
  const checkedAt = typeof data.checkedAt === 'string' ? data.checkedAt : '';
  const releases: Release[] = [];
  const seen = new Set<string>();
  for (const item of data.releases as RawRelease[]) {
    const release = normalizeRelease(item);
    if (!release || seen.has(release.tag)) continue;
    seen.add(release.tag);
    releases.push(release);
  }
  releases.sort(compareReleases);
  const stable = releases.filter((release) => !release.prerelease);
  const prereleases = releases.filter((release) => release.prerelease);
  return {
    source,
    checkedAt,
    checkedLabel: formatCheckedLabel(checkedAt),
    snapshotNote: typeof data.snapshotNote === 'string' ? data.snapshotNote : '',
    truncated: data.truncated === true,
    releases,
    stable,
    prereleases,
    latestStable: stable[0] ?? null,
    failed: false
  };
}

export interface BuildSelection {
  arch: Arch;
  archiveName: string;
  archive: ReleaseAsset | null;
  manifest: ReleaseAsset | null;
}

export function getBuildSelection(release: Release | null, arch: Arch): BuildSelection {
  const archiveName = release ? buildArchiveFilename(release.tag, arch) : buildArchiveFilename('v0.0.0', arch);
  const archive = release?.assets.find((asset) => asset.name === archiveName) ?? null;
  const manifest = release?.checksums ?? null;
  return { arch, archiveName, archive, manifest };
}

export interface VerifyCommands {
  archiveName: string;
  commands: string;
  expectedCheckLine: string;
  verified: boolean;
}

export function buildVerifyCommands(tag: string, arch: Arch, manifestAvailable: boolean): VerifyCommands {
  if (!isValidTag(tag)) {
    throw new Error('Refusing to generate commands for an unvalidated release tag.');
  }
  const archiveName = buildArchiveFilename(tag, arch);
  if (manifestAvailable) {
    const commands = `archive='${archiveName}'
awk -v name="$archive" '$2 == name {print}' SHA256SUMS | sha256sum --check - &&
  tar -xzf "$archive" &&
  ./axion demo`;
    return { archiveName, commands, expectedCheckLine: `${archiveName}: OK`, verified: true };
  }
  const commands = `tar -xzf '${archiveName}' &&
  ./axion demo`;
  return { archiveName, commands, expectedCheckLine: '', verified: false };
}

export { SOURCE_BUILD_COMMANDS, SOURCE_INSPECT_COMMAND, DEMO_COMMAND } from './constants';
export { CONTRIBUTING_URL } from './constants';

export const releaseModel: ReleaseModel = normalizeReleaseData(rawReleaseData);
export const sourceVersion: string = repoMeta.sourceVersion;
export const sourceAheadOfRelease: boolean = isDevelopmentAhead(repoMeta.sourceVersion, releaseModel.latestStable?.tag);
