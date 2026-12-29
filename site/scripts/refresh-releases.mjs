#!/usr/bin/env node
/**
 * Explicit release metadata refresh from the public GitHub Releases API.
 *
 *   npm run refresh:releases
 *
 * Writes data/releases.json only after the response validates (repository,
 * release shape, tag format, asset names/URLs). On timeout, rate limit or any
 * validation error the script exits non-zero and leaves existing data (or the
 * offline snapshot fallback) untouched. Regular builds and tests never call
 * GitHub.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteRoot = path.resolve(__dirname, '..');
const dataDir = path.join(siteRoot, 'data');
const outputPath = process.env.AXION_RELEASES_OUTPUT
  ? path.resolve(process.env.AXION_RELEASES_OUTPUT)
  : path.join(dataDir, 'releases.json');

const OWNER = 'braydos-h';
const REPO = 'Axion';
const API_BASE = (process.env.AXION_GITHUB_API_BASE ?? 'https://api.github.com').replace(/\/+$/, '');
const API_LATEST = `${API_BASE}/repos/${OWNER}/${REPO}/releases/latest`;
const API_LIST = `${API_BASE}/repos/${OWNER}/${REPO}/releases?per_page=30`;
const TIMEOUT_MS = 10_000;
const TAG_RE = /^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$/;
const ASSET_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]*$/;

function fail(message) {
  console.error(`[refresh-releases] ${message}`);
  console.error('[refresh-releases] No changes written. The build continues to use the validated offline snapshot.');
  process.exit(1);
}

async function fetchJson(url) {
  let response;
  try {
    response = await fetch(url, {
      headers: {
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'axion-site-release-refresh'
      },
      signal: AbortSignal.timeout(TIMEOUT_MS)
    });
  } catch (error) {
    fail(`Request failed for ${url}: ${error.message}`);
  }
  if (!response.ok) {
    const remaining = response.headers.get('x-ratelimit-remaining');
    fail(`GitHub API returned HTTP ${response.status} for ${url}${remaining !== null ? ` (rate limit remaining: ${remaining})` : ''}.`);
  }
  try {
    return { data: await response.json(), link: response.headers.get('link') ?? '' };
  } catch (error) {
    fail(`Invalid JSON from ${url}: ${error.message}`);
  }
}

function validateRelease(raw) {
  if (!raw || typeof raw !== 'object') fail('Release entry is not an object.');
  if (raw.draft === true) return null;
  const tag = String(raw.tag_name ?? '');
  if (!TAG_RE.test(tag)) fail(`Unexpected release tag format: ${tag}`);
  const htmlUrl = String(raw.html_url ?? '');
  if (!htmlUrl.startsWith(`https://github.com/${OWNER}/${REPO}/releases/tag/${tag}`)) {
    fail(`Release ${tag} html_url does not match ${OWNER}/${REPO}.`);
  }
  const apiUrl = String(raw.url ?? '');
  if (apiUrl && !apiUrl.startsWith(`https://api.github.com/repos/${OWNER}/${REPO}/releases/`)) {
    fail(`Release ${tag} API URL does not match ${OWNER}/${REPO}.`);
  }
  if (!Array.isArray(raw.assets)) fail(`Release ${tag} has no assets array.`);
  const expectedPrefix = `https://github.com/${OWNER}/${REPO}/releases/download/${tag}/`;
  const assets = [];
  for (const asset of raw.assets) {
    if (!asset || typeof asset !== 'object') continue;
    const name = String(asset.name ?? '');
    const url = String(asset.browser_download_url ?? '');
    if (!ASSET_NAME_RE.test(name)) fail(`Release ${tag} has an invalid asset name.`);
    if (!url.startsWith(expectedPrefix)) fail(`Release ${tag} asset ${name} has an unexpected download URL.`);
    const allowed =
      name === 'SHA256SUMS' ||
      name === 'install.sh' ||
      name === 'manifest.json' ||
      name === 'manifest.json.sig' ||
      name === `axion-${tag}-linux-x86_64.tar.gz` ||
      name === `axion-${tag}-linux-aarch64.tar.gz`;
    if (!allowed) continue;
    const size = typeof asset.size === 'number' && Number.isFinite(asset.size) && asset.size >= 0 ? Math.round(asset.size) : null;
    assets.push({ name, size, browser_download_url: url });
  }
  return {
    tag_name: tag,
    name: typeof raw.name === 'string' ? raw.name.slice(0, 120) : `Axion ${tag}`,
    published_at: typeof raw.published_at === 'string' ? raw.published_at : '',
    html_url: htmlUrl,
    prerelease: raw.prerelease === true,
    draft: false,
    ...(typeof raw.body === 'string' ? { body: raw.body.slice(0, 8000) } : {}),
    assets
  };
}

console.log('[refresh-releases] Fetching release data from GitHub…');
const [latestResult, listResult] = await Promise.all([fetchJson(API_LATEST), fetchJson(API_LIST)]);

if (!Array.isArray(listResult.data)) fail('Release list response was not an array.');
const rawByTag = new Map();
for (const item of listResult.data) {
  if (item && typeof item === 'object' && typeof item.tag_name === 'string') rawByTag.set(item.tag_name, item);
}
if (latestResult.data && typeof latestResult.data === 'object' && typeof latestResult.data.tag_name === 'string') {
  rawByTag.set(latestResult.data.tag_name, latestResult.data);
}

const releases = [];
for (const raw of rawByTag.values()) {
  const release = validateRelease(raw);
  if (release) releases.push(release);
}
const stable = releases.filter((release) => !release.prerelease);
const truncated = /rel="next"/.test(listResult.link) || listResult.data.length >= 30;

if (rawByTag.size === 0) {
  console.warn('[refresh-releases] GitHub returned no releases; writing an empty live list (the site will show its empty state).');
}

const payload = {
  source: 'live',
  fetchedAt: new Date().toISOString(),
  repository: `https://github.com/${OWNER}/${REPO}`,
  truncated,
  releases
};

fs.mkdirSync(dataDir, { recursive: true });
const tempPath = `${outputPath}.tmp`;
fs.writeFileSync(tempPath, `${JSON.stringify(payload, null, 2)}\n`);
fs.renameSync(tempPath, outputPath);

console.log(
  `[refresh-releases] Wrote data/releases.json (${releases.length} releases, ${stable.length} stable${truncated ? ', list truncated' : ''}).`
);
if (stable[0]) console.log(`[refresh-releases] Newest stable release: ${stable[0].tag_name}`);
console.log('[refresh-releases] Run "npm run build" to regenerate the site with this data.');
