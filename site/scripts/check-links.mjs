#!/usr/bin/env node
/**
 * Crawl the built static site and report broken internal routes, fragments,
 * images, assets and CSS url() references. Also verifies required routes and
 * scans text output for accidental local paths or private values.
 *
 *   npm run check:links
 *   BASE_PATH=/Axion npm run check:links
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteRoot = path.resolve(__dirname, '..');
const buildDir = path.join(siteRoot, 'build');

function normalizeBase(raw) {
  const value = String(raw ?? '').trim();
  if (!value || value === '/') return '';
  return `/${value.replace(/^\/+|\/+$/g, '')}`;
}

const base = normalizeBase(process.env.BASE_PATH ?? '');

if (!fs.existsSync(path.join(buildDir, 'index.html'))) {
  console.error('[check-links] build/index.html missing; run "npm run build" first.');
  process.exit(1);
}

const metaPath = path.join(buildDir, '.build-meta.json');
if (fs.existsSync(metaPath)) {
  try {
    const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    if (meta.base !== base) {
      console.error(
        `[check-links] Build base "${meta.base || '(root)'}" does not match BASE_PATH "${base || '(root)'}". Rebuild with BASE_PATH=${base} npm run build.`
      );
      process.exit(1);
    }
  } catch {
    // ignore malformed metadata
  }
}

function walk(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

function decodeEntities(value) {
  return value
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, dec) => String.fromCodePoint(parseInt(dec, 10)));
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

const files = walk(buildDir);
const htmlFiles = files.filter((file) => file.endsWith('.html'));
const cssFiles = files.filter((file) => file.endsWith('.css'));
const textFiles = files.filter((file) => /\.(html|js|mjs|css|json|txt|xml|svg)$/.test(file));

const errors = [];
let linkCount = 0;
let fragmentCount = 0;
let cssUrlCount = 0;

// Required output routes and static assets.
const manifest = JSON.parse(
  fs.readFileSync(path.join(siteRoot, 'src/lib/content/generated/guides-manifest.json'), 'utf8')
);
const baseFsPrefix = base ? base.slice(1) : '';
const required = [
  'index.html',
  '404.html',
  'demo/index.html',
  'console/index.html',
  'detection/index.html',
  'download/index.html',
  'releases/index.html',
  'docs/index.html',
  'docs/search-index.json',
  'favicon.svg',
  'og-card.png',
  'robots.txt',
  'fonts/ibm-plex-sans-latin-400-normal.woff2',
  'fonts/ibm-plex-sans-latin-600-normal.woff2',
  'fonts/ibm-plex-mono-latin-400-normal.woff2',
  'console/console-overview.png',
  'console/console-decision-trace.png',
  'console/console-detections.png',
  'console/console-policies.png',
  'console/console-demo-lab.png',
  ...manifest.guides.map((guide) => `docs/${guide.slug}/index.html`)
];
for (const relative of required) {
  const full = path.join(buildDir, relative);
  if (!fs.existsSync(full)) errors.push(`Required build file missing: ${relative}`);
}

// Verify every baseline guide has a built page.
const baselineFiles = [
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
  'RELEASING.md',
  'INTEGRATIONS.md'
];
for (const file of baselineFiles) {
  const guide = manifest.guides.find((item) => item.file === file);
  if (!guide) errors.push(`Guide missing from manifest: ${file}`);
  else if (!fs.existsSync(path.join(buildDir, 'docs', guide.slug, 'index.html'))) {
    errors.push(`Guide page missing for ${file} (${guide.slug})`);
  }
}

function resolveBuildFile(pathname) {
  const clean = pathname.replace(/^\/+/, '');
  const candidates = [];
  if (clean === '') candidates.push('index.html');
  else if (pathname.endsWith('/')) candidates.push(`${clean}index.html`);
  else {
    candidates.push(clean, `${clean}/index.html`);
  }
  for (const candidate of candidates) {
    const full = path.join(buildDir, candidate);
    if (fs.existsSync(full) && fs.statSync(full).isFile()) return full;
  }
  return null;
}

const htmlCache = new Map();
function readHtml(file) {
  if (!htmlCache.has(file)) htmlCache.set(file, fs.readFileSync(file, 'utf8'));
  return htmlCache.get(file);
}

function checkLocalReference(ref, fromFile, { allowFragmentOnly = true, checkFragment = true, isCss = false } = {}) {
  const raw = decodeEntities(ref.trim());
  if (!raw) return;
  if (/^(mailto:|tel:)/i.test(raw)) return;
  if (/^(javascript:|vbscript:|data:text\/html)/i.test(raw)) {
    errors.push(`Disallowed URL scheme in ${path.relative(buildDir, fromFile)}: ${raw}`);
    return;
  }
  if (/^data:/i.test(raw)) return;
  if (/^https?:\/\//i.test(raw)) {
    if (raw.startsWith('http://')) {
      try {
        const host = new URL(raw).hostname;
        if (!['127.0.0.1', 'localhost', '::1'].includes(host)) {
          // Documented upstream links are https; warn only on insecure external links.
          errors.push(`Insecure external URL in ${path.relative(buildDir, fromFile)}: ${raw}`);
        }
      } catch {
        errors.push(`Malformed external URL in ${path.relative(buildDir, fromFile)}: ${raw}`);
      }
    }
    return;
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(raw)) {
    errors.push(`Unexpected URL scheme in ${path.relative(buildDir, fromFile)}: ${raw}`);
    return;
  }

  linkCount += 1;
  const fromRoute = `/${path.relative(buildDir, fromFile).split(path.sep).join('/')}`;
  let sourceForRelative = fromRoute;
  if (fromRoute.endsWith('/index.html')) sourceForRelative = fromRoute.slice(0, -'index.html'.length);
  if (isCss) sourceForRelative = fromRoute;

  let fragment = '';
  if (raw.includes('#')) {
    const idx = raw.indexOf('#');
    fragment = raw.slice(idx + 1);
    const before = raw.slice(0, idx);
    if (!before) {
      if (allowFragmentOnly) {
        if (checkFragment && fragment) {
          fragmentCount += 1;
          const targetFile = isCss ? null : fromFile;
          if (targetFile && targetFile.endsWith('.html')) {
            const html = readHtml(targetFile);
            const decoded = decodeURIComponent(fragment);
            const pattern = new RegExp(`\\sid=["']${escapeRegExp(decoded)}["']`);
            if (!pattern.test(html)) {
              errors.push(`Missing fragment #${decoded} in ${path.relative(buildDir, targetFile)} (from itself)`);
            }
          }
        }
      }
      return;
    }
  }
  const withoutFragment = raw.split('#')[0];
  const pathOnly = withoutFragment.split('?')[0];
  if (!pathOnly) return;

  let resolvedPath;
  try {
    const url = new URL(pathOnly, `http://local${sourceForRelative}`);
    resolvedPath = decodeURIComponent(url.pathname);
  } catch {
    errors.push(`Malformed local URL in ${path.relative(buildDir, fromFile)}: ${raw}`);
    return;
  }

  let relativeToBuild;
  if (base) {
    if (resolvedPath === base) {
      relativeToBuild = '/';
    } else if (resolvedPath.startsWith(`${base}/`)) {
      relativeToBuild = resolvedPath.slice(base.length) || '/';
    } else {
      errors.push(
        `Internal URL missing base path "${base}" in ${path.relative(buildDir, fromFile)}: ${raw} (resolved ${resolvedPath})`
      );
      return;
    }
  } else {
    relativeToBuild = resolvedPath;
  }

  const targetFile = resolveBuildFile(relativeToBuild);
  if (!targetFile) {
    errors.push(`Broken internal link in ${path.relative(buildDir, fromFile)}: ${raw}`);
    return;
  }

  if (checkFragment && fragment && targetFile.endsWith('.html')) {
    fragmentCount += 1;
    let decodedFragment = fragment;
    try {
      decodedFragment = decodeURIComponent(fragment);
    } catch {
      // keep raw
    }
    if (decodedFragment && decodedFragment !== 'top') {
      const html = readHtml(targetFile);
      const pattern = new RegExp(`\\sid=["']${escapeRegExp(decodedFragment)}["']`);
      if (!pattern.test(html)) {
        errors.push(
          `Missing fragment #${decodedFragment} in ${path.relative(buildDir, targetFile)} (linked from ${path.relative(buildDir, fromFile)})`
        );
      }
    }
  }
}

// 1. HTML crawl.
const attrRe = /\s(?:href|src)="([^"]*)"/gi;
const srcsetRe = /\ssrcset="([^"]*)"/gi;
for (const file of htmlFiles) {
  let html = readHtml(file);
  // Strip scripts/styles before scanning markup so serialized route payloads
  // inside SvelteKit's data script are not mistaken for links.
  const markup = html.replace(/<script[\s\S]*?<\/script>/gi, '').replace(/<style[\s\S]*?<\/style>/gi, '');
  let match;
  while ((match = attrRe.exec(markup)) !== null) {
    checkLocalReference(match[1], file);
  }
  while ((match = srcsetRe.exec(markup)) !== null) {
    for (const part of match[1].split(',')) {
      const candidate = part.trim().split(/\s+/)[0];
      if (candidate) checkLocalReference(candidate, file);
    }
  }
  // Verify canonical links / og:image present on pages (except error/404 styles don't matter).
  if (path.basename(file) === 'index.html' && !markup.includes('rel="canonical"')) {
    errors.push(`Missing canonical link in ${path.relative(buildDir, file)}`);
  }
}

// 2. CSS url() references.
const cssUrlRe = /url\(\s*(['"]?)([^'")]+)\1\s*\)/gi;
for (const file of cssFiles) {
  let css = fs.readFileSync(file, 'utf8');
  let match;
  while ((match = cssUrlRe.exec(css)) !== null) {
    cssUrlCount += 1;
    checkLocalReference(match[2], file, { isCss: true, checkFragment: false });
  }
}

// 3. 404 content requirements.
const notFoundPath = path.join(buildDir, '404.html');
if (fs.existsSync(notFoundPath)) {
  const html = fs.readFileSync(notFoundPath, 'utf8');
  for (const needle of ['This page could not be found.', 'Return home', 'Browse documentation', '#docs-search', 'favicon.svg']) {
    if (!html.includes(needle)) errors.push(`404.html is missing expected content: ${needle}`);
  }
  const expectedHome = `${base}/`;
  if (!html.includes(`href="${expectedHome}"`)) {
    errors.push(`404.html home link is not prefixed with base "${base || '(root)'}"`);
  }
}

// 4. No private local paths or brief references in public output.
for (const file of textFiles) {
  const content = fs.readFileSync(file, 'utf8');
  for (const needle of ['/home/bh', 'axion-brief', 'QBIT_PASS', 'JELLY_TOKEN']) {
    if (content.includes(needle)) {
      errors.push(`Private/local string "${needle}" found in ${path.relative(buildDir, file)}`);
    }
  }
}

// 5. Sitemap sanity when generated.
const sitemapPath = path.join(buildDir, 'sitemap.xml');
if (fs.existsSync(sitemapPath)) {
  const sitemap = fs.readFileSync(sitemapPath, 'utf8');
  if (sitemap.includes('scenario=') || sitemap.includes('?q=')) {
    errors.push('sitemap.xml must not include transient query variants');
  }
  if (!sitemap.includes(`${base}/demo/`)) errors.push('sitemap.xml is missing the Demo Lab route with base path');
}

if (errors.length > 0) {
  console.error(`[check-links] Found ${errors.length} problem${errors.length === 1 ? '' : 's'}:`);
  for (const error of errors) console.error(`  - ${error}`);
  process.exit(1);
}

console.log(
  `[check-links] OK — ${htmlFiles.length} HTML files, ${linkCount} internal references, ${fragmentCount} fragments, ${cssUrlCount} CSS url() references checked at base "${base || '(root)'}". 404.html and ${manifest.guides.length} guide pages present.`
);
