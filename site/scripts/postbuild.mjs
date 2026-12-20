#!/usr/bin/env node
/**
 * Post-build tasks for the static Axion site:
 *  - copy the prerendered 404 page to build/404.html
 *  - write build/robots.txt and (when SITE_ORIGIN is configured) build/sitemap.xml
 *  - record the BASE_PATH/SITE_ORIGIN the build was produced with
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteRoot = path.resolve(__dirname, '..');
const buildDir = path.join(siteRoot, 'build');

if (!fs.existsSync(path.join(buildDir, 'index.html'))) {
  console.error('[postbuild] build/index.html missing; run vite build first.');
  process.exit(1);
}

const rawBase = process.env.BASE_PATH ?? '';
const base = rawBase && rawBase !== '/' ? `/${rawBase.replace(/^\/+|\/+$/g, '')}` : '';
let siteOrigin = (process.env.SITE_ORIGIN ?? '').trim().replace(/\/+$/, '');
if (siteOrigin) {
  try {
    const parsed = new URL(siteOrigin);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') throw new Error('bad protocol');
    if (parsed.pathname !== '/' && parsed.pathname !== '') throw new Error('SITE_ORIGIN must not include a path');
    siteOrigin = parsed.origin;
  } catch {
    console.warn(`[postbuild] Ignoring invalid SITE_ORIGIN "${process.env.SITE_ORIGIN}"; sitemap will not be generated.`);
    siteOrigin = '';
  }
}

// 1. 404.html from the prerendered /404/ page.
const notFoundSource = path.join(buildDir, '404', 'index.html');
if (!fs.existsSync(notFoundSource)) {
  console.error('[postbuild] build/404/index.html missing; cannot produce 404.html.');
  process.exit(1);
}
fs.copyFileSync(notFoundSource, path.join(buildDir, '404.html'));

// 2. robots.txt + sitemap.xml
const manifestPath = path.join(siteRoot, 'src/lib/content/generated/guides-manifest.json');
const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
const guideSlugs = manifest.guides.map((guide) => guide.slug);

const routes = [
  '/',
  '/demo/',
  '/console/',
  '/detection/',
  '/download/',
  '/releases/',
  '/docs/',
  ...guideSlugs.map((slug) => `/docs/${slug}/`)
];

let robots = 'User-agent: *\nAllow: /\n';
if (siteOrigin) {
  const absolute = (route) => `${siteOrigin}${base}${route}`;
  const today = new Date().toISOString().slice(0, 10);
  const urls = routes
    .map((route) => `  <url><loc>${absolute(route)}</loc><lastmod>${today}</lastmod></url>`)
    .join('\n');
  const sitemap = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls}\n</urlset>\n`;
  fs.writeFileSync(path.join(buildDir, 'sitemap.xml'), sitemap);
  robots += `Sitemap: ${siteOrigin}${base}/sitemap.xml\n`;
  console.log(`[postbuild] wrote sitemap.xml with ${routes.length} routes for ${siteOrigin}${base}`);
} else {
  if (fs.existsSync(path.join(buildDir, 'sitemap.xml'))) fs.rmSync(path.join(buildDir, 'sitemap.xml'));
  console.log('[postbuild] SITE_ORIGIN not set; sitemap.xml skipped.');
}
fs.writeFileSync(path.join(buildDir, 'robots.txt'), robots);

// 3. Record build configuration for preview/e2e/check:links consistency checks.
fs.writeFileSync(
  path.join(buildDir, '.build-meta.json'),
  `${JSON.stringify({ base, siteOrigin, builtWithDocs: manifest.guides.length }, null, 2)}\n`
);

console.log(`[postbuild] 404.html copied; ${manifest.guides.length} guides; base "${base || '(root)'}"`);
