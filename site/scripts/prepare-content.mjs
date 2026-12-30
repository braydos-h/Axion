#!/usr/bin/env node
/**
 * Build-time content preparation for the Axion public website.
 *
 * Sources of truth (read-only):
 *   ../docs/*.md              guides rendered to sanitized HTML + TOC
 *   ../Cargo.toml             source version / rust-version / license
 *   ../web/public/favicon.svg copied separately into static/
 *   data/scenarios.json       validated companion scenario data
 *   data/release.snapshot.json validated offline release snapshot
 *   data/releases.json        optional live-refreshed release data (refresh-releases.mjs)
 *
 * Outputs:
 *   src/lib/content/generated/repo.json
 *   src/lib/content/generated/release-data.json
 *   src/lib/content/generated/guides-manifest.json
 *   src/lib/content/generated/guides/<slug>.json
 *   static/docs/search-index.json
 *
 * All generated paths are deterministic. Internal documentation links and
 * asset URLs are prefixed with BASE_PATH at generation time so the built HTML
 * works at the domain root and under a subpath such as /Axion.
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { marked, Renderer } from 'marked';
import sanitizeHtml from 'sanitize-html';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteRoot = path.resolve(__dirname, '..');
const repoRoot = path.resolve(siteRoot, '..');
const docsDir = path.join(repoRoot, 'docs');
const generatedDir = path.join(siteRoot, 'src/lib/content/generated');
const generatedGuidesDir = path.join(generatedDir, 'guides');
const staticDocsDir = path.join(siteRoot, 'static/docs');

const rawBase = process.env.BASE_PATH ?? '';
const base = rawBase && rawBase !== '/' ? `/${rawBase.replace(/^\/+|\/+$/g, '')}` : '';
const siteOrigin = (process.env.SITE_ORIGIN ?? '').replace(/\/+$/, '');

const REPO_URL = 'https://github.com/braydos-h/Axion';

/** Known repository guides, in navigation order. */
const GUIDE_DEFS = [
  { file: 'CONSOLE.md', slug: 'console', group: 'start', navLabel: 'Operator console', order: 1 },
  { file: 'DEMOS.md', slug: 'demos', group: 'start', navLabel: 'Live Demos', order: 2 },
  { file: 'ARCHITECTURE.md', slug: 'architecture', group: 'understand', navLabel: 'Architecture', order: 3 },
  { file: 'DETECTION.md', slug: 'detection', group: 'understand', navLabel: 'Detection methodology', order: 4 },
  { file: 'RULES.md', slug: 'rules', group: 'understand', navLabel: 'Rules reference', order: 5 },
  { file: 'DEPLOYMENT.md', slug: 'deployment', group: 'operate', navLabel: 'Deployment', order: 6 },
  { file: 'SECURITY.md', slug: 'security', group: 'operate', navLabel: 'Security model', order: 7 },
  { file: 'UPGRADING.md', slug: 'upgrading', group: 'operate', navLabel: 'Upgrading', order: 8 },
  { file: 'INTEGRATIONS.md', slug: 'integrations', group: 'operate', navLabel: 'Integrations', order: 9 },
  { file: 'GATEWAY.md', slug: 'gateway', group: 'operate', navLabel: 'Managed gateway', order: 10 },
  { file: 'HISTORY.md', slug: 'history', group: 'operate', navLabel: 'Traffic history', order: 11 },
  { file: 'DEVICES.md', slug: 'devices', group: 'operate', navLabel: 'Devices', order: 12 },
  { file: 'WIREGUARD.md', slug: 'wireguard', group: 'operate', navLabel: 'WireGuard ingress', order: 13 },
  { file: 'API.md', slug: 'api', group: 'integrate', navLabel: 'API reference', order: 14 },
  { file: 'TESTING.md', slug: 'testing', group: 'integrate', navLabel: 'Testing & measurement', order: 15 },
  { file: 'COMPATIBILITY.md', slug: 'compatibility', group: 'integrate', navLabel: 'Parser compatibility', order: 16 },
  { file: 'BENCHMARKS.md', slug: 'benchmarks', group: 'integrate', navLabel: 'Benchmarks', order: 17 },
  { file: 'DEVELOPMENT.md', slug: 'development', group: 'integrate', navLabel: 'Development', order: 18 },
  { file: 'RELEASING.md', slug: 'releasing', group: 'integrate', navLabel: 'Releasing', order: 19 },
  { file: 'RELEASE_NOTES_v2.4.0.md', slug: 'release-notes-v2-4-0', group: 'release', navLabel: 'Release notes v2.4.0', order: 20 },
  { file: 'RELEASE_NOTES_v2.3.0.md', slug: 'release-notes-v2-3-0', group: 'release', navLabel: 'Release notes v2.3.0', order: 21 },
  { file: 'RELEASE_NOTES_v2.0.0.md', slug: 'release-notes-v2-0-0', group: 'release', navLabel: 'Release notes v2.0.0', order: 22 },
  { file: 'RELEASE_NOTES_v1.2.0.md', slug: 'release-notes-v1-2-0', group: 'release', navLabel: 'Release notes v1.2.0', order: 23 }
];

// Internal progress/checkpoint notes are not part of the public documentation.
const EXCLUDED_DOC_FILES = new Set(['AXION_2_PROGRESS.md']);

const GUIDE_GROUPS = [
  { id: 'start', label: 'Start and investigate', description: 'Open the console, run the demo and understand what each screen is for.' },
  { id: 'understand', label: 'Understand traffic', description: 'How packets become flows, findings and policy decisions.' },
  { id: 'operate', label: 'Operate', description: 'Capabilities, deployment, security, upgrades and optional integrations.' },
  { id: 'integrate', label: 'Integrate and contribute', description: 'HTTP API, testing, the development workflow and releases.' },
  { id: 'release', label: 'Release notes', description: 'Release notes for current and previous versions.' },
  { id: 'additional', label: 'Additional guides', description: 'Other guides discovered in the repository docs directory.' }
];

const CONSOLE_ASSETS = new Map([
  ['console-overview.png', { width: 1440, height: 1000, alt: 'Axion console Overview screen with sensor health, traffic and recent activity' }],
  ['console-decision-trace.png', { width: 1440, height: 1000, alt: 'Axion console Decision Trace drawer showing the matched rule and evidence for a flow' }],
  ['console-detections.png', { width: 1440, height: 1000, alt: 'Axion console Detections screen and event detail drawer' }],
  ['console-policies.png', { width: 1440, height: 1000, alt: 'Axion console Policy Studio draft, lint, simulate and apply controls' }],
  ['console-demo-lab.png', { width: 1440, height: 1000, alt: 'Axion console Demo Lab showing replayed fixture metrics and charts' }]
]);

function fail(message) {
  console.error(`\n[prepare-content] ${message}`);
  process.exit(1);
}

function walkHtmlForText(html) {
  return sanitizeHtml(html, { allowedTags: [], allowedAttributes: {} })
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, dec) => String.fromCodePoint(parseInt(dec, 10)))
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/\s+/g, ' ')
    .trim();
}

function slugifyHeading(text) {
  return text
    .toLowerCase()
    .replace(/<[^>]+>/g, '')
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')
    .trim()
    .replace(/\s+/g, '-');
}

function tokensToPlain(tokens = []) {
  let out = '';
  for (const token of tokens) {
    switch (token.type) {
      case 'text':
      case 'escape':
      case 'codespan':
        out += token.text ?? '';
        break;
      case 'html':
        break;
      case 'br':
        out += ' ';
        break;
      case 'image':
        out += token.text ?? '';
        break;
      default:
        if (Array.isArray(token.tokens)) out += tokensToPlain(token.tokens);
        else if (typeof token.text === 'string') out += token.text;
    }
  }
  return out;
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escapeAttr(value) {
  return escapeHtml(value);
}

function extractLeadingTitle(markdown, fallback) {
  const match = markdown.match(/^\uFEFF?#\s+(.+?)\s*#*\s*(?:\r?\n|$)/m);
  if (match && markdown.indexOf(match[0]) === 0) {
    return { title: match[1].replace(/`/g, '').trim(), body: markdown.slice(match[0].length) };
  }
  return { title: fallback, body: markdown };
}

function extractDescription(markdown, fallback) {
  const blocks = markdown.replace(/\r\n/g, '\n').split(/\n\s*\n/);
  for (const block of blocks) {
    const trimmed = block.trim();
    if (!trimmed) continue;
    if (/^(#{1,6}\s|```|~~~|\||>|[-*+]\s|\d+\.\s|---|\*\*\*|___|!\[)/.test(trimmed)) continue;
    if (/^\[[^\]]+\]:/.test(trimmed)) continue;
    const clean = trimmed
      .replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1')
      .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
      .replace(/`([^`]+)`/g, '$1')
      .replace(/[*_]{1,3}([^*_]+)[*_]{1,3}/g, '$1')
      .replace(/<[^>]+>/g, '')
      .replace(/\s+/g, ' ')
      .trim();
    if (clean.length >= 24) {
      return clean.length > 168 ? `${clean.slice(0, 165).replace(/[\s,.;:-]+$/, '')}…` : clean;
    }
  }
  return fallback;
}

function decodeFragment(fragment) {
  return fragment;
}

function createRenderer(guide, headings, toc, allowedGuideFiles) {
  const usedSlugs = new Map();
  const renderer = new Renderer();

  function uniqueSlug(text) {
    const baseSlug = slugifyHeading(text) || 'section';
    const count = usedSlugs.get(baseSlug) ?? 0;
    usedSlugs.set(baseSlug, count + 1);
    return count === 0 ? baseSlug : `${baseSlug}-${count}`;
  }

  function resolveRepoPath(pathOnly) {
    const cleaned = pathOnly.replace(/^\.\//, '');
    let resolved = path.posix.normalize(path.posix.join('docs', cleaned));
    while (resolved.startsWith('../')) resolved = resolved.slice(3);
    return resolved;
  }

  renderer.heading = function heading(token) {
    const level = Math.max(2, Math.min(4, token.depth));
    const plain = tokensToPlain(token.tokens ?? []).replace(/\s+/g, ' ').trim() || String(token.text ?? '').trim();
    const id = uniqueSlug(plain);
    const inner = this.parser ? this.parser.parseInline(token.tokens ?? []) : escapeHtml(plain);
    if (level <= 3) toc.push({ id, text: plain, level });
    return `<h${level} id="${escapeAttr(id)}">${inner}<a class="heading-anchor" href="#${escapeAttr(id)}" aria-label="${escapeAttr(`Link to section: ${plain}`)}">#</a></h${level}>\n`;
  };

  renderer.code = function code(token) {
    const rawLang = String(token.lang ?? '').trim().split(/\s+/)[0] ?? '';
    const lang = /^[a-zA-Z0-9_+#.-]+$/.test(rawLang) ? rawLang : 'text';
    const label = rawLang ? rawLang : 'text';
    const text = String(token.text ?? '');
    return `<div class="code-block" data-lang="${escapeAttr(label)}"><div class="code-head"><span class="code-lang">${escapeHtml(label)}</span></div><pre tabindex="0" role="region" aria-label="Code sample (${escapeAttr(label)})"><code class="language-${escapeAttr(lang)}">${escapeHtml(text)}</code></pre></div>\n`;
  };

  renderer.html = function html(token) {
    // Docs are trusted repository sources, but raw HTML is escaped rather than
    // passed through so generated output stays sanitized and predictable.
    const raw = String(token.text ?? '');
    if (/^<https?:\/\/[^\s>]+>$/i.test(raw.trim())) {
      const url = raw.trim().slice(1, -1);
      return renderer.link({ href: url, title: null, tokens: [{ type: 'text', text: url, raw: url }] });
    }
    return escapeHtml(raw);
  };

  renderer.link = function link(token) {
    const rawHref = String(token.href ?? '').trim();
    const inner = this.parser ? this.parser.parseInline(token.tokens ?? []) : escapeHtml(token.text ?? rawHref);
    const title = token.title ? ` title="${escapeAttr(token.title)}"` : '';
    if (!rawHref) return inner;

    if (/^https?:\/\//i.test(rawHref)) {
      return `<a href="${escapeAttr(rawHref)}"${title} target="_blank" rel="noopener noreferrer">${inner}</a>`;
    }
    if (/^mailto:/i.test(rawHref)) {
      return `<a href="${escapeAttr(rawHref)}"${title}>${inner}</a>`;
    }
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawHref)) {
      // Reject javascript:, data:, file: and other non-web protocols.
      return inner;
    }
    if (rawHref.startsWith('#')) {
      return `<a href="${escapeAttr(rawHref)}"${title}>${inner}</a>`;
    }

    const hashIndex = rawHref.indexOf('#');
    const pathWithQuery = hashIndex >= 0 ? rawHref.slice(0, hashIndex) : rawHref;
    const fragment = hashIndex >= 0 ? rawHref.slice(hashIndex) : '';
    const queryIndex = pathWithQuery.indexOf('?');
    const pathOnly = (queryIndex >= 0 ? pathWithQuery.slice(0, queryIndex) : pathWithQuery).trim();
    if (!pathOnly) return inner;

    const resolved = resolveRepoPath(pathOnly);
    if (resolved.startsWith('docs/') && !resolved.slice(5).includes('/')) {
      const fileName = resolved.slice(5);
      const def = allowedGuideFiles.get(fileName);
      if (def) {
        const href = `${base}/docs/${def.slug}/${decodeFragment(fragment)}`;
        return `<a href="${escapeAttr(href)}"${title}>${inner}</a>`;
      }
    }
    const repoPath = resolved.split('/').map(encodeURIComponent).join('/');
    const href = `${REPO_URL}/blob/main/${repoPath}${fragment}`;
    return `<a href="${escapeAttr(href)}"${title} target="_blank" rel="noopener noreferrer">${inner}</a>`;
  };

  renderer.image = function image(token) {
    const rawHref = String(token.href ?? '').trim();
    const match = rawHref.match(/^\.?\/?assets\/([A-Za-z0-9._-]+\.png)$/);
    if (!match) {
      fail(`Unsupported image reference in ${guide.file}: "${rawHref}". Only explicitly allowed docs/assets console screenshots may be embedded.`);
    }
    const name = match[1];
    const meta = CONSOLE_ASSETS.get(name);
    if (!meta) {
      fail(`Image "${name}" in ${guide.file} is not on the allowed asset list.`);
    }
    const alt = String(token.text ?? '').trim() || meta.alt;
    return `<img src="${escapeAttr(`${base}/console/${name}`)}" alt="${escapeAttr(alt)}" width="${meta.width}" height="${meta.height}" loading="lazy" decoding="async">`;
  };

  renderer.table = function table(token) {
    const header = token.header ?? [];
    const rows = token.rows ?? [];
    const align = token.align ?? [];
    const cell = (tag, item, index) => {
      const cls = align[index] ? ` class="align-${align[index]}"` : '';
      const inner = this.parser ? this.parser.parseInline(item.tokens ?? []) : escapeHtml(item.text ?? '');
      return `<${tag}${cls}>${inner}</${tag}>`;
    };
    const thead = `<thead><tr>${header.map((item, i) => cell('th', item, i)).join('')}</tr></thead>`;
    const tbody = `<tbody>${rows.map((row) => `<tr>${row.map((item, i) => cell('td', item, i)).join('')}</tr>`).join('')}</tbody>`;
    return `<div class="table-wrap" tabindex="0" role="region" aria-label="Scrollable table"><table>${thead}${tbody}</table></div>\n`;
  };

  return renderer;
}

function sanitizeGuideHtml(html) {
  return sanitizeHtml(html, {
    allowedTags: [
      'h2', 'h3', 'h4', 'h5', 'p', 'a', 'code', 'pre', 'div', 'span', 'table', 'thead', 'tbody', 'tr', 'th', 'td',
      'ul', 'ol', 'li', 'blockquote', 'strong', 'em', 'hr', 'br', 'img', 'del'
    ],
    allowedAttributes: {
      a: ['href', 'title', 'class', 'aria-label', 'target', 'rel'],
      h2: ['id'],
      h3: ['id'],
      h4: ['id'],
      h5: ['id'],
      img: ['src', 'alt', 'title', 'width', 'height', 'loading', 'decoding'],
      div: ['class', 'data-lang', 'role', 'tabindex', 'aria-label'],
      span: ['class'],
      code: ['class'],
      pre: ['tabindex', 'role', 'aria-label'],
      th: ['class'],
      td: ['class']
    },
    allowedClasses: {
      a: ['heading-anchor'],
      div: ['code-block', 'code-head', 'table-wrap'],
      span: ['code-lang'],
      code: ['language-*'],
      th: ['align-*'],
      td: ['align-*']
    },
    allowedSchemes: ['http', 'https', 'mailto'],
    allowedSchemesAppliedToAttributes: ['href', 'src'],
    allowProtocolRelative: false,
    disallowedTagsMode: 'discard',
    enforceHtmlBoundary: true,
    transformTags: {
      a: (tagName, attribs) => {
        if (attribs.href && /^https?:\/\//i.test(attribs.href)) {
          return { tagName, attribs: { ...attribs, target: '_blank', rel: 'noopener noreferrer' } };
        }
        if (attribs.href && /^mailto:/i.test(attribs.href)) {
          return { tagName, attribs };
        }
        return { tagName, attribs };
      }
    }
  });
}

function extractHeadingsById(html) {
  const order = [];
  const re = /<h([234]) id="([^"]+)">([\s\S]*?)<\/h\1>/g;
  let match;
  while ((match = re.exec(html)) !== null) {
    order.push({ id: match[2], level: Number(match[1]) });
  }
  return order;
}

function splitSections(html, guideTitle, toc) {
  const sections = [];
  const headingRe = /<h([23]) id="([^"]+)">([\s\S]*?)<\/h\1>/g;
  const matches = [];
  let m;
  while ((m = headingRe.exec(html)) !== null) {
    matches.push({ index: m.index, end: headingRe.lastIndex, level: Number(m[1]), id: m[2] });
  }
  const introHtml = html.slice(0, matches.length ? matches[0].index : html.length);
  const introText = walkHtmlForText(introHtml);
  sections.push({
    heading: guideTitle,
    headingId: '',
    level: 1,
    text: introText.slice(0, 2600)
  });
  for (let i = 0; i < matches.length; i += 1) {
    const current = matches[i];
    const next = matches[i + 1];
    const bodyHtml = html.slice(current.end, next ? next.index : html.length);
    const tocEntry = toc.find((item) => item.id === current.id);
    sections.push({
      heading: tocEntry ? tocEntry.text : current.id,
      headingId: current.id,
      level: current.level,
      text: walkHtmlForText(bodyHtml).slice(0, 2600)
    });
  }
  return sections;
}

function formatSourceUrl(file) {
  return `${REPO_URL}/blob/main/docs/${encodeURIComponent(file)}`;
}

function parseSemver(value) {
  const match = String(value ?? '').trim().replace(/^v/i, '').match(/^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$/);
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] ?? null,
    raw: String(value).trim().replace(/^v/i, '')
  };
}

function compareSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return 0;
  for (const key of ['major', 'minor', 'patch']) {
    if (pa[key] !== pb[key]) return pa[key] - pb[key];
  }
  if (pa.prerelease && !pb.prerelease) return -1;
  if (!pa.prerelease && pb.prerelease) return 1;
  if (pa.prerelease && pb.prerelease) return pa.prerelease.localeCompare(pb.prerelease, 'en');
  return 0;
}

function isValidAssetName(name, tag, arch) {
  return name === `axion-${tag}-linux-${arch}.tar.gz`;
}

function normalizeReleaseList(rawReleases, source) {
  const list = Array.isArray(rawReleases) ? rawReleases : [];
  const seen = new Set();
  const valid = [];
  for (const item of list) {
    if (!item || typeof item !== 'object') continue;
    if (item.draft === true) continue;
    const tag = String(item.tag_name ?? '').trim();
    if (!/^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$/.test(tag)) continue;
    if (seen.has(tag)) continue;
    const assets = Array.isArray(item.assets) ? item.assets.filter((asset) => {
      if (!asset || typeof asset.name !== 'string' || typeof asset.browser_download_url !== 'string') return false;
      return /^https:\/\/github\.com\/braydos-h\/Axion\/releases\/download\//.test(asset.browser_download_url);
    }) : [];
    seen.add(tag);
    valid.push({ ...item, tag_name: tag, assets, _source: source });
  }
  valid.sort((a, b) => {
    const cmp = compareSemver(b.tag_name, a.tag_name);
    if (cmp !== 0) return cmp;
    return String(b.published_at ?? '').localeCompare(String(a.published_at ?? ''));
  });
  return valid;
}

// ---------------------------------------------------------------------------
// 1. Validate companion data
// ---------------------------------------------------------------------------
const scenariosPath = path.join(siteRoot, 'data/scenarios.json');
const snapshotPath = path.join(siteRoot, 'data/release.snapshot.json');
const livePath = path.join(siteRoot, 'data/releases.json');

for (const required of [scenariosPath, snapshotPath, docsDir]) {
  if (!fs.existsSync(required)) fail(`Required input missing: ${path.relative(siteRoot, required)}`);
}

let scenariosData;
try {
  scenariosData = JSON.parse(fs.readFileSync(scenariosPath, 'utf8'));
} catch (error) {
  fail(`data/scenarios.json is not valid JSON: ${error.message}`);
}
if (!scenariosData || !Array.isArray(scenariosData.scenarios) || scenariosData.scenarios.length !== 7) {
  fail('data/scenarios.json must contain the seven guided scenarios.');
}
const fixtureKeys = Object.keys(scenariosData.fixtures ?? {});
if (fixtureKeys.length !== 9) fail(`Expected 9 fixture records in data/scenarios.json, found ${fixtureKeys.length}.`);
const scenarioIds = new Set();
for (const scenario of scenariosData.scenarios) {
  if (!scenario.id || scenarioIds.has(scenario.id)) fail(`Invalid or duplicate scenario id: ${scenario.id}`);
  scenarioIds.add(scenario.id);
  if (!scenario.title || !Array.isArray(scenario.examples) || scenario.examples.length === 0) {
    fail(`Scenario ${scenario.id} is missing title or examples.`);
  }
  for (const example of scenario.examples) {
    if (!scenariosData.fixtures[example.fixture]) {
      fail(`Scenario ${scenario.id} references unknown fixture ${example.fixture}.`);
    }
    if (!['ALLOW', 'MONITOR', 'LOG', 'DROP'].includes(example.expectedAction)) {
      fail(`Scenario ${scenario.id} has invalid expected action ${example.expectedAction}.`);
    }
  }
}
for (const [name, fixture] of Object.entries(scenariosData.fixtures)) {
  if (fixture.file !== name) fail(`Fixture ${name} has mismatched file field.`);
  if (typeof fixture.proxyScore !== 'number' && fixture.proxyScore !== null) {
    fail(`Fixture ${name} must have a numeric or null proxyScore.`);
  }
  if (!Array.isArray(fixture.capturedFrameBytes)) fail(`Fixture ${name} is missing capturedFrameBytes.`);
}
if (scenariosData.autoBlockThreshold !== 0.92 || scenariosData.monitorThreshold !== 0.5) {
  fail('Scenario thresholds must match the product defaults (0.92 / 0.50).');
}

let snapshotData;
try {
  snapshotData = JSON.parse(fs.readFileSync(snapshotPath, 'utf8'));
} catch (error) {
  fail(`data/release.snapshot.json is not valid JSON: ${error.message}`);
}
if (!snapshotData?.release?.tag_name) fail('data/release.snapshot.json is missing release.tag_name.');

// ---------------------------------------------------------------------------
// 2. Repository metadata from Cargo.toml + git
// ---------------------------------------------------------------------------
const cargoToml = fs.readFileSync(path.join(repoRoot, 'Cargo.toml'), 'utf8');
const packageBlock = cargoToml.match(/\[package\]([\s\S]*?)(?:\n\[|$)/)?.[1] ?? cargoToml;
function cargoValue(key) {
  const match = packageBlock.match(new RegExp(`^\\s*${key}\\s*=\\s*"([^"]+)"`, 'm'));
  return match ? match[1] : '';
}
const sourceVersion = cargoValue('version');
const rustVersion = cargoValue('rust-version');
const license = cargoValue('license');
const sourceDescription = cargoValue('description');
if (!sourceVersion) fail('Could not read package.version from ../Cargo.toml.');
if (!rustVersion) fail('Could not read package.rust-version from ../Cargo.toml.');

let gitCommit = 'source';
let gitDirtyDocs = false;
try {
  gitCommit = execFileSync('git', ['rev-parse', '--short', 'HEAD'], { cwd: repoRoot, encoding: 'utf8' }).trim() || 'source';
  const status = execFileSync('git', ['status', '--porcelain', '--', 'docs'], { cwd: repoRoot, encoding: 'utf8' });
  gitDirtyDocs = status.trim().length > 0;
} catch {
  gitCommit = 'source';
  gitDirtyDocs = false;
}

// ---------------------------------------------------------------------------
// 3. Release data selection (live refresh if present, else validated snapshot)
// ---------------------------------------------------------------------------
let releasePayload;
let liveReleaseValid = false;
if (fs.existsSync(livePath)) {
  try {
    const live = JSON.parse(fs.readFileSync(livePath, 'utf8'));
    if (
      live &&
      typeof live === 'object' &&
      live.source === 'live' &&
      typeof live.fetchedAt === 'string' &&
      Array.isArray(live.releases) &&
      live.releases.every((r) => r && typeof r.tag_name === 'string' && Array.isArray(r.assets))
    ) {
      releasePayload = {
        source: 'live',
        checkedAt: live.fetchedAt,
        truncated: Boolean(live.truncated),
        releases: live.releases
      };
      liveReleaseValid = true;
    }
  } catch (error) {
    console.warn(`[prepare-content] Ignoring invalid data/releases.json (${error.message}); using the validated snapshot.`);
  }
}
if (!liveReleaseValid) {
  releasePayload = {
    source: 'snapshot',
    checkedAt: snapshotData.asOf,
    truncated: false,
    snapshotNote: snapshotData.purpose ?? '',
    releases: [snapshotData.release]
  };
}

const normalizedForMeta = normalizeReleaseList(releasePayload.releases, releasePayload.source);
const stableForMeta = normalizedForMeta.filter((release) => release.prerelease !== true);
const latestStable = stableForMeta[0] ?? null;
const latestStableTag = latestStable?.tag_name ?? null;
const latestStableVersion = parseSemver(latestStableTag)?.raw ?? null;
const docsVersionParsed = parseSemver(sourceVersion);
const releaseVersionParsed = latestStableVersion ? parseSemver(latestStableVersion) : null;
const versionsDiffer = Boolean(releaseVersionParsed && docsVersionParsed && compareSemver(sourceVersion, latestStableVersion) !== 0);
const latestReleaseDocsUrl = latestStableTag ? `${REPO_URL}/tree/${latestStableTag}/docs` : null;
const sourceDocsUrl = `${REPO_URL}/tree/main/docs`;

function formatCheckedAt(value) {
  return typeof value === 'string' ? value : '';
}

const repoMeta = {
  repoUrl: REPO_URL,
  repoOwner: 'braydos-h',
  repoName: 'Axion',
  license,
  sourceDescription,
  sourceVersion,
  rustVersion,
  commit: gitCommit,
  ref: 'main',
  docsDirty: gitDirtyDocs,
  docsRevision: {
    label: `Axion ${sourceVersion} source tree (main@${gitCommit}${gitDirtyDocs ? ' + local changes' : ''})`,
    version: sourceVersion,
    ref: 'main',
    commit: gitCommit,
    dirty: gitDirtyDocs,
    docsUrl: sourceDocsUrl
  },
  latestStableTag,
  latestStableVersion,
  latestReleaseDocsUrl,
  versionsDiffer,
  releaseSource: releasePayload.source,
  releaseCheckedAt: releasePayload.checkedAt,
  docsSourceVersion: sourceVersion,
  // Authoritative links from the brief (repository root, case preserved).
  links: {
    repository: REPO_URL,
    releases: `${REPO_URL}/releases`,
    latestReleaseApi: 'https://api.github.com/repos/braydos-h/Axion/releases/latest',
    releasesApi: 'https://api.github.com/repos/braydos-h/Axion/releases',
    issues: `${REPO_URL}/issues/new/choose`,
    issuesNew: `${REPO_URL}/issues/new`,
    contributing: `${REPO_URL}/blob/main/CONTRIBUTING.md`,
    license: `${REPO_URL}/blob/main/LICENSE`,
    security: `${REPO_URL}/blob/main/SECURITY.md`,
    securityAdvisories: `${REPO_URL}/security/advisories/new`,
    changelog: `${REPO_URL}/blob/main/CHANGELOG.md`,
    fixtures: `${REPO_URL}/tree/main/tests/fixtures`,
    configExample: `${REPO_URL}/blob/main/config/axion.example.toml`
  }
};

// ---------------------------------------------------------------------------
// 4. Render documentation guides
// ---------------------------------------------------------------------------
const filesOnDisk = fs
  .readdirSync(docsDir)
  .filter((name) => name.endsWith('.md') && !EXCLUDED_DOC_FILES.has(name));
const defsByFile = new Map(GUIDE_DEFS.map((def) => [def.file, def]));
const extraDefs = [];
for (const file of filesOnDisk.sort()) {
  if (!defsByFile.has(file)) {
    const slug = file.replace(/\.md$/i, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
    extraDefs.push({ file, slug, group: 'additional', navLabel: file.replace(/\.md$/i, '').replace(/[_-]+/g, ' '), order: 100 + extraDefs.length });
  }
}
const allDefs = [...GUIDE_DEFS.filter((def) => filesOnDisk.includes(def.file)), ...extraDefs];
const defsByFileAll = new Map(allDefs.map((def) => [def.file, def]));
const usedGuideSlugs = new Set();
for (const def of allDefs) {
  if (usedGuideSlugs.has(def.slug)) fail(`Duplicate guide slug "${def.slug}".`);
  usedGuideSlugs.add(def.slug);
}

fs.mkdirSync(generatedGuidesDir, { recursive: true });
fs.mkdirSync(staticDocsDir, { recursive: true });
for (const existing of fs.readdirSync(generatedGuidesDir)) {
  if (existing.endsWith('.json')) fs.rmSync(path.join(generatedGuidesDir, existing));
}

const searchEntries = [];
const manifestGuides = [];

for (const def of allDefs) {
  const filePath = path.join(docsDir, def.file);
  const markdown = fs.readFileSync(filePath, 'utf8').replace(/\r\n/g, '\n');
  const leading = extractLeadingTitle(markdown, def.navLabel);
  const title = leading.title;
  const description = extractDescription(leading.body, `Axion documentation: ${title}`);
  const toc = [];
  const renderer = createRenderer(def, [], toc, defsByFileAll);
  let rawHtml = '';
  try {
    rawHtml = marked.parse(leading.body, { renderer, gfm: true, breaks: false, async: false });
  } catch (error) {
    fail(`Failed to render ${def.file}: ${error.message}`);
  }
  const html = sanitizeGuideHtml(rawHtml);
  // Guard: no script/protocol leakage can survive sanitisation.
  if (/javascript:|data:text\/html|vbscript:/i.test(html)) {
    fail(`Sanitized output for ${def.file} still contains a disallowed URL scheme.`);
  }
  const sections = splitSections(html, title, toc);
  for (const section of sections) {
    searchEntries.push({
      g: def.slug,
      gt: title,
      h: section.heading,
      hid: section.headingId,
      lv: section.level,
      t: section.text
    });
  }
  const wordCount = walkHtmlForText(html).split(/\s+/).filter(Boolean).length;
  const guideRecord = {
    slug: def.slug,
    file: def.file,
    title,
    navLabel: def.navLabel,
    group: def.group,
    order: def.order,
    description,
    sourceUrl: formatSourceUrl(def.file),
    toc,
    html,
    wordCount
  };
  fs.writeFileSync(path.join(generatedGuidesDir, `${def.slug}.json`), `${JSON.stringify(guideRecord)}\n`);
  manifestGuides.push({
    slug: def.slug,
    file: def.file,
    title,
    navLabel: def.navLabel,
    group: def.group,
    order: def.order,
    description,
    headingCount: toc.length,
    topHeadings: toc.filter((item) => item.level === 2).slice(0, 4).map((item) => item.text),
    sourceUrl: guideRecord.sourceUrl,
    wordCount
  });
}

const groupsInUse = GUIDE_GROUPS.filter((group) => manifestGuides.some((guide) => guide.group === group.id));
const guidesManifest = {
  revision: repoMeta.docsRevision,
  groups: groupsInUse,
  guides: manifestGuides
};

// ---------------------------------------------------------------------------
// 5. Write generated files
// ---------------------------------------------------------------------------
fs.writeFileSync(path.join(generatedDir, 'repo.json'), `${JSON.stringify(repoMeta, null, 2)}\n`);
fs.writeFileSync(path.join(generatedDir, 'release-data.json'), `${JSON.stringify(releasePayload, null, 2)}\n`);
fs.writeFileSync(path.join(generatedDir, 'guides-manifest.json'), `${JSON.stringify(guidesManifest, null, 2)}\n`);
fs.writeFileSync(
  path.join(staticDocsDir, 'search-index.json'),
  `${JSON.stringify({ version: 1, docsVersion: sourceVersion, entries: searchEntries })}\n`
);

const baseLabel = base || '(root)';
console.log(
  `[prepare-content] ${manifestGuides.length} guides, ${searchEntries.length} search sections, ${releasePayload.source} release data (base ${baseLabel}${siteOrigin ? `, origin ${siteOrigin}` : ''})`
);
