import repoMeta from '#lib/content/generated/repo.json';

export const basePath: string = (__BASE_PATH__ ?? '').replace(/\/+$/, '');

function normalizeOrigin(value: string): string {
  const trimmed = String(value ?? '').trim().replace(/\/+$/, '');
  if (!trimmed) return '';
  try {
    const url = new URL(trimmed);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return '';
    if (url.username || url.password || url.search || url.hash) return '';
    if (url.pathname && url.pathname !== '/') return '';
    return url.origin;
  } catch {
    return '';
  }
}

export const siteOrigin: string = normalizeOrigin(__SITE_ORIGIN__ ?? '');

/** Only accept an explicit HTTPS demo destination with no embedded credentials. */
export function validateDemoUrl(value: string): string | null {
  const trimmed = String(value ?? '').trim();
  if (!trimmed) return null;
  try {
    const url = new URL(trimmed);
    if (url.protocol !== 'https:') return null;
    if (url.username || url.password) return null;
    const host = url.hostname.toLowerCase();
    if (host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '0.0.0.0') return null;
    return url.toString().replace(/\/+$/, '');
  } catch {
    return null;
  }
}

export const publicDemoUrl: string | null = validateDemoUrl(__PUBLIC_DEMO_URL__ ?? '');

/** Single place that prefixes internal site paths with the configured base path. */
export function href(path: string): string {
  if (!path) return basePath || '/';
  if (/^(https?:|mailto:|tel:)/i.test(path)) return path;
  const [pathPart, suffix = ''] = splitSuffix(path);
  const normalized = pathPart.startsWith('/') ? pathPart : `/${pathPart}`;
  const joined = `${basePath}${normalized === '/' && basePath ? '/' : normalized}`;
  return `${joined}${suffix}`;
}

function splitSuffix(path: string): [string, string] {
  const index = path.search(/[?#]/);
  if (index === -1) return [path, ''];
  return [path.slice(0, index), path.slice(index)];
}

/** Prefix a file inside static/ with the configured base path. */
export function assetUrl(file: string): string {
  const clean = file.replace(/^\/+/, '');
  return `${basePath}/${clean}`;
}

/** Absolute URL when SITE_ORIGIN is configured; otherwise the base-prefixed path. */
export function absoluteUrl(path: string): string {
  const local = href(path);
  if (!siteOrigin) return local;
  return `${siteOrigin}${local.startsWith('/') ? local : `/${local}`}`;
}

export const site = {
  name: 'Axion',
  tagline: 'Deep packet inspection for Linux',
  description:
    'Axion is an open-source deep packet inspection engine in Rust for Linux. Trace traffic from the first packet to the rule that matched, try seven guided scenarios in the browser, and verify the published release.',
  license: 'GPL-3.0-only',
  repository: repoMeta.repoUrl
} as const;

export interface NavLink {
  label: string;
  path: string;
  section: string;
  external?: boolean;
}

export const primaryNav: NavLink[] = [
  { label: 'Product', path: '/', section: 'product' },
  { label: 'Demo Lab', path: '/demo/', section: 'demo' },
  { label: 'Console', path: '/console/', section: 'console' },
  { label: 'Detection', path: '/detection/', section: 'detection' },
  { label: 'Docs', path: '/docs/', section: 'docs' }
];

export const githubNav: NavLink = {
  label: 'GitHub',
  path: repoMeta.repoUrl,
  section: 'github',
  external: true
};

export const downloadNav: NavLink = {
  label: 'Download',
  path: '/download/',
  section: 'download'
};

export function sectionForPath(pathname: string): string {
  const trimmed = basePath && pathname.startsWith(basePath) ? pathname.slice(basePath.length) || '/' : pathname;
  if (trimmed === '/') return 'product';
  if (trimmed.startsWith('/demo')) return 'demo';
  if (trimmed.startsWith('/console')) return 'console';
  if (trimmed.startsWith('/detection')) return 'detection';
  if (trimmed.startsWith('/docs')) return 'docs';
  if (trimmed.startsWith('/download')) return 'download';
  if (trimmed.startsWith('/releases')) return 'releases';
  return '';
}

export interface FooterLink {
  label: string;
  path: string;
  external?: boolean;
}

export interface FooterGroup {
  title: string;
  links: FooterLink[];
}

export const footerGroups: FooterGroup[] = [
  {
    title: 'Product',
    links: [
      { label: 'Demo Lab', path: '/demo/' },
      { label: 'Console tour', path: '/console/' },
      { label: 'Detection matrix', path: '/detection/' },
      { label: 'Download', path: '/download/' },
      { label: 'Releases', path: '/releases/' }
    ]
  },
  {
    title: 'Learn',
    links: [
      { label: 'Documentation', path: '/docs/' },
      { label: 'Detection methodology', path: '/docs/detection/' },
      { label: 'Rules reference', path: '/docs/rules/' },
      { label: 'Testing & measurement', path: '/docs/testing/' },
      { label: 'Deployment', path: '/docs/deployment/' },
      { label: 'Changelog', path: repoMeta.links.changelog, external: true }
    ]
  },
  {
    title: 'Project',
    links: [
      { label: 'Source on GitHub', path: repoMeta.links.repository, external: true },
      { label: 'Published releases', path: repoMeta.links.releases, external: true },
      { label: 'License (GPL-3.0-only)', path: repoMeta.links.license, external: true },
      { label: 'Contributing guide', path: repoMeta.links.contributing, external: true },
      { label: 'Report a bug or request a feature', path: repoMeta.links.issues, external: true },
      { label: 'Report a vulnerability privately', path: repoMeta.links.security, external: true }
    ]
  }
];
