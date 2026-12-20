#!/usr/bin/env node
/**
 * Strict static file server for the built site. Mounts build/ at BASE_PATH
 * (defaults to /), serves directory index.html files, redirects directory
 * paths to add a trailing slash, and responds with build/404.html (HTTP 404)
 * for missing paths. There is deliberately no SPA history fallback, so broken
 * deep links cannot hide behind a dev server.
 *
 * Used by `npm run preview` and by the e2e runner.
 */
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteRoot = path.resolve(__dirname, '..');
const buildDir = path.join(siteRoot, 'build');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.txt': 'text/plain; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
  '.map': 'application/json; charset=utf-8'
};

export function normalizeBase(raw) {
  const value = String(raw ?? '').trim();
  if (!value || value === '/') return '';
  return `/${value.replace(/^\/+|\/+$/g, '')}`;
}

function safeResolve(urlPath) {
  const normalized = path.posix.normalize(urlPath);
  if (normalized.includes('\0') || normalized.startsWith('..')) return null;
  const target = path.resolve(buildDir, `.${normalized.startsWith('/') ? normalized : `/${normalized}`}`);
  if (target !== buildDir && !target.startsWith(`${buildDir}${path.sep}`)) return null;
  return target;
}

export function createStaticHandler({ base = '', custom404 = true } = {}) {
  return (req, res) => {
    const method = req.method ?? 'GET';
    if (method !== 'GET' && method !== 'HEAD') {
      res.writeHead(405, { 'content-type': 'text/plain; charset=utf-8', allow: 'GET, HEAD' });
      res.end('Method Not Allowed');
      return;
    }
    let pathname;
    try {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      pathname = decodeURIComponent(url.pathname);
    } catch {
      res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('Bad Request');
      return;
    }

    if (base) {
      if (pathname === base) {
        res.writeHead(308, { location: `${base}/${pathname.includes('?') ? '' : ''}` });
        res.end();
        return;
      }
      if (!pathname.startsWith(`${base}/`)) {
        res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
        res.end('Not Found');
        return;
      }
      pathname = pathname.slice(base.length) || '/';
    }

    if (pathname.includes('\0')) {
      res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('Bad Request');
      return;
    }

    const target = safeResolve(pathname);
    if (!target) {
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
      return;
    }

    let stat = null;
    try {
      stat = fs.statSync(target);
    } catch {
      stat = null;
    }

    if (stat?.isDirectory()) {
      if (!pathname.endsWith('/')) {
        const query = req.url && req.url.includes('?') ? req.url.slice(req.url.indexOf('?')) : '';
        res.writeHead(301, { location: `${base}${pathname}/${query}` });
        res.end();
        return;
      }
      const indexFile = path.join(target, 'index.html');
      if (fs.existsSync(indexFile)) {
        serveFile(indexFile, res, method);
        return;
      }
    } else if (stat?.isFile()) {
      serveFile(target, res, method);
      return;
    }

    if (custom404) {
      const notFound = path.join(buildDir, '404.html');
      if (fs.existsSync(notFound)) {
        const body = fs.readFileSync(notFound);
        res.writeHead(404, {
          'content-type': 'text/html; charset=utf-8',
          'content-length': body.length,
          'cache-control': 'no-store'
        });
        res.end(method === 'HEAD' ? undefined : body);
        return;
      }
    }
    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
    res.end('Not Found');
  };
}

function serveFile(filePath, res, method) {
  const ext = path.extname(filePath).toLowerCase();
  const type = MIME[ext] ?? 'application/octet-stream';
  const body = fs.readFileSync(filePath);
  res.writeHead(200, {
    'content-type': type,
    'content-length': body.length,
    'cache-control': 'no-store'
  });
  res.end(method === 'HEAD' ? undefined : body);
}

export async function startStaticServer({ base = '', port = 0, host = '127.0.0.1' } = {}) {
  if (!fs.existsSync(path.join(buildDir, 'index.html'))) {
    throw new Error('build/index.html does not exist. Run "npm run build" first.');
  }
  const normalizedBase = normalizeBase(base);
  const server = http.createServer(createStaticHandler({ base: normalizedBase }));
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, resolve);
  });
  const address = server.address();
  const actualPort = typeof address === 'object' && address ? address.port : port;
  const origin = `http://${host}:${actualPort}`;
  const url = `${origin}${normalizedBase}/`;
  return {
    server,
    origin,
    base: normalizedBase,
    url,
    port: actualPort,
    close: () => new Promise((resolve) => server.close(() => resolve()))
  };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const args = process.argv.slice(2);
  const portArgIndex = args.indexOf('--port');
  const baseArgIndex = args.indexOf('--base');
  const rawBase = baseArgIndex >= 0 ? args[baseArgIndex + 1] : process.env.BASE_PATH ?? '';
  const base = normalizeBase(rawBase);
  const port = portArgIndex >= 0 ? Number(args[portArgIndex + 1]) : Number(process.env.PORT ?? 4173);
  const metaPath = path.join(buildDir, '.build-meta.json');
  if (fs.existsSync(metaPath)) {
    try {
      const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
      if (meta.base !== base) {
        console.warn(
          `[serve-build] Warning: build/ was produced with base "${meta.base || '(root)'}" but serving with base "${base || '(root)'}". Rebuild with BASE_PATH=${base}.`
        );
      }
    } catch {
      // ignore malformed marker
    }
  }
  const server = await startStaticServer({ base, port });
  console.log(`[serve-build] Serving build/ at ${server.url} (mounted at ${server.base || '/'})`);
  console.log('[serve-build] Press Ctrl+C to stop.');
  const shutdown = async () => {
    await server.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
