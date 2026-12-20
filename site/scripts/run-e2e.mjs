#!/usr/bin/env node
/**
 * Runs the Playwright browser journey suite against the built static site.
 *
 *  - Ensures build/ exists and was produced for the current BASE_PATH (builds if not).
 *  - Starts the strict static server mounted at BASE_PATH (no history fallback).
 *  - Runs the Playwright tests in tests/e2e with base-aware URLs.
 *
 * The regular suite never calls GitHub or any external network service.
 */
import fs from 'node:fs';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { normalizeBase, startStaticServer } from './serve-build.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteRoot = path.resolve(__dirname, '..');
const buildDir = path.join(siteRoot, 'build');
const base = normalizeBase(process.env.BASE_PATH ?? '');

function newestMtime(target) {
  let newest = 0;
  const stack = [target];
  while (stack.length) {
    const current = stack.pop();
    let stat;
    try {
      stat = fs.statSync(current);
    } catch {
      continue;
    }
    if (stat.isDirectory()) {
      for (const entry of fs.readdirSync(current)) stack.push(path.join(current, entry));
    } else if (stat.mtimeMs > newest) {
      newest = stat.mtimeMs;
    }
  }
  return newest;
}

function baseMatchesBuild() {
  if (!fs.existsSync(path.join(buildDir, 'index.html'))) return false;
  const metaPath = path.join(buildDir, '.build-meta.json');
  if (!fs.existsSync(metaPath)) return false;
  try {
    const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    if (meta.base !== base) return false;
    const builtAt = fs.statSync(path.join(buildDir, 'index.html')).mtimeMs;
    const inputs = [
      path.join(siteRoot, 'src'),
      path.join(siteRoot, 'static'),
      path.join(siteRoot, 'data'),
      path.join(siteRoot, 'vite.config.ts'),
      path.join(siteRoot, 'package.json'),
      path.join(siteRoot, 'scripts/prepare-content.mjs')
    ];
    return inputs.every((input) => newestMtime(input) <= builtAt);
  } catch {
    return false;
  }
}

if (!baseMatchesBuild()) {
  console.log(`[test:e2e] Build missing or for a different base; running production build (BASE_PATH="${base}")…`);
  const build = spawnSync('npm', ['run', 'build'], {
    cwd: siteRoot,
    stdio: 'inherit',
    env: { ...process.env, BASE_PATH: base }
  });
  if (build.status !== 0) process.exit(build.status ?? 1);
}

const server = await startStaticServer({ base, port: 0 });
console.log(`[test:e2e] Serving build/ at ${server.url} (base "${base || '(root)'}")`);

const playwrightBin = path.join(siteRoot, 'node_modules', '.bin', 'playwright');
// Spawn asynchronously: this process also hosts the static server, so blocking
// the event loop with spawnSync would stall every browser request.
const child = spawn(
  playwrightBin,
  ['test', '--config', path.join(siteRoot, 'tests/e2e/playwright.config.ts'), ...process.argv.slice(2)],
  {
    cwd: siteRoot,
    stdio: 'inherit',
    env: {
      ...process.env,
      BASE_PATH: base,
      E2E_BASE_URL: server.origin,
      E2E_APP_URL: server.url
    }
  }
);
const status = await new Promise((resolve) => {
  child.on('error', () => resolve(1));
  child.on('close', (code, signal) => resolve(signal ? 1 : (code ?? 1)));
});

await server.close();
process.exit(status);
