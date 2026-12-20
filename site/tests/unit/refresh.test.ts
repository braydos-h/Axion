import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { normalizeReleaseData } from '#lib/content/releases';
import { siteRoot } from './helpers';

const script = path.join(siteRoot, 'scripts/refresh-releases.mjs');

function makeRelease(tag: string, overrides: Record<string, unknown> = {}) {
  const assets = [
    {
      name: `axion-${tag}-linux-x86_64.tar.gz`,
      size: 1111,
      browser_download_url: `https://github.com/braydos-h/Axion/releases/download/${tag}/axion-${tag}-linux-x86_64.tar.gz`
    },
    {
      name: `axion-${tag}-linux-aarch64.tar.gz`,
      size: 2222,
      browser_download_url: `https://github.com/braydos-h/Axion/releases/download/${tag}/axion-${tag}-linux-aarch64.tar.gz`
    },
    {
      name: 'SHA256SUMS',
      size: 199,
      browser_download_url: `https://github.com/braydos-h/Axion/releases/download/${tag}/SHA256SUMS`
    }
  ];
  return {
    tag_name: tag,
    name: `Axion ${tag}`,
    published_at: '2026-12-20T10:00:00Z',
    html_url: `https://github.com/braydos-h/Axion/releases/tag/${tag}`,
    prerelease: false,
    draft: false,
    body: `Notes for ${tag}`,
    assets,
    ...overrides
  };
}

let server: http.Server | null = null;
let tempDir: string | null = null;

afterEach(async () => {
  if (server) {
    await new Promise<void>((resolve) => server!.close(() => resolve()));
    server = null;
  }
  if (tempDir) {
    fs.rmSync(tempDir, { recursive: true, force: true });
    tempDir = null;
  }
});

async function runMock(routes: (req: http.IncomingMessage, res: http.ServerResponse) => void) {
  server = http.createServer(routes);
  await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : 0;
  return `http://127.0.0.1:${port}`;
}

async function runScript(apiBase: string, outputPath: string) {
  return new Promise<{ code: number; stdout: string; stderr: string }>((resolve) => {
    const child = spawn(process.execPath, [script], {
      env: {
        ...process.env,
        AXION_GITHUB_API_BASE: apiBase,
        AXION_RELEASES_OUTPUT: outputPath
      }
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => (stdout += chunk));
    child.stderr.on('data', (chunk) => (stderr += chunk));
    child.on('close', (code) => resolve({ code: code ?? 1, stdout, stderr }));
  });
}

function tmpOutput() {
  tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'axion-refresh-'));
  return { dir: tempDir, file: path.join(tempDir, 'releases.json') };
}

describe('explicit release refresh script', () => {
  it('writes validated live data, skips drafts, and marks truncation', async () => {
    const out = tmpOutput();
    const releases = [
      makeRelease('v2.1.0-rc.1', { prerelease: true }),
      makeRelease('v2.0.0'),
      makeRelease('v3.0.0', { draft: true }),
      makeRelease('v1.5.0')
    ];
    const apiBase = await runMock((req, res) => {
      const url = req.url ?? '';
      if (url.startsWith('/repos/braydos-h/Axion/releases/latest')) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(releases[1]));
        return;
      }
      if (url.startsWith('/repos/braydos-h/Axion/releases?per_page=30')) {
        res.writeHead(200, {
          'content-type': 'application/json',
          link: '<https://api.github.com/repositories/1/releases?page=2>; rel="next"'
        });
        res.end(JSON.stringify(releases));
        return;
      }
      res.writeHead(404);
      res.end();
    });

    const result = await runScript(apiBase, out.file);
    expect(result.code, result.stderr).toBe(0);
    const written = JSON.parse(fs.readFileSync(out.file, 'utf8'));
    expect(written.source).toBe('live');
    expect(written.truncated).toBe(true);
    expect(typeof written.fetchedAt).toBe('string');
    expect(written.releases.map((item: { tag_name: string }) => item.tag_name)).toEqual([
      'v2.1.0-rc.1',
      'v2.0.0',
      'v1.5.0'
    ]);
    expect(written.releases.some((item: { draft?: boolean }) => item.draft === true)).toBe(false);

    const normalized = normalizeReleaseData(written);
    expect(normalized.source).toBe('live');
    expect(normalized.latestStable?.tag).toBe('v2.0.0');
    expect(normalized.prereleases.map((item) => item.tag)).toEqual(['v2.1.0-rc.1']);
    expect(normalized.truncated).toBe(true);
    expect(normalized.latestStable?.assets).toHaveLength(3);
  });

  it('accepts an empty release list as valid live data', async () => {
    const out = tmpOutput();
    const apiBase = await runMock((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('[]');
    });
    const result = await runScript(apiBase, out.file);
    expect(result.code, result.stderr).toBe(0);
    const written = JSON.parse(fs.readFileSync(out.file, 'utf8'));
    expect(written.source).toBe('live');
    expect(written.releases).toEqual([]);
    const normalized = normalizeReleaseData(written);
    expect(normalized.failed).toBe(false);
    expect(normalized.latestStable).toBeNull();
  });

  it('leaves existing data untouched on GitHub outage, rate limit, redirects or bad payloads', async () => {
    const scenarios: Array<{ label: string; status?: number; body?: string; contentType?: string }> = [
      { label: 'HTTP 500', status: 500, body: '{"message":"boom"}' },
      { label: 'rate limit 403', status: 403, body: '{"message":"API rate limit exceeded"}' },
      { label: 'malformed JSON', status: 200, body: '{nope' },
      { label: 'non-array list', status: 200, body: JSON.stringify({ message: 'unexpected' }) }
    ];
    for (const scenario of scenarios) {
      const out = tmpOutput();
      fs.writeFileSync(out.file, '{"sentinel":true}\n');
      const apiBase = await runMock((req, res) => {
        res.writeHead(scenario.status ?? 200, { 'content-type': scenario.contentType ?? 'application/json' });
        res.end(scenario.body ?? '');
      });
      const result = await runScript(apiBase, out.file);
      expect(result.code, scenario.label).not.toBe(0);
      expect(fs.readFileSync(out.file, 'utf8'), scenario.label).toBe('{"sentinel":true}\n');
    }
  });

  it('rejects releases that do not belong to the configured repository', async () => {
    const out = tmpOutput();
    fs.writeFileSync(out.file, '{"sentinel":true}\n');
    const bad = makeRelease('v2.0.0', {
      html_url: 'https://github.com/evil/Axion/releases/tag/v2.0.0'
    });
    const apiBase = await runMock((req, res) => {
      const url = req.url ?? '';
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(url.includes('/latest') ? bad : [bad]));
    });
    const result = await runScript(apiBase, out.file);
    expect(result.code).not.toBe(0);
    expect(result.stderr).toContain('does not match');
    expect(fs.readFileSync(out.file, 'utf8')).toBe('{"sentinel":true}\n');

    // Asset download URLs on another host/repo are rejected too.
    const out2 = tmpOutput();
    fs.writeFileSync(out2.file, '{"sentinel":true}\n');
    const badAsset = makeRelease('v2.0.0');
    badAsset.assets[0].browser_download_url = 'https://evil.example/axion-v2.0.0-linux-x86_64.tar.gz';
    const apiBase2 = await runMock((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify((req.url ?? '').includes('/latest') ? badAsset : [badAsset]));
    });
    const result2 = await runScript(apiBase2, out2.file);
    expect(result2.code).not.toBe(0);
    expect(fs.readFileSync(out2.file, 'utf8')).toBe('{"sentinel":true}\n');
  });

  it('fails cleanly when the API is unreachable (timeout/outage)', async () => {
    const out = tmpOutput();
    // Obtain an unused port by starting and immediately closing a server.
    const tempServer = http.createServer();
    await new Promise<void>((resolve) => tempServer.listen(0, '127.0.0.1', () => resolve()));
    const address = tempServer.address();
    const port = typeof address === 'object' && address ? address.port : 1;
    await new Promise<void>((resolve) => tempServer.close(() => resolve()));
    const result = await runScript(`http://127.0.0.1:${port}`, out.file);
    expect(result.code).not.toBe(0);
    expect(fs.existsSync(out.file)).toBe(false);
    expect(result.stderr).toContain('No changes written');
  });
});
