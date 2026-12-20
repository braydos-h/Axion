import { describe, expect, it } from 'vitest';
import { absoluteUrl, assetUrl, basePath, href, sectionForPath, validateDemoUrl } from '#lib/config/site';
import rawScenarios from '../../data/scenarios.json';
import rawSnapshot from '../../data/release.snapshot.json';

const B = basePath;

describe('site configuration and companion copies', () => {
  it('keeps internal URL generation in one base-aware helper', () => {
    expect(basePath === '' || basePath.startsWith('/')).toBe(true);
    expect(href('/')).toBe(`${B}/`);
    expect(href('/demo/?scenario=socks5-proxy&step=policy')).toBe(`${B}/demo/?scenario=socks5-proxy&step=policy`);
    expect(href('docs/rules/')).toBe(`${B}/docs/rules/`);
    expect(href('https://github.com/braydos-h/Axion')).toBe('https://github.com/braydos-h/Axion');
    expect(assetUrl('favicon.svg')).toBe(`${B}/favicon.svg`);
    expect(assetUrl('/console/console-overview.png')).toBe(`${B}/console/console-overview.png`);
    expect(absoluteUrl('/demo/')).toBe(`${B}/demo/`);
    expect(sectionForPath(`${B}/demo/`)).toBe('demo');
    expect(sectionForPath(`${B}/console/`)).toBe('console');
    expect(sectionForPath(`${B}/detection/`)).toBe('detection');
    expect(sectionForPath(`${B}/docs/api/`)).toBe('docs');
    expect(sectionForPath(`${B}/download/`)).toBe('download');
    expect(sectionForPath(`${B}/`)).toBe('product');
  });

  it('only accepts explicit non-loopback HTTPS demo destinations', () => {
    expect(validateDemoUrl('')).toBeNull();
    expect(validateDemoUrl('http://demo.example.com/')).toBeNull();
    expect(validateDemoUrl('https://localhost:8787/')).toBeNull();
    expect(validateDemoUrl('https://127.0.0.1/')).toBeNull();
    expect(validateDemoUrl('https://user:pass@demo.example.com/')).toBeNull();
    expect(validateDemoUrl('not a url')).toBeNull();
    expect(validateDemoUrl('https://demo.example.com/demo/')).toBe('https://demo.example.com/demo');
  });

  it('copies and preserves the companion scenario and release snapshot data', () => {
    expect((rawScenarios as any).schemaVersion).toBe(1);
    expect((rawScenarios as any).kind).toBe('guided-example');
    expect((rawScenarios as any).source.repository).toBe('https://github.com/braydos-h/Axion');
    expect((rawScenarios as any).source.revision).toBe('31261ecd23598ad7ba037a7c522c5c14ea2fcdee');
    expect((rawScenarios as any).scenarios).toHaveLength(7);
    expect(rawSnapshot.asOf).toBe('2026-12-19');
    expect(rawSnapshot.release.tag_name).toBe('v1.0.0');
    expect(rawSnapshot.release.assets).toHaveLength(3);
  });
});
