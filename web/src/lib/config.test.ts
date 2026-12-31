import { describe, expect, it } from 'vitest';
import { backendLabel, detectConfigChanges } from './config';

describe('capture backend labels', () => {
  it('labels backends for capture controls', () => {
    expect(backendLabel('auto')).toContain('Auto');
    expect(backendLabel('af_packet')).toContain('AF_PACKET');
    expect(backendLabel('libpcap')).toBe('libpcap');
    expect(backendLabel('none')).toBe('No capture');
  });
});

describe('raw configuration change detection', () => {
  it('flags sensitive policy and data-path edits', () => {
    const before = '[general]\nmonitor_confidence = 0.5\n\n[api]\nbind = "127.0.0.1:8787"\n';
    const after = '[general]\nmonitor_confidence = 0.7\n\n[api]\nbind = "127.0.0.1:8787"\n';
    const risk = detectConfigChanges(before, after);
    expect(risk.changed).toBe(true);
    expect(risk.sections).toContain('general');
    expect(risk.warnings.join(' ')).toContain('sensitive sections changed');
    expect(risk.warnings.join(' ')).toContain('general');
  });

  it('reports changed capture and rules sections', () => {
    const before = '[capture]\ninterface = "eth0"\n\n[[rules]]\nname = "a"\n';
    const after = '[capture]\ninterface = "eth1"\n\n[[rules]]\nname = "b"\n[detection]\nenabled = true\n';
    const risk = detectConfigChanges(before, after);
    expect(risk.sections).toEqual(expect.arrayContaining(['capture', 'detection', 'rules']));
    expect(risk.warnings.join(' ')).toContain('capture, detection, rules');
  });

  it('ignores comment-only edits for section detection but reports raw text change', () => {
    const before = '[general]\nmonitor_confidence = 0.5\n';
    const after = '# note\n[general]\nmonitor_confidence = 0.5 # comment\n';
    const risk = detectConfigChanges(before, after);
    expect(risk.changed).toBe(true);
    expect(risk.sections).toEqual([]);
    expect(risk.warnings).toEqual([]);
  });
});
