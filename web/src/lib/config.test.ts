import { describe, expect, it } from 'vitest';
import { detectConfigChanges } from './config';

describe('raw configuration change detection', () => {
  it('flags a raw edit that arms enforcement without confirmation', () => {
    const before = '[general]\nmode = "monitor"\ndry_run = false\n\n[api]\nbind = "127.0.0.1:8787"\n';
    const after = '[general]\nmode = "enforce"\ndry_run = false\n\n[api]\nbind = "127.0.0.1:8787"\n';
    const risk = detectConfigChanges(before, after);
    expect(risk.changed).toBe(true);
    expect(risk.armsEnforcement).toBe(true);
    expect(risk.sections).toContain('general');
    expect(risk.warnings.join(' ')).toContain('Inline enforcement is configured active');
    expect(risk.modeBefore).toBe('monitor');
    expect(risk.modeAfter).toBe('enforce');
  });

  it('flags dry-run enforcement and sensitive policy/firewall edits', () => {
    const before = '[general]\nmode = "monitor"\ndry_run = false\n\n[[rules]]\nname = "a"\n';
    const after = '[general]\nmode = "enforce"\ndry_run = true\n\n[[rules]]\nname = "b"\n[firewall]\nqueue_num = 78\n';
    const risk = detectConfigChanges(before, after);
    expect(risk.armsEnforcement).toBe(false);
    expect(risk.dryRunAfter).toBe(true);
    expect(risk.sections).toEqual(expect.arrayContaining(['firewall', 'general', 'rules']));
    expect(risk.warnings.join(' ')).toContain('dry-run');
    expect(risk.warnings.join(' ')).toContain('Engine mode changes');
    expect(risk.warnings.join(' ')).toContain('dry_run changes');
  });

  it('ignores comment-only edits for section detection but reports raw text change', () => {
    const before = '[general]\nmode = "monitor"\n';
    const after = '# note\n[general]\nmode = "monitor" # comment\n';
    const risk = detectConfigChanges(before, after);
    expect(risk.changed).toBe(true);
    expect(risk.sections).toEqual([]);
    expect(risk.warnings).toEqual([]);
  });
});
