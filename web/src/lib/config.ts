export interface ConfigChangeRisk {
  changed: boolean;
  sections: string[];
  warnings: string[];
  armsEnforcement: boolean;
  dryRunAfter: boolean | null;
  modeBefore: string | null;
  modeAfter: string | null;
}

function stripComment(line: string): string {
  let quoted = false;
  let quoteChar = '';
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (quoted) {
      if (ch === quoteChar && line[i - 1] !== '\\') quoted = false;
    } else if (ch === '"' || ch === "'") {
      quoted = true;
      quoteChar = ch;
    } else if (ch === '#') {
      return line.slice(0, i);
    }
  }
  return line;
}

function parseRaw(text: string): { sections: Map<string, string[]>; general: Record<string, string> } {
  const sections = new Map<string, string[]>();
  const general: Record<string, string> = {};
  let current = '';
  for (const rawLine of text.replace(/\r\n/g, '\n').split('\n')) {
    const line = stripComment(rawLine).trim();
    if (!line) continue;
    const header = line.match(/^\[\[?([^\]]+)\]\]?$/);
    if (header) {
      current = header[1].trim();
      if (!sections.has(current)) sections.set(current, []);
      continue;
    }
    if (!sections.has(current)) sections.set(current, []);
    sections.get(current)!.push(line.replace(/\s+/g, ' '));
    if (current === 'general') {
      const eq = line.indexOf('=');
      if (eq > 0) {
        const key = line.slice(0, eq).trim();
        let value = line.slice(eq + 1).trim();
        value = value.replace(/^["']|["']$/g, '');
        general[key] = value;
      }
    }
  }
  return { sections, general };
}

/**
 * Summarize semantic risks in a raw configuration edit before it is applied.
 * The backend hot-applies general.mode/dry_run and policy/firewall changes, so
 * the console must never arm enforcement with a single unconfirmed click.
 */
export function detectConfigChanges(beforeText: string, afterText: string): ConfigChangeRisk {
  const before = parseRaw(beforeText);
  const after = parseRaw(afterText);
  const changed = beforeText.replace(/\r\n/g, '\n').trim() !== afterText.replace(/\r\n/g, '\n').trim();
  const names = new Set<string>([...before.sections.keys(), ...after.sections.keys()]);
  const sections: string[] = [];
  for (const name of [...names].sort()) {
    const a = (before.sections.get(name) ?? []).join('\n');
    const b = (after.sections.get(name) ?? []).join('\n');
    if (a !== b) sections.push(name || 'top-level');
  }
  const modeBefore = before.general.mode ?? null;
  const modeAfter = after.general.mode ?? null;
  const dryBefore = before.general.dry_run === undefined ? null : before.general.dry_run === 'true';
  const dryAfter = after.general.dry_run === undefined ? null : after.general.dry_run === 'true';
  const warnings: string[] = [];
  const armsEnforcement = modeAfter === 'enforce' && dryAfter === false;
  if (armsEnforcement && (modeBefore !== 'enforce' || dryBefore !== false)) {
    warnings.push(
      'Inline enforcement is configured active (mode = "enforce", dry_run = false) in this draft. If an NFQUEUE queue is attached, applying now starts dropping/rejecting packets immediately without the Capture & Enforcement confirmation ladder.',
    );
  } else if (modeAfter === 'enforce' && dryAfter === true) {
    warnings.push('Inline enforcement dry-run is selected: policy verdicts are evaluated but packets remain accepted.');
  }
  if (modeBefore !== modeAfter && modeBefore !== null && modeAfter !== null) {
    warnings.push(`Engine mode changes from "${modeBefore}" to "${modeAfter}".`);
  }
  if (dryBefore !== null && dryAfter !== null && dryBefore !== dryAfter) {
    warnings.push(`dry_run changes from ${dryBefore} to ${dryAfter}.`);
  }
  const sensitive = new Set([
    'general', 'rules', 'policy', 'endpoint_policies', 'firewall', 'capture',
    'api', 'wireguard', 'integrations.pihole', 'integrations', 'telemetry',
  ]);
  const sensitiveChanged = sections.filter((name) => sensitive.has(name));
  if (sensitiveChanged.length > 0 && warnings.length === 0) {
    warnings.push(`Security- or data-path-sensitive sections changed: ${sensitiveChanged.join(', ')}.`);
  }
  return { changed, sections, warnings, armsEnforcement, dryRunAfter: dryAfter, modeBefore, modeAfter };
}
