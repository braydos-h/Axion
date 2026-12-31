export function backendLabel(backend: string): string {
  switch (backend) {
    case 'af_packet':
      return 'AF_PACKET (native)';
    case 'libpcap':
      return 'libpcap';
    case 'none':
      return 'No capture';
    default:
      return 'Auto (AF_PACKET, then libpcap)';
  }
}

export interface ConfigChangeRisk {
  changed: boolean;
  sections: string[];
  warnings: string[];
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

function parseRaw(text: string): { sections: Map<string, string[]> } {
  const sections = new Map<string, string[]>();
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
  }
  return { sections };
}

/**
 * Summarize semantic risks in a raw configuration edit before it is applied.
 * The console highlights sensitive policy and data-path sections so a raw edit
 * is reviewed deliberately before it is written.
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
  const warnings: string[] = [];
  const sensitive = new Set([
    'general', 'detection', 'rules', 'policy', 'capture', 'api', 'telemetry',
  ]);
  const sensitiveChanged = sections.filter((name) => sensitive.has(name));
  if (sensitiveChanged.length > 0) {
    warnings.push(`Security- or data-path-sensitive sections changed: ${sensitiveChanged.join(', ')}.`);
  }
  return { changed, sections, warnings };
}
