export const displayModes = ['compact', 'standard', 'advanced'] as const;
export type DisplayMode = (typeof displayModes)[number];

export const sections = {
  overview: { traffic: 1, recent: 1, pihole: 2 },
  flows: { filters: 2 },
  detections: { filters: 2, feedback: 1, compatibilityFields: 1, corpus: 2, regressions: 2 },
  flow: { findings: 1, transport: 1, application: 1, fingerprints: 2, trace: 1, parser: 2, raw: 2 },
  detection: { findings: 1, evidence: 1, correlation: 2 },
  pcap: { samples: 1, flowProtocol: 1, flowFingerprints: 2, flowEvidence: 2, eventEvidence: 2 },
} as const;
export type DisplayScope = keyof typeof sections;

export const optionalColumns = {
  flows: {
    seen: ['Last seen', 1], target: ['SNI / host / DNS', 1], dns: ['DNS correlation', 2],
    bytes: ['Bytes', 1], rule: ['Matched rule', 1],
  },
  detections: {
    time: ['Time', 1], dns: ['DNS correlation', 2], evidence: ['Evidence', 1],
    rule: ['Rule', 1], feedback: ['Local feedback', 1],
  },
  overview: { target: ['SNI / host', 1], bytes: ['Bytes', 1] },
  pcap: { frames: ['Frames', 1], flows: ['Flows', 1], events: ['Events', 2], created: ['Created', 1] },
} as const;
export type TableScope = keyof typeof optionalColumns;

export interface DisplayPreferences {
  mode: DisplayMode;
  sections: Record<string, boolean>;
  columns: Record<string, boolean>;
}

export function defaultDisplayPreferences(): DisplayPreferences {
  return { mode: 'standard', sections: {}, columns: {} };
}

function sectionKeys(scope: DisplayScope) {
  return Object.keys(sections[scope]).map((key) => `${scope}.${key}`);
}

export function setScopeSections(preferences: DisplayPreferences, scope: DisplayScope, open: boolean) {
  return { ...preferences, sections: { ...preferences.sections, ...Object.fromEntries(sectionKeys(scope).map((key) => [key, open])) } };
}

function knownBooleans(value: unknown, keys: string[]): Record<string, boolean> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {};
  const input = value as Record<string, unknown>;
  return Object.fromEntries(keys.filter((key) => typeof input[key] === 'boolean').map((key) => [key, input[key] as boolean]));
}

function optionKeys(options: Record<string, object>) {
  return Object.entries(options).flatMap(([scope, keys]) => Object.keys(keys).map((key) => `${scope}.${key}`));
}

export function readDisplayPreferences(json: string | null): DisplayPreferences {
  if (!json) return defaultDisplayPreferences();
  try {
    const value: Partial<DisplayPreferences> | null = JSON.parse(json);
    if (!value || typeof value !== 'object') return defaultDisplayPreferences();
    return {
      mode: displayModes.find((mode) => mode === value.mode) ?? 'standard',
      sections: knownBooleans(value.sections, optionKeys(sections)),
      columns: knownBooleans(value.columns, optionKeys(optionalColumns)),
    };
  } catch {
    return defaultDisplayPreferences();
  }
}

export function sectionOpen(preferences: DisplayPreferences, scope: DisplayScope, key: string): boolean {
  const options: Record<string, number> = sections[scope];
  return preferences.sections[`${scope}.${key}`] ?? displayModes.indexOf(preferences.mode) >= options[key];
}

export function columnVisible(preferences: DisplayPreferences, scope: TableScope, key: string): boolean {
  const options: Record<string, readonly [string, number]> = optionalColumns[scope];
  return preferences.columns[`${scope}.${key}`] ?? displayModes.indexOf(preferences.mode) >= options[key][1];
}
