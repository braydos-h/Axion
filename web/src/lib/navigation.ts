import {
  Cable,
  Eye,
  FlaskConical,
  LayoutDashboard,
  Network,
  Server,
  Settings,
  Siren,
  SlidersHorizontal,
} from '@lucide/svelte';

export interface NavItem {
  id: string;
  label: string;
  description: string;
  icon: any;
}

export interface NavGroup {
  label: string;
  items: NavItem[];
}

export const navGroups: NavGroup[] = [
  {
    label: 'Monitor',
    items: [
      { id: 'overview', label: 'Overview', description: 'Sensor health, traffic and recent activity', icon: LayoutDashboard },
      { id: 'flows', label: 'Flows', description: 'Search traffic and inspect why a label was applied', icon: Network },
      { id: 'detections', label: 'Detections', description: 'Triage detection events and evidence', icon: Siren },
      { id: 'visibility', label: 'Visibility', description: 'Explore observed encryption and evidence', icon: Eye },
    ],
  },
  {
    label: 'Control',
    items: [
      { id: 'policies', label: 'Policies', description: 'Edit and apply label-only rules as TOML', icon: SlidersHorizontal },
      { id: 'capture', label: 'Capture', description: 'Passive capture interfaces and source status', icon: Cable },
    ],
  },
  {
    label: 'Investigate',
    items: [
      { id: 'pcap', label: 'PCAP Lab', description: 'Analyze a capture or sample without touching live traffic', icon: FlaskConical },
    ],
  },
  {
    label: 'Operate',
    items: [
      { id: 'system', label: 'System', description: 'Health, logs, audit and diagnostics', icon: Server },
      { id: 'settings', label: 'Settings', description: 'Console preferences and configuration', icon: Settings },
    ],
  },
];

export const pageMeta: Record<string, { title: string; description: string }> = {
  overview: { title: 'Overview', description: 'Live sensor state, traffic shape and recent evidence.' },
  flows: { title: 'Flows', description: 'Search observed flows and trace why a label was applied.' },
  detections: { title: 'Detections', description: 'Triage events with the evidence, confidence and rule that produced them.' },
  visibility: { title: 'Visibility', description: 'Observed encryption layers and evidence.' },
  policies: { title: 'Policies', description: 'Edit label-only policy rules as TOML and apply atomically.' },
  capture: { title: 'Capture', description: 'Control passive capture and inspect the observation path.' },
  pcap: { title: 'PCAP Lab', description: 'Replay a capture through an isolated detection-only engine.' },
  system: { title: 'System', description: 'Logs, audit trail and support diagnostics.' },
  settings: { title: 'Settings', description: 'Manage console preferences and configuration.' },
};
