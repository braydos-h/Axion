import {
  BellRing,
  BookOpen,
  Cable,
  CirclePlay,
  Database,
  FlaskConical,
  LayoutDashboard,
  Network,
  Plug,
  RefreshCw,
  Server,
  Shield,
  Siren,
  SlidersHorizontal,
  Users,
  Waypoints,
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
      { id: 'flows', label: 'Flows', description: 'Search traffic and inspect why a verdict happened', icon: Network },
      { id: 'detections', label: 'Detections', description: 'Triage detection events and evidence', icon: Siren },
      { id: 'devices', label: 'Devices', description: 'Passive device inventory, groups and scoped policies', icon: Users },
      { id: 'history', label: 'Traffic History', description: 'Searchable persisted flows, totals, retention and purge', icon: Database },
    ],
  },
  {
    label: 'Control',
    items: [
      { id: 'gateway', label: 'Gateway', description: 'Zones, stateful firewall, NAT, DPI queues and transactional recovery', icon: Shield },
      { id: 'policies', label: 'Policies', description: 'Edit, simulate, diff and apply rules', icon: SlidersHorizontal },
      { id: 'capture', label: 'Capture & Enforcement', description: 'Interfaces, queue health and the enforcement ladder', icon: Cable },
      { id: 'integrations', label: 'Integrations', description: 'Optional Pi-hole DNS visibility and flow correlation', icon: Plug },
      { id: 'wireguard', label: 'WireGuard', description: 'Generate WireGuard client configs and feed tunnel traffic into DPI', icon: Waypoints },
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
      { id: 'alerts', label: 'Alerts', description: 'Inbox, rules and webhook delivery', icon: BellRing },
      { id: 'system', label: 'System', description: 'Health, logs, audit, backups and configuration', icon: Server },
      { id: 'updates', label: 'Updates', description: 'Check for releases and install signed updates', icon: RefreshCw },
    ],
  },
  {
    label: 'Learn',
    items: [
      { id: 'demos', label: 'Demo Lab', description: 'Guided replays through the real analysis pipeline', icon: CirclePlay },
      { id: 'reference', label: 'Reference', description: 'Detection matrix, rule fields and shortcuts', icon: BookOpen },
    ],
  },
];

export const pageMeta: Record<string, { title: string; description: string }> = {
  overview: { title: 'Overview', description: 'Live sensor state, traffic shape and recent evidence.' },
  flows: { title: 'Flows', description: 'Search observed flows and trace exactly why a verdict was reached.' },
  detections: { title: 'Detections', description: 'Triage events with the evidence, confidence and rule that produced them.' },
  devices: { title: 'Devices', description: 'Passively observed devices with evidence, confidence, groups and scoped policies.' },
  history: { title: 'Traffic History', description: 'Searchable finalized flow history with bounded persistence, retention and purge.' },
  gateway: { title: 'Gateway', description: 'Manage zones, stateful firewall policy, NAT, DPI queue integration and transactional rollback.' },
  policies: { title: 'Policies', description: 'Build rules, simulate against observed traffic and apply atomically.' },
  capture: { title: 'Capture & Enforcement', description: 'Control the data path and move deliberately from monitor to enforcement.' },
  integrations: { title: 'Integrations', description: 'Optional read-only Pi-hole DNS integration, analytics and flow correlation.' },
  wireguard: { title: 'WireGuard', description: 'Client WireGuard configs, peer management and decrypted-traffic capture.' },
  pcap: { title: 'PCAP Lab', description: 'Replay a capture through an isolated monitor-only engine.' },
  alerts: { title: 'Alerts', description: 'In-app alerts and opt-in webhook delivery.' },
  system: { title: 'System', description: 'Logs, audit trail, configuration, backups and support diagnostics.' },
  updates: { title: 'Updates', description: 'Check for signed Axion releases and install updates from the console.' },
  demos: { title: 'Demo Lab', description: 'Watch the real parser, DPI and rule engine process embedded captures.' },
  reference: { title: 'Reference', description: 'What Axion observes, what it cannot prove, and how to write rules.' },
};
