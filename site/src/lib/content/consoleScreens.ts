export interface ConsoleScreen {
  id: string;
  index: string;
  label: string;
  file: string;
  mobileFile: string;
  mobileWidth: number;
  mobileHeight: number;
  caption: string;
  guideHref: string;
  guideLabel: string;
  alt: string;
  note?: string;
}

export const consoleScreens: ConsoleScreen[] = [
  {
    id: 'overview',
    index: '01',
    label: 'Overview',
    file: 'console-overview.png',
    mobileFile: 'overview.png',
    mobileWidth: 820,
    mobileHeight: 560,
    caption: 'Check sensor state, traffic volume and active flows before investigating a change.',
    guideHref: '/docs/console/#overview',
    guideLabel: 'Overview section',
    alt: 'Axion operator console Overview: read-only notice, throughput, active flows, decisions, dry-run enforcement status, traffic rates chart, detected protocols and recent detections from a loopback capture.'
  },
  {
    id: 'decision-trace',
    index: '02',
    label: 'Decision Trace',
    file: 'console-decision-trace.png',
    mobileFile: 'decision-trace.png',
    mobileWidth: 780,
    mobileHeight: 700,
    caption: 'Find the matched rule, supporting evidence and enforcement state for one flow.',
    guideHref: '/docs/console/#flows-and-decision-trace',
    guideLabel: 'Flows and Decision Trace section',
    alt: 'Axion console Decision Trace drawer for flow 1 from 192.0.2.10:50002 to 198.51.100.108:1080: DROP and NOT ENFORCED in monitor dry-run, rule block-plaintext-proxies, confidence 97 percent, observed SOCKS5 request handshake and target example.com:443, with a note that packets were not dropped.',
    note: 'This screenshot shows the custom rule block-plaintext-proxies from a demo policy. The standalone SOCKS5 walkthrough on this site uses the default built-in rule builtin:auto-block-proxy.'
  },
  {
    id: 'detections',
    index: '03',
    label: 'Detections',
    file: 'console-detections.png',
    mobileFile: 'detections.png',
    mobileWidth: 780,
    mobileHeight: 700,
    caption: 'Filter detections and trace an event back to its flow.',
    guideHref: '/docs/console/#detections',
    guideLabel: 'Detections section',
    alt: 'Axion console Detections screen with an open detection drawer: DROP, not enforced, monitor, evidence rows for a SOCKS5 request handshake and target example.com:443, matched rule block-plaintext-proxies, confidence 97 percent, direct proxy score 0.97 and a what-this-does-not-prove list.'
  },
  {
    id: 'policies',
    index: '04',
    label: 'Policies',
    file: 'console-policies.png',
    mobileFile: 'policies.png',
    mobileWidth: 820,
    mobileHeight: 760,
    caption: 'Lint a draft, simulate its impact, review a diff and apply with a backup.',
    guideHref: '/docs/console/#policies',
    guideLabel: 'Policies section',
    alt: 'Axion console Policy Studio with a read-only notice, a draft matching the active policy, policy settings for auto-block 0.92 and monitor 0.5 thresholds, and a rule order list containing block-plaintext-proxies plus disabled monitor-quic and allow-office-sni rules.'
  },
  {
    id: 'demo-lab',
    index: '05',
    label: 'Demo Lab',
    file: 'console-demo-lab.png',
    mobileFile: 'demo-lab.png',
    mobileWidth: 820,
    mobileHeight: 600,
    caption: 'Run embedded sample traffic inside the real local demo environment.',
    guideHref: '/docs/console/#demo-lab',
    guideLabel: 'Demo Lab section',
    alt: 'Axion console Demo Lab showing a completed isolated replay: frames processed 1 of 1, packets 1, active flows 1, detections 1, simulated drops 1, progress 100 percent, a live replay rates chart, a flows table and a detection event matched by builtin:auto-block-proxy.'
  }
];

export function consoleScreenByIndex(index: number): ConsoleScreen {
  return consoleScreens[index] ?? consoleScreens[0];
}
