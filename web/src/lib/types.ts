export type Action = 'allow' | 'log' | 'monitor';

export interface RatePoint {
  ts_ms: number;
  pps: number;
  bps: number;
}

export interface Metrics {
  uptime_seconds: number;
  packets_total: number;
  bytes_total: number;
  last_packet_ms?: number | null;
  parse_errors: number;
  fragment_drops: number;
  capture_drops: number;
  detections_total: number;
  active_flows: number;
  parser_truncations?: number;
  reassembly_truncations?: number;
  flow_expirations?: number;
  ambiguities?: number;
  budget_exhaustions?: number;
  finalized_flows?: number;
  flow_reuses?: number;
  pps: number;
  bps: number;
  cpu_percent: number;
  memory_bytes: number;
  protocols: Record<string, number>;
  history?: RatePoint[];
}

export interface ValidationIssue {
  field: string;
  message: string;
}

export interface CaptureState {
  running: boolean;
  source: string;
  workers: number;
  drops: number;
  finished: boolean;
  last_error: string | null;
}

export interface CaptureConfig {
  backend: string;
  interface: string;
  pcap_file?: string | null;
  snaplen: number;
  buffer_bytes: number;
  batch_size: number;
  queue_capacity: number;
  promiscuous: boolean;
  include_outgoing: boolean;
}

export interface StatusData {
  version: string;
  mode: string;
  backend: string;
  capture_source: string;
  capture_workers: number;
  active_flows: number;
  event_buffer: number;
  uptime_seconds: number;
  policy_version: number;
  monitor_confidence: number;
  detection_enabled: boolean;
  rules: { compiled: number; total?: number; allowlist: number };
  metrics?: Metrics;
  history?: RatePoint[];
  runtime?: {
    available: boolean;
    config_path: string | null;
    config_writable: boolean;
    state_dir: string | null;
    boot_id: string | null;
    logs: number | null;
  };
  capture?: CaptureState | null;
  limitations?: string[];
  top_destinations?: { name: string; flows: number; bytes: number }[];
  flow_actions?: Record<string, number>;
  recent_flows?: Flow[];
  recent_events?: DetectionEvent[];
}

export interface Finding {
  protocol: string;
  category: string;
  confidence: number;
  score?: number;
  evidence: string[];
  family?: string;
  observed_layer?: string;
  direction?: string;
  handshake_stage?: string;
  evidence_strength?: string;
  reason_codes?: string[];
  limitation?: string;
  time_first_seen_ms?: number;
  auto_action_eligible?: boolean;
}

export interface ActionTransition {
  ts_ms: number;
  action: Action;
  matched_rule: string | null;
  reason: string;
  matched_protocol: string | null;
  matched_confidence: number | null;
}

export interface Flow {
  id: number;
  findings?: Finding[];
  traffic_source?: string;
  interface?: string | null;
  zone?: string | null;
  datagrams_retained?: number;
  datagrams_dropped?: number;
  datagrams_truncated?: number;
  client: string;
  server: string;
  client_ip: string;
  client_port: number;
  server_ip: string;
  server_port: number;
  protocol: string;
  started_ms: number;
  last_seen_ms: number;
  duration_ms: number;
  packets: number;
  client_packets: number;
  server_packets: number;
  client_bytes: number;
  server_bytes: number;
  total_bytes: number;
  packet_sizes: number[];
  detected_protocols: string[];
  primary_protocol: string | null;
  confidence: number;
  proxy_score: number;
  incomplete: boolean;
  sni: string | null;
  alpn: string[];
  dns_names: string[];
  dns_queries: string[];
  dns_answer_ips: string[];
  tls_ja3: string | null;
  tls_ja3_string?: string | null;
  tls_ja3s?: string | null;
  tls_ja3s_string?: string | null;
  tls_ja4?: string | null;
  quic_ja4?: string | null;
  tls_version: string | null;
  tls_offered_version?: string | null;
  tls_negotiated_version?: string | null;
  tls_cipher_count: number;
  tls_extension_count: number;
  tls_grease_count: number;
  tls_grease?: { cipher_suites: number[]; extensions: number[]; supported_groups: number[] };
  tls_ech_present: boolean;
  http_method: string | null;
  http_host: string | null;
  http_target: string | null;
  dns_qtype: string | null;
  categories: Record<string, number>;
  evidence: string[];
  action: Action;
  matched_rule: string | null;
  matched_protocol?: string | null;
  matched_confidence?: number | null;
  reason_codes?: string[];
  closed: boolean;
  first_finding_ms?: number | null;
  first_decision_ms?: number | null;
  action_transitions?: ActionTransition[];
}

export interface DetectionEvent {
  id: number;
  ts_ms: number;
  flow_id: number;
  src: string;
  dst: string;
  src_port: number;
  dst_port: number;
  transport: string;
  protocols: string[];
  categories: string[];
  confidence: number;
  proxy_score: number;
  evidence: string[];
  matched_rule: string | null;
  action: Action;
  sni: string | null;
  dns_names: string[];
  findings?: Finding[];
  matched_protocol?: string | null;
  matched_confidence?: number | null;
  reason_codes?: string[];
}

export interface EventDetail {
  event: DetectionEvent;
  provenance: { source: string; capture: string };
  policy_version: number;
  what_this_does_not_prove: string[];
}

export interface TraceStep {
  rule: string;
  priority: number;
  action: Action;
  matched: boolean;
  reason: string;
  source: string;
  finding_protocol?: string | null;
  finding_confidence?: number | null;
  finding_stage?: string | null;
  finding_direction?: string | null;
  evidence?: string[];
  limitation?: string | null;
}

export interface DecisionSummary {
  action: Action;
  matched_rule: string | null;
  reason: string;
  log: boolean;
  matched_protocol?: string | null;
  matched_confidence?: number | null;
  reason_codes?: string[];
}

export interface DecisionTrace {
  decision: DecisionSummary;
  steps: TraceStep[];
}

export interface FlowDetail {
  flow: Flow;
  trace: DecisionTrace | null;
  provenance: { source: string; capture: string };
  thresholds: {
    monitor_confidence: number;
    detection_enabled: boolean;
    policy_version: number;
  };
  what_this_does_not_prove: string[];
  rule_context_error: string | null;
}

export interface ListResponse<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
  facets: Record<string, Record<string, number>>;
}

export interface MatchConfig {
  src_cidrs: string[];
  dst_cidrs: string[];
  ports: number[];
  src_ports: number[];
  transports: string[];
  protocols: string[];
  categories: string[];
  sni: string[];
  dns: string[];
  tls_ja3?: string[];
  tls_ja3s?: string[];
  tls_ja4?: string[];
  quic_ja4?: string[];
  direction: string;
  min_confidence: number;
  max_confidence: number | null;
  min_bytes: number | null;
  min_duration_ms: number | null;
}

export interface Rule {
  name: string;
  description: string | null;
  enabled: boolean;
  priority: number;
  action: Action;
  log: boolean;
  expires_ms?: number | null;
  match: MatchConfig;
  compiled?: boolean;
  hits?: number;
  last_hit_ms?: number | null;
}

export interface PolicyConfig {
  allow_overrides: boolean;
  allowlist_cidrs: string[];
}

export interface RulesPayload {
  version: number;
  rules: Rule[];
  policy: PolicyConfig;
  thresholds: {
    monitor_confidence: number;
    detection_enabled: boolean;
  };
  allow_overrides: boolean;
  compiled_count: number;
  outcome?: {
    version: number;
    restart_required: string[];
    backup: string | null;
  };
}

export interface ProtocolRegistryEntry {
  id: string;
  family: string;
  layer: string;
  category: string;
  evidence_strength: string;
  auto_action_eligible: boolean;
  limitation: string;
  description: string;
}

export interface ProxyCoverageEntry {
  platform: string;
  variant: string;
  transport: string;
  deterministic_recognition: string;
  suspected_signal: string;
  unsupported: string;
}

export interface Catalog {
  actions: string[];
  transports: string[];
  directions: string[];
  protocols: string[];
  protocol_registry?: ProtocolRegistryEntry[];
  legacy_aliases?: Record<string, string>;
  proxy_coverage?: ProxyCoverageEntry[];
  finding_fields?: string[];
  match_semantics?: Record<string, string>;
  categories: string[];
  match_fields: { key: string; type: string; help?: string }[];
}

export interface PcapJobSummary {
  id: string;
  name: string;
  status: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled' | string;
  progress_records: number;
  created_ms: number;
  started_ms: number | null;
  finished_ms: number | null;
  error: string | null;
  records: number | null;
  flows: number | null;
  detections: number | null;
}

export interface PacketFinding {
  protocol: string;
  evidence_strength: string;
  confidence: number;
  handshake_stage: string;
  reason_codes: string[];
  limitation: string;
  auto_action_eligible: boolean;
}

export interface PacketField {
  layer: string;
  name: string;
  value: string;
  offset: number;
  length: number;
  interpretation: string;
  parser_status: string;
  evidence_source: string;
}

export interface TcpInspection {
  contiguous_bytes: number;
  pending_bytes: number;
  truncated: boolean;
  expected_sequence: number | null;
  base_sequence: number | null;
}

export interface PacketReassembly {
  client: TcpInspection;
  server: TcpInspection;
  segment_observation: string;
}

export interface PacketObservation {
  ordinal: number;
  relative_ms: number | null;
  captured_bytes: number;
  original_bytes: number;
  link_type: string;
  status: string;
  truncated: boolean;
  source: string | null;
  destination: string | null;
  transport: string | null;
  tcp_flags: number | null;
  fields?: PacketField[];
  direction?: string | null;
  tcp_reassembly?: PacketReassembly | null;
  flow_id: number | null;
  protocols: string[];
  confidence: number | null;
  findings: PacketFinding[];
  decision: string;
  matched_rule: string | null;
  matched_protocol?: string | null;
  matched_confidence?: number | null;
  decision_reason_codes?: string[];
}

export interface InspectReport {
  pcap: string;
  records: number;
  link_types: string[];
  packet_timeline?: PacketObservation[];
  packet_timeline_omitted?: number;
  metrics: Metrics;
  flows: Flow[];
  events: DetectionEvent[];
}

export interface PcapJobDetail extends PcapJobSummary {
  report: InspectReport | null;
}

export interface SampleSummary {
  id: string;
  name: string;
  description: string;
  bytes: number;
}

export interface DoctorCheck {
  id: string;
  title: string;
  status: 'pass' | 'warn' | 'fail' | 'info' | string;
  detail: string;
  fix: string | null;
}

export interface InterfaceInfo {
  name: string;
  index: number;
  mac: string;
  mtu: number;
  operstate: string;
  is_loopback: boolean;
  ipv4: string[];
  ipv6: string[];
}

export interface HostCapabilities {
  uid: number;
  euid: number;
  is_root: boolean;
  cap_net_raw: boolean;
  libpcap_present: boolean;
}

export interface SetupCurrent {
  interface: string;
  backend: string;
  promiscuous: boolean;
  api_bind: string;
  token_configured: boolean;
}

export interface SetupStatus {
  required: boolean;
  allowed: boolean;
  config_path: string;
  config_writable: boolean;
  state_dir_available: boolean;
  version: string;
  interfaces: InterfaceInfo[];
  capabilities: HostCapabilities;
  current: SetupCurrent;
  capture: CaptureState;
}

export interface SetupApplyResult {
  message: string;
  restart_required: string[];
  token_applied: boolean;
  capture: CaptureState;
  initial_restart_required: string[];
}

export interface ReadinessCheck {
  id: string;
  status: 'pass' | 'warn' | 'fail' | string;
  detail: string;
}

export interface ObservedScope {
  interface: string;
  backend: string;
  capture_source: string;
  include_outgoing: boolean;
  promiscuous: boolean;
  directions: string[];
}

export interface SmallVpsProfile {
  memory_total_bytes: number;
  memory_available_bytes: number;
  memory_source: string;
  configured_max_flows: number;
  recommended_max_flows: number;
  configured_max_reassembly_bytes: number;
  recommended_max_reassembly_bytes: number;
  configured_queue_capacity: number;
  recommended_queue_capacity: number;
  configured_event_capacity: number;
  recommended_event_capacity: number;
  configured_history_seconds: number;
  recommended_history_seconds: number;
  estimated_flow_working_set_bytes: number;
  configured_worst_case_reassembly_bytes: number;
  memory_budget_exceeded: boolean;
  notes: string[];
}

export interface Readiness {
  version: string;
  ready: boolean;
  state: string;
  next_action: string;
  mode: string;
  backend: string;
  configured_backend: string;
  interface: string;
  capture_source: string;
  capture: CaptureState;
  console_url: string;
  ssh_forward_command: string | null;
  traffic_check_available: boolean;
  last_packet_ms: number | null;
  last_packet_age_ms: number | null;
  packets_total: number;
  bytes_total: number;
  capture_drops: number;
  parser_truncations: number;
  reassembly_truncations: number;
  budget_exhaustions: number;
  flow_expirations: number;
  ambiguities: number;
  finalized_flows: number;
  finalized_dropped: number;
  events_dropped: number;
  fragment_drops: number;
  flow_reuses: number;
  host_memory?: { total_bytes: number; available_bytes: number; source: string };
  small_vps_profile?: SmallVpsProfile;
  observed_scope: ObservedScope;
  warnings: string[];
  checks: ReadinessCheck[];
  limitations: string[];
}

export interface ReadinessTestResult {
  traversed: boolean;
  packets_delta?: number;
  bytes_delta?: number;
  datagrams_sent?: number;
  interface?: string;
  destination?: string;
  loopback_capture?: boolean;
  socket_bound_to_interface?: boolean;
  method?: string;
  guided_check?: string;
  note?: string;
  error?: string;
  hint?: string;
}

export interface AuditEntry {
  id: number;
  ts_ms: number;
  actor: string;
  action: string;
  target: string;
  summary: string;
  result: string;
  remote: string | null;
}
