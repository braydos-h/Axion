export type Action = 'allow' | 'drop' | 'reject' | 'log' | 'monitor';

export interface RatePoint {
  ts_ms: number;
  pps: number;
  bps: number;
}

export interface Metrics {
  uptime_seconds: number;
  packets_total: number;
  bytes_total: number;
  allowed_packets: number;
  dropped_packets: number;
  parse_errors: number;
  fragment_drops: number;
  capture_drops: number;
  queue_drops: number;
  enforcement_errors: number;
  detections_total: number;
  blocked_flows: number;
  active_flows: number;
  pps: number;
  bps: number;
  cpu_percent: number;
  memory_bytes: number;
  last_packet_ms?: number | null;
  parser_truncations?: number;
  reassembly_truncations?: number;
  flow_expirations?: number;
  ambiguities?: number;
  budget_exhaustions?: number;
  finalized_flows?: number;
  flow_reuses?: number;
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

export interface EnforcementState {
  available: boolean;
  running: boolean;
  queue_num: number;
  fail_open: boolean;
  mode: string;
  dry_run: boolean;
  active: boolean;
}

export interface StatusData {
  version: string;
  mode: string;
  mode_configured?: string;
  mode_effective?: string;
  dry_run: boolean;
  dry_run_configured?: boolean;
  dry_run_effective?: boolean;
  restart_pending?: boolean;
  restart_pending_reasons?: string[];
  enforcement_active: boolean;
  can_enforce: boolean;
  backend: string;
  capture_source: string;
  capture_workers: number;
  active_flows: number;
  event_buffer: number;
  uptime_seconds: number;
  policy_version: number;
  auto_block_confidence: number;
  monitor_confidence: number;
  detection_enabled: boolean;
  rules: { compiled: number; total?: number; allowlist: number; blocklist: number };
  metrics?: Metrics;
  history?: RatePoint[];
  demo_only: boolean;
  demo_enabled: boolean;
  runtime?: {
    available: boolean;
    config_path: string | null;
    config_writable: boolean;
    state_dir: string | null;
    boot_id: string | null;
    logs: number | null;
  };
  capture?: CaptureState | null;
  enforcement?: EnforcementState | null;
  limitations?: string[];
  top_destinations?: { name: string; flows: number; bytes: number }[];
  flow_actions?: Record<string, number>;
  recent_flows?: Flow[];
  recent_events?: DetectionEvent[];
  integrations?: {
    pihole: PiHoleOverview;
    dns_correlation_note: string;
  };
}

export interface PiHoleVersion {
  core: string | null;
  web: string | null;
  ftl: string | null;
}

export interface PiHoleHealth {
  integration: string;
  name: string;
  enabled: boolean;
  configured: boolean;
  state: 'disabled' | 'connecting' | 'connected' | 'degraded' | 'error' | 'simulated' | string;
  connected: boolean;
  simulated: boolean;
  source: string;
  url: string;
  transport: string;
  transport_secure: boolean;
  has_password: boolean;
  last_attempt_ms: number | null;
  last_success_ms: number | null;
  last_failure_ms: number | null;
  last_recovery_ms: number | null;
  consecutive_failures: number;
  recovery_count: number;
  next_poll_ms: number | null;
  last_error: string | null;
  last_poll_duration_ms: number | null;
  poll_interval_seconds: number;
  request_timeout_seconds: number;
  max_cached_queries: number;
  cached_queries: number;
  polls_total: number;
  polls_failed: number;
  polls_succeeded: number;
  session_logins: number;
  version: PiHoleVersion;
  blocking_enabled: boolean | null;
  stale: boolean;
  demo_label: string | null;
}

export interface PiHoleOverview {
  enabled: boolean;
  configured: boolean;
  state: string;
  connected: boolean;
  simulated: boolean;
  source: string;
  stale: boolean;
  last_success_ms: number | null;
  last_failure_ms: number | null;
  last_recovery_ms: number | null;
  consecutive_failures: number;
  last_error: string | null;
  version: PiHoleVersion;
  demo_label: string | null;
  stats: {
    total_queries: number;
    blocked_queries: number;
    allowed_queries: number;
    percent_blocked: number;
    active_clients: number;
    unique_domains: number;
    cached_queries: number;
    forwarded_queries: number;
  } | null;
  top_domains: { name: string; count: number }[];
}

export interface PiHoleQuery {
  id: number | null;
  time_ms: number;
  query_type: string;
  domain: string;
  cname: string | null;
  status: string;
  client_ip: string;
  client_name: string | null;
  dnssec: string | null;
  reply_type: string | null;
  reply_time_seconds: number | null;
  upstream: string | null;
  blocked: boolean;
}

export interface PiHoleHistoryPoint {
  ts_ms: number;
  total: number;
  cached: number;
  blocked: number;
  forwarded: number;
}

export interface PiHoleNamedCount {
  name: string;
  count: number;
}

export interface PiHoleClientCount {
  ip: string;
  name: string | null;
  count: number;
}

export interface PiHoleUpstream {
  ip: string | null;
  name: string | null;
  port: number;
  count: number;
  response_seconds: number;
  variance_seconds: number;
}

export interface PiHoleStatsPayload {
  available: boolean;
  enabled: boolean;
  state: string;
  source: string;
  simulated: boolean;
  stale: boolean;
  fetched_at_ms?: number;
  poll_duration_ms?: number;
  version?: PiHoleVersion;
  blocking_enabled?: boolean | null;
  stats: {
    total_queries: number;
    blocked_queries: number;
    allowed_queries: number;
    percent_blocked: number;
    unique_domains: number;
    forwarded_queries: number;
    cached_queries: number;
    query_frequency: number;
    active_clients: number;
    total_clients: number;
    gravity_domains_blocked: number;
    gravity_last_update_ms: number | null;
  } | null;
  query_types: Record<string, number>;
  status_counts: Record<string, number>;
  reply_counts: Record<string, number>;
  top_domains: PiHoleNamedCount[];
  top_blocked_domains: PiHoleNamedCount[];
  top_clients: PiHoleClientCount[];
  upstreams: {
    servers: PiHoleUpstream[];
    forwarded_queries: number;
    total_queries: number;
  };
  history: PiHoleHistoryPoint[];
  health?: PiHoleHealth;
  limitations?: string[];
}

export interface PiHoleQueriesPayload {
  items: PiHoleQuery[];
  total: number;
  limit: number;
  offset: number;
  facets: Record<string, Record<string, number>>;
  source: string;
  simulated: boolean;
  stale: boolean;
  available: boolean;
  state?: string;
  synced_ms: number | null;
}

export interface PiHoleCorrelationsPayload {
  items: FlowDnsCorrelation[];
  total: number;
  limit: number;
  offset: number;
  source: string;
  simulated: boolean;
  stale: boolean;
  available: boolean;
  state?: string;
  synced_ms: number | null;
  caveats: string[];
}

export interface FlowDnsCorrelation {
  flow_id: number;
  query_id: number | null;
  domain: string;
  client_ip: string;
  resolved_ips: string[];
  dns_timestamp_ms: number;
  flow_started_ms: number;
  time_delta_ms: number;
  association: 'confirmed' | 'inferred' | string;
  confidence: number;
  evidence: string[];
  caveats: string[];
  protocol: string;
  detected_protocols: string[];
  sni: string | null;
  flow_confidence: number;
  flow_action: string;
  matched_rule: string | null;
  pihole_status: string | null;
  pihole_blocked: boolean;
  simulated: boolean;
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
  action: string;
  matched_rule: string | null;
  reason: string;
  matched_protocol: string | null;
  matched_confidence: number | null;
  blocked: boolean;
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
  action: string;
  matched_rule: string | null;
  blocked: boolean;
  closed: boolean;
  first_finding_ms?: number | null;
  first_decision_ms?: number | null;
  action_transitions?: ActionTransition[];
  dns_correlations?: FlowDnsCorrelation[];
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
  action: string;
  blocked: boolean;
  mode: string;
  sni: string | null;
  dns_names: string[];
  findings?: Finding[];
  matched_protocol?: string | null;
  matched_confidence?: number | null;
  reason_codes?: string[];
  dns_correlations?: FlowDnsCorrelation[];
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
  provenance: { source: string; mode: string; dry_run: boolean; enforcement_active: boolean };
  thresholds: {
    auto_block_confidence: number;
    monitor_confidence: number;
    detection_enabled: boolean;
    policy_version: number;
  };
  what_this_does_not_prove: string[];
  rule_context_error: string | null;
  dns_correlations: FlowDnsCorrelation[];
  dns_correlation_note: string;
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
  default_action: Action;
  allow_overrides: boolean;
  allowlist_cidrs: string[];
  blocklist_cidrs: string[];
}

export interface RulesPayload {
  version: number;
  rules: Rule[];
  policy: PolicyConfig;
  thresholds: {
    auto_block_confidence: number;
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
  endpoint_policy_enforcement: string;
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
  endpoint_policy_fields?: { key: string; type: string; values?: string[]; help?: string }[];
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

export interface AlertRule {
  id: string;
  name: string;
  enabled: boolean;
  actions: string[];
  categories: string[];
  protocols: string[];
  rule_names: string[];
  min_confidence: number;
  cooldown_seconds: number | null;
}

export interface AlertRecord {
  id: number;
  ts_ms: number;
  rule_id: string;
  rule_name: string;
  event: DetectionEvent;
  acknowledged: boolean;
  acknowledged_ms: number | null;
  webhook_queued: boolean;
}

export interface AlertDelivery {
  id: string;
  alert_id: number;
  ts_ms: number;
  finished_ms: number | null;
  host: string;
  status: string;
  attempts: number;
  last_error: string | null;
}

export interface DemoScenario {
  id: string;
  number: number;
  title: string;
  tagline: string;
  description: string;
  fixtures: string[];
  focus: string[];
  expected: string[];
  caveats: string[];
  base_step_ms: number;
  enforcement_demo: boolean;
}

export interface DemoIsolation {
  fixture_replay: boolean;
  real_capture: boolean;
  real_enforcement: boolean;
  external_network: boolean;
  accepts_paths: boolean;
  accepts_uploads: boolean;
  note: string;
}

export interface DemoSessionSummary {
  id: string;
  scenario_id: string;
  scenario_title: string;
  state: 'playing' | 'paused' | 'completed' | string;
  speed: number;
  created_ms: number;
  updated_ms: number;
  progress: number;
  processed_frames: number;
  total_frames: number;
  packets: number;
  bytes: number;
  active_flows: number;
  detections: number;
  simulated_drops: number;
}

export interface DemoSessionDetail extends DemoSessionSummary {
  scenario: DemoScenario;
  metrics: Metrics;
  history?: RatePoint[];
  flows: Flow[];
  events: DetectionEvent[];
  enforcement: {
    mode: string;
    can_enforce: boolean;
    enforcement_active: boolean;
    simulated: boolean;
    note: string;
  };
  isolation: DemoIsolation;
  pihole?: {
    simulated: boolean;
    source: string;
    label: string;
    note: string;
    health: PiHoleHealth;
    snapshot: {
      fetched_at_ms: number;
      simulated: boolean;
      source: string;
      total_queries: number;
      blocked_queries: number;
      percent_blocked: number;
      allowed_queries?: number;
      active_clients: number;
      top_domains: PiHoleNamedCount[];
      top_blocked_domains: PiHoleNamedCount[];
      top_clients: PiHoleClientCount[];
      history: PiHoleHistoryPoint[];
      query_types?: Record<string, number>;
      version?: PiHoleVersion;
    };
    queries: PiHoleQuery[];
  };
  dns_correlations?: FlowDnsCorrelation[];
}

export interface WireGuardPeer {
  id: string;
  name: string;
  address: string;
  allowed_ips: string[];
  public_key: string;
  created_ms: number;
  last_handshake_ms: number | null;
  rx_bytes: number;
  tx_bytes: number;
  endpoint: string | null;
}

export interface WireGuardConfig {
  enabled: boolean;
  interface: string;
  address: string;
  listen_port: number;
  endpoint_host: string;
  dns: string;
  mtu: number;
  nat: boolean;
  nat_interface: string;
  capture_traffic: boolean;
  persistent_keepalive_seconds: number;
}

export interface WireGuardSnapshot extends WireGuardConfig {
  running: boolean;
  available: boolean;
  kernel_available: boolean;
  ip_available: boolean;
  nft_available: boolean;
  state_dir_available: boolean;
  initialized: boolean;
  state_error: string | null;
  last_error: string | null;
  server_public_key: string | null;
  active_interface: string | null;
  subnet: string;
  nat_active: boolean;
  active_nat_interface: string | null;
  started_ms: number | null;
  restart_required: boolean;
  peers: WireGuardPeer[];
}

export interface WireGuardStatusPayload {
  state: WireGuardSnapshot;
  config: WireGuardConfig;
  capture: CaptureState;
  client_endpoint: string | null;
  client_endpoint_source: string | null;
  client_endpoint_error: string | null;
}

export interface WireGuardPeerCreated {
  peer: WireGuardPeer;
  client_config: string;
  filename: string;
  endpoint: string;
  endpoint_source: string;
  status: WireGuardStatusPayload;
}

export interface HostCapabilities {
  uid: number;
  euid: number;
  is_root: boolean;
  cap_net_raw: boolean;
  cap_net_admin: boolean;
  libpcap_present: boolean;
  nft_present: boolean;
  ip_present: boolean;
  wireguard_available: boolean;
  nfqueue_proc_present: boolean;
}

export interface SetupCurrent {
  mode: string;
  dry_run: boolean;
  interface: string;
  backend: string;
  promiscuous: boolean;
  api_bind: string;
  token_configured: boolean;
  wireguard_enabled: boolean;
  wireguard_running: boolean;
  pihole_enabled: boolean;
  pihole_url: string;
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
  enforcement: EnforcementState;
  wireguard: WireGuardSnapshot;
}

export interface SetupApplyResult {
  message: string;
  restart_required: string[];
  token_applied: boolean;
  capture: CaptureState;
  enforcement: EnforcementState;
  wireguard: WireGuardSnapshot;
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
  wireguard_tunnel: string | null;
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
  configured_mode: string;
  effective_mode: string;
  mode_configured: string;
  mode_effective: string;
  restart_pending: boolean;
  dry_run: boolean;
  dry_run_configured: boolean;
  dry_run_effective: boolean;
  backend: string;
  configured_backend: string;
  interface: string;
  capture_source: string;
  capture: CaptureState;
  enforcement: EnforcementState;
  console_url: string;
  ssh_forward_command: string | null;
  traffic_check_available: boolean;
  last_packet_ms: number | null;
  last_packet_age_ms: number | null;
  packets_total: number;
  bytes_total: number;
  capture_drops: number;
  queue_drops: number;
  enforcement_errors: number;
  parser_truncations: number;
  reassembly_truncations: number;
  budget_exhaustions: number;
  flow_expirations: number;
  ambiguities: number;
  finalized_flows: number;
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

export type EndpointPolicyState = 'active' | 'expired' | 'disabled' | string;

export interface EndpointPolicy {
  id: string;
  description: string;
  enabled: boolean;
  action: 'drop' | 'reject' | string;
  dst_cidrs: string[];
  dst_ports: number[];
  transports?: string[];
  src_cidrs: string[];
  source: string;
  owner: string;
  scope: string;
  created_ms: number;
  expires_ms: number | null;
  reason: string;
  state: EndpointPolicyState;
  hits?: number;
  matched_flows?: number;
  blocked_flows?: number;
  would_block_flows?: number;
  last_hit_ms?: number | null;
  enforcement_active?: boolean;
}

export interface EndpointPolicyInput {
  id: string;
  description: string;
  enabled: boolean;
  action: 'drop' | 'reject';
  dst_cidrs: string[];
  dst_ports: number[];
  transports?: string[];
  src_cidrs: string[];
  source: string;
  owner: string;
  scope: string;
  created_ms: number;
  expires_ms: number | null;
  reason: string;
}

export interface EndpointPolicyListResponse {
  policies: EndpointPolicy[];
  now_ms: number;
  semantics: string;
  mode?: string;
  dry_run?: boolean;
  enforcement_active?: boolean;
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
