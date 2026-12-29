# Axion two-VPS lab report

- Run ID: `20261229T110858Z-5e958f`  Suite: `smoke`  Candidate sha256: `347d87c859638db20e6a1e8269147dbc03487555fb77a22cec49efba64979583`
- Scenario manifest: `lab/scenarios.json`; sanitized case records: `cases.jsonl`
- Cross-host private peer link: **blocked** (isolated on-host namespaces used on both VPSs; see summary.json for reason and next step)

## Host `vps` (octopus-holiday)

- Status: **completed**  Axion: axion 2.1.0 (`347d87c859638db20e6a1e8269147dbc03487555fb77a22cec49efba64979583`)
- Tools: caddy=v2.11.9 h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE=, gost=gost 3.3.3 (go1.27.3 linux/amd64), sing-box=sing-box version 1.14.11, xray=Xray 26.3.27 (Xray, Penetrates Everything.) d2758a0 (go1.26.1 linux/amd64)
- Cases: 66
- Cleanup ok: True  namespaces remaining: []  routes unchanged: True  host nft unchanged: True

### Passive protocol evaluation

| Family | Sessions | Expected finding present | Client success | Origin success | Auto-blocked expected | Unintended block |
|---|---:|---:|---:|---:|---:|---:|
| baseline_dns | 1 | 1 | 1 | 1 | 0 | 0 |
| baseline_http | 3 | 3 | 3 | 3 | 0 | 0 |
| baseline_sftp | 1 | 1 | 1 | 1 | 0 | 0 |
| baseline_ssh | 1 | 1 | 1 | 1 | 0 | 0 |
| baseline_tls | 4 | 4 | 4 | 4 | 0 | 0 |
| baseline_tls_control | 3 | 3 | 3 | 3 | 0 | 0 |
| baseline_udp | 2 | 0 | 2 | 2 | 0 | 0 |
| baseline_websocket | 1 | 1 | 1 | 1 | 0 | 0 |
| http_connect | 5 | 4 | 4 | 1 | 0 | 0 |
| http_proxy | 6 | 6 | 4 | 4 | 0 | 0 |
| http_proxy_control | 1 | 1 | 1 | 1 | 0 | 0 |
| https_proxy | 2 | 2 | 2 | 2 | 0 | 0 |
| shadowsocks | 3 | 0 | 3 | 3 | 0 | 0 |
| shadowsocks_2022 | 2 | 0 | 2 | 2 | 0 | 0 |
| shadowsocks_transport | 2 | 0 | 2 | 2 | 0 | 0 |
| shadowsocks_udp | 2 | 0 | 2 | 2 | 0 | 0 |
| socks4 | 5 | 5 | 4 | 3 | 0 | 0 |
| socks5 | 9 | 9 | 9 | 5 | 0 | 0 |
| trojan_tls | 1 | 1 | 1 | 1 | 0 | 0 |
| vless_grpc | 1 | 0 | 1 | 1 | 0 | 0 |
| vless_plaintext | 1 | 1 | 1 | 1 | 0 | 0 |
| vless_reality_vision | 3 | 0 | 3 | 3 | 0 | 0 |
| vless_tls | 1 | 1 | 1 | 1 | 0 | 0 |
| vless_ws | 1 | 0 | 1 | 1 | 0 | 0 |
| vless_xhttp | 1 | 0 | 1 | 1 | 0 | 0 |
| vmess_grpc | 1 | 0 | 1 | 1 | 0 | 0 |
| vmess_tcp | 1 | 0 | 1 | 1 | 0 | 0 |
| vmess_tls | 1 | 0 | 1 | 1 | 0 | 0 |
| vmess_ws | 1 | 0 | 1 | 1 | 0 | 0 |

Binary default-block confusion matrix (direct observable proxies vs controls): TP=16 FP=0 TN=47 FN=0 precision=1.0 recall=1.0 F1=1.0 FPR=0.0 abstention_rate=0.30158730158730157
- Timing: time_to_detection_ms mean=2.871 max=32.0 (n=62); time_to_enforcement_ms mean=0.0 max=0.0 (n=16)

Calibration vs held-out cohorts (separate sessions; no training performed):

| Cohort | Cases | TP | FP | TN | FN | Precision | Recall | FPR | Abstention rate |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| calibration | 33 | 7 | 0 | 25 | 0 | 1.0 | 1.0 | 0.0 | 0.3125 |
| held_out | 33 | 9 | 0 | 22 | 0 | 1.0 | 1.0 | 0.0 | 0.2903225806451613 |

### V2Ray/Xray/Shadowsocks real-traffic variants (sequential pairs)

- shadowsocks_2022_aes128_xray: client_success=True origin_success=True findings=opaque-encrypted-stream opaque=True vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_2022_aes256_xray: client_success=True origin_success=True findings=opaque-encrypted-stream opaque=True vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_aes128gcm_xray: client_success=True origin_success=True findings=opaque-encrypted-stream opaque=True vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_chacha20_xray: client_success=True origin_success=True findings=opaque-encrypted-stream opaque=True vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_tls_xray: client_success=True origin_success=True findings=tls,reality-suspected opaque=False vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_udp_2022_xray: client_success=True origin_success=True findings=opaque-encrypted-stream opaque=True vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_udp_aead_xray: client_success=True origin_success=True findings=opaque-encrypted-stream opaque=True vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_ws_xray: client_success=True origin_success=True findings=http1,websocket,websocket-transport opaque=False vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- vless_grpc_xray: client_success=True origin_success=True findings=http2 opaque=False vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- vless_ws_xray: client_success=True origin_success=True findings=http1,websocket,websocket-transport opaque=False vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- vless_xhttp_xray: client_success=True origin_success=True findings=http1 opaque=False vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- vmess_grpc_xray: client_success=True origin_success=True findings=http2 opaque=False vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- vmess_tcp_aead_xray: client_success=True origin_success=True findings=opaque-encrypted-stream opaque=True vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- vmess_tls_xray: client_success=True origin_success=True findings=tls,reality-suspected opaque=False vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- vmess_ws_xray: client_success=True origin_success=True findings=http1,websocket,websocket-transport opaque=False vmess_legacy=False shadowsocks_specific=False auto_blocked=False

### VLESS + REALITY + XTLS Vision — passive

- Sessions: 3, verified transfers: 3, VLESS identified passively: 0, abstained: 3
- Passive observation reports outer TLS metadata and abstains on the encrypted VLESS/REALITY/Vision inner protocol; no credit is claimed for protocol identification.

### Encrypted proxy transports (real transfer; abstain/opaque expectations)

- shadowsocks_aead_xray: client_success=True origin_success=True protocol_findings=opaque-encrypted-stream classification=abstain: opaque encrypted TCP; no inner protocol claim (a weak protocol-neutral opaque-encrypted-stream observation may appear and is never auto-block eligible)
- trojan_tls_xray: client_success=True origin_success=True protocol_findings=tls,reality-suspected classification=abstain: outer TLS metadata only; inner Trojan not claimed (weak reality-suspected heuristic may appear and is non-blocking)
- vless_tls_xray: client_success=True origin_success=True protocol_findings=tls,reality-suspected classification=abstain: outer TLS metadata only; inner VLESS not claimed (weak reality-suspected heuristic may appear and is non-blocking)

### Resource / latency observations

- curl latency ms (all requests, includes failures/blocks): count=58 mean=786.655 p50=20.081 p95=8015.575 p99=8016.156 max=8016.156
- Axion process samples: 3; RSS MiB first/last/max=12.1/11.0/12.1; VmHWM max MiB=12.1

### Known dedicated endpoint policy (separate; no protocol-detection credit)

- Pre-policy xray client success/origin: True/True
- Denied: xray client success=False origin_success=False transfer_prevented=True matched_by_endpoint_policy=True no_protocol_credit=True
- Same-endpoint benign collateral: {"collateral_observed": true, "during_error": "curl: (28) Connection timed out after 8002 milliseconds\n", "during_rc": 28, "pre_http": "200", "pre_rc": 0}
- Rollback recovered: True
- UDP endpoint policy: pre_echo=True during_echo=False transfer_prevented=True tcp_control_ok=True rollback_echo=True counters={"blocked_flows": 1, "hits": 1, "matched_flows": 1, "transports": ["udp"], "would_block_flows": 0}

### Enforcement (isolated gateway namespace)

- Dry-run: client_success=True origin_success=True would_drop_event=True dropped_packets=0
- Armed: client_success=False origin_success=False drop_verdict_issued=True dropped_packets_delta=7 transfer_prevented=True
- Same-port benign control: {"client_success": true, "destination_ip": "10.250.2.3", "flow_action": "allow", "not_blocked": true, "origin_success": true, "port": 18080}
- Disarm recovery: {"client_success": true, "disarm_response": {"dry_run": true, "enforcement_active": false, "message": "enforcement disarmed: monitor mode with dry-run enabled", "mode": "monitor"}, "origin_success": true, "recovered": true}
- nft rollback: {"final_counters_before_rollback": {"counters": [{"bytes": 7390, "packets": 35, "rule": "meta l4proto { tcp, udp } counter packets 35 bytes 7390 queue flags bypass to 77 comment \"axion: dpi queue\""}], "queue_lines": ["   77  21500     0 2 65531     0     0       10  1"], "table_present": true}, "output": "[axion-nft] rolled back to exact snapshot: /opt/axion-lab/20261229T110858Z-5e958f/work/nft-state/nft/axion_lab_ab3d8296.snapshots/20261229T111045Z-21426.nft\n[axion-nft] table inet axion_lab_ab3d8296 removed (snapshot recorded no previous table)\n", "rc": 0, "snapshots_exact": true, "table_present_after": false}

### Trusted endpoint context (assisted, separate)

- bounded time-window correlation of authorized client-side event metadata (client IP, endpoint, time) with observed flow metadata; no payload decryption; classifier does not receive labels
  - 506ad63ad259: correlated
  - ff4e5b96ca39: correlated
  - 7bef8fc78b20: correlated
  - synthetic-no-flow-control: missing_data

## Host `oracle` (instance-20261227-1948)

- Status: **completed**  Axion: axion 2.1.0 (`347d87c859638db20e6a1e8269147dbc03487555fb77a22cec49efba64979583`)
- Tools: caddy=v2.11.9 h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE=, gost=gost 3.3.3 (go1.27.3 linux/amd64), sing-box=sing-box version 1.14.11, xray=Xray 26.3.27 (Xray, Penetrates Everything.) d2758a0 (go1.26.1 linux/amd64)
- Cases: 66
- Cleanup ok: True  namespaces remaining: []  routes unchanged: True  host nft unchanged: True

### Passive protocol evaluation

| Family | Sessions | Expected finding present | Client success | Origin success | Auto-blocked expected | Unintended block |
|---|---:|---:|---:|---:|---:|---:|
| baseline_dns | 1 | 1 | 1 | 1 | 0 | 0 |
| baseline_http | 3 | 3 | 3 | 3 | 0 | 0 |
| baseline_sftp | 1 | 1 | 1 | 1 | 0 | 0 |
| baseline_ssh | 1 | 1 | 1 | 1 | 0 | 0 |
| baseline_tls | 4 | 4 | 4 | 4 | 0 | 0 |
| baseline_tls_control | 3 | 3 | 3 | 3 | 0 | 0 |
| baseline_udp | 2 | 0 | 2 | 2 | 0 | 0 |
| baseline_websocket | 1 | 1 | 1 | 1 | 0 | 0 |
| http_connect | 5 | 4 | 4 | 1 | 0 | 0 |
| http_proxy | 6 | 6 | 4 | 4 | 0 | 0 |
| http_proxy_control | 1 | 1 | 1 | 1 | 0 | 0 |
| https_proxy | 2 | 2 | 2 | 2 | 0 | 0 |
| shadowsocks | 3 | 0 | 3 | 3 | 0 | 0 |
| shadowsocks_2022 | 2 | 0 | 2 | 2 | 0 | 0 |
| shadowsocks_transport | 2 | 0 | 2 | 2 | 0 | 0 |
| shadowsocks_udp | 2 | 0 | 2 | 2 | 0 | 0 |
| socks4 | 5 | 5 | 4 | 3 | 0 | 0 |
| socks5 | 9 | 9 | 9 | 5 | 0 | 0 |
| trojan_tls | 1 | 1 | 1 | 1 | 0 | 0 |
| vless_grpc | 1 | 0 | 1 | 1 | 0 | 0 |
| vless_plaintext | 1 | 1 | 1 | 1 | 0 | 0 |
| vless_reality_vision | 3 | 0 | 3 | 3 | 0 | 0 |
| vless_tls | 1 | 1 | 1 | 1 | 0 | 0 |
| vless_ws | 1 | 0 | 1 | 1 | 0 | 0 |
| vless_xhttp | 1 | 0 | 1 | 1 | 0 | 0 |
| vmess_grpc | 1 | 0 | 1 | 1 | 0 | 0 |
| vmess_tcp | 1 | 0 | 1 | 1 | 0 | 0 |
| vmess_tls | 1 | 0 | 1 | 1 | 0 | 0 |
| vmess_ws | 1 | 0 | 1 | 1 | 0 | 0 |

Binary default-block confusion matrix (direct observable proxies vs controls): TP=16 FP=0 TN=47 FN=0 precision=1.0 recall=1.0 F1=1.0 FPR=0.0 abstention_rate=0.30158730158730157
- Timing: time_to_detection_ms mean=4.774 max=83.0 (n=62); time_to_enforcement_ms mean=0.0 max=0.0 (n=16)

Calibration vs held-out cohorts (separate sessions; no training performed):

| Cohort | Cases | TP | FP | TN | FN | Precision | Recall | FPR | Abstention rate |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| calibration | 33 | 7 | 0 | 25 | 0 | 1.0 | 1.0 | 0.0 | 0.3125 |
| held_out | 33 | 9 | 0 | 22 | 0 | 1.0 | 1.0 | 0.0 | 0.2903225806451613 |

### V2Ray/Xray/Shadowsocks real-traffic variants (sequential pairs)

- shadowsocks_2022_aes128_xray: client_success=True origin_success=True findings=opaque-encrypted-stream opaque=True vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_2022_aes256_xray: client_success=True origin_success=True findings=opaque-encrypted-stream opaque=True vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_aes128gcm_xray: client_success=True origin_success=True findings=opaque-encrypted-stream opaque=True vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_chacha20_xray: client_success=True origin_success=True findings=opaque-encrypted-stream opaque=True vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_tls_xray: client_success=True origin_success=True findings=tls,reality-suspected opaque=False vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_udp_2022_xray: client_success=True origin_success=True findings=none opaque=False vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_udp_aead_xray: client_success=True origin_success=True findings=none opaque=False vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_ws_xray: client_success=True origin_success=True findings=http1,websocket,websocket-transport opaque=False vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- vless_grpc_xray: client_success=True origin_success=True findings=http2 opaque=False vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- vless_ws_xray: client_success=True origin_success=True findings=http1,websocket,websocket-transport opaque=False vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- vless_xhttp_xray: client_success=True origin_success=True findings=http1 opaque=False vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- vmess_grpc_xray: client_success=True origin_success=True findings=http2 opaque=False vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- vmess_tcp_aead_xray: client_success=True origin_success=True findings=opaque-encrypted-stream opaque=True vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- vmess_tls_xray: client_success=True origin_success=True findings=tls,reality-suspected opaque=False vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- vmess_ws_xray: client_success=True origin_success=True findings=http1,websocket,websocket-transport opaque=False vmess_legacy=False shadowsocks_specific=False auto_blocked=False

### VLESS + REALITY + XTLS Vision — passive

- Sessions: 3, verified transfers: 3, VLESS identified passively: 0, abstained: 3
- Passive observation reports outer TLS metadata and abstains on the encrypted VLESS/REALITY/Vision inner protocol; no credit is claimed for protocol identification.

### Encrypted proxy transports (real transfer; abstain/opaque expectations)

- shadowsocks_aead_xray: client_success=True origin_success=True protocol_findings=opaque-encrypted-stream classification=abstain: opaque encrypted TCP; no inner protocol claim (a weak protocol-neutral opaque-encrypted-stream observation may appear and is never auto-block eligible)
- trojan_tls_xray: client_success=True origin_success=True protocol_findings=tls,reality-suspected classification=abstain: outer TLS metadata only; inner Trojan not claimed (weak reality-suspected heuristic may appear and is non-blocking)
- vless_tls_xray: client_success=True origin_success=True protocol_findings=tls,reality-suspected classification=abstain: outer TLS metadata only; inner VLESS not claimed (weak reality-suspected heuristic may appear and is non-blocking)

### Resource / latency observations

- curl latency ms (all requests, includes failures/blocks): count=58 mean=797.116 p50=20.312 p95=8013.975 p99=8014.081 max=8014.081
- Axion process samples: 3; RSS MiB first/last/max=11.8/10.6/11.8; VmHWM max MiB=11.8

### Known dedicated endpoint policy (separate; no protocol-detection credit)

- Pre-policy xray client success/origin: True/True
- Denied: xray client success=False origin_success=False transfer_prevented=True matched_by_endpoint_policy=True no_protocol_credit=True
- Same-endpoint benign collateral: {"collateral_observed": true, "during_error": "curl: (28) Connection timed out after 8002 milliseconds\n", "during_rc": 28, "pre_http": "200", "pre_rc": 0}
- Rollback recovered: True
- UDP endpoint policy: pre_echo=True during_echo=False transfer_prevented=True tcp_control_ok=True rollback_echo=True counters={"blocked_flows": 1, "hits": 1, "matched_flows": 1, "transports": ["udp"], "would_block_flows": 0}

### Enforcement (isolated gateway namespace)

- Dry-run: client_success=True origin_success=True would_drop_event=True dropped_packets=0
- Armed: client_success=False origin_success=False drop_verdict_issued=True dropped_packets_delta=7 transfer_prevented=True
- Same-port benign control: {"client_success": true, "destination_ip": "10.250.2.3", "flow_action": "allow", "not_blocked": true, "origin_success": true, "port": 18080}
- Disarm recovery: {"client_success": true, "disarm_response": {"dry_run": true, "enforcement_active": false, "message": "enforcement disarmed: monitor mode with dry-run enabled", "mode": "monitor"}, "origin_success": true, "recovered": true}
- nft rollback: {"final_counters_before_rollback": {"counters": [{"bytes": 5024, "packets": 32, "rule": "meta l4proto { tcp, udp } counter packets 32 bytes 5024 queue flags bypass to 77 comment \"axion: dpi queue\""}], "queue_lines": ["   77  82113     0 2 65531     0     0       10  1"], "table_present": true}, "output": "[axion-nft] rolled back to exact snapshot: /opt/axion-lab/20261229T110858Z-5e958f/work/nft-state/nft/axion_lab_ab3d8296.snapshots/20261229T111221Z-82039.nft\n[axion-nft] table inet axion_lab_ab3d8296 removed (snapshot recorded no previous table)\n", "rc": 0, "snapshots_exact": true, "table_present_after": false}

### Trusted endpoint context (assisted, separate)

- bounded time-window correlation of authorized client-side event metadata (client IP, endpoint, time) with observed flow metadata; no payload decryption; classifier does not receive labels
  - dd43e6b7b4b4: correlated
  - aa8b5a6a0075: correlated
  - 967b02d661f2: correlated
  - synthetic-no-flow-control: missing_data

## Remaining failures / shortfalls

- Synthetic fixture suite and Rust/Web tests are reported separately in `docs/AXION_2_PROGRESS.md`.
- Suite `smoke`: no full-extension batch (`full_extension`) was collected; requested full targets (100 P0/family, 3,000 benign) were not attempted in this suite. Treat as a coverage gap, not full coverage.
- Flagged regressions/misses: 0
- P1/P2 families listed in `lab/scenarios.json` with status blocked/unsupported are explicit gaps, not passes.
- Baseline comparison not provided for this report; pass `--baseline-run-id <run>` on compare.
