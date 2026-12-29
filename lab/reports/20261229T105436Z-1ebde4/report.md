# Axion two-VPS lab report

- Run ID: `20261229T105436Z-1ebde4`  Suite: `full`  Candidate sha256: `e9f46c01c8ee95cb5bf2cf373775a105800447f86d2d1809a408f6ed6087bc33`
- Scenario manifest: `lab/scenarios.json`; sanitized case records: `cases.jsonl`
- Cross-host private peer link: **blocked** (isolated on-host namespaces used on both VPSs; see summary.json for reason and next step)

## Host `vps` (octopus-holiday)

- Status: **completed**  Axion: axion 2.1.0 (`e9f46c01c8ee95cb5bf2cf373775a105800447f86d2d1809a408f6ed6087bc33`)
- Tools: caddy=v2.11.9 h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE=, gost=gost 3.3.3 (go1.27.3 linux/amd64), sing-box=sing-box version 1.14.11, xray=Xray 26.3.27 (Xray, Penetrates Everything.) d2758a0 (go1.26.1 linux/amd64)
- Cases: 406
- Cleanup ok: True  namespaces remaining: []  routes unchanged: True  host nft unchanged: True
- Full-extension counts: {"baseline_dns": 50, "baseline_http": 100, "baseline_https": 50, "http_connect": 20, "http_proxy": 20, "https_proxy": 20, "socks4": 20, "socks5": 20, "vless_plaintext": 20, "vless_reality": 20} (targets: {"benign": 200, "p0_per_family": 20}; targets_met=True; note: Requested full-extension target counts met on this host (bounded matrix; not exhaustive or Internet-wide coverage).)

### Passive protocol evaluation

| Family | Sessions | Expected finding present | Client success | Origin success | Auto-blocked expected | Unintended block |
|---|---:|---:|---:|---:|---:|---:|
| baseline_dns | 51 | 51 | 51 | 51 | 0 | 0 |
| baseline_http | 103 | 103 | 103 | 103 | 0 | 0 |
| baseline_https | 50 | 50 | 50 | 50 | 0 | 0 |
| baseline_sftp | 1 | 1 | 1 | 1 | 0 | 0 |
| baseline_ssh | 1 | 1 | 1 | 1 | 0 | 0 |
| baseline_tls | 4 | 4 | 4 | 4 | 0 | 0 |
| baseline_tls_control | 3 | 3 | 3 | 3 | 0 | 0 |
| baseline_udp | 2 | 0 | 2 | 2 | 0 | 0 |
| baseline_websocket | 1 | 1 | 1 | 1 | 0 | 0 |
| http_connect | 25 | 24 | 24 | 21 | 20 | 0 |
| http_proxy | 26 | 26 | 24 | 24 | 0 | 0 |
| http_proxy_control | 1 | 1 | 1 | 1 | 0 | 0 |
| https_proxy | 22 | 22 | 22 | 22 | 0 | 0 |
| shadowsocks | 3 | 0 | 3 | 3 | 0 | 0 |
| shadowsocks_2022 | 2 | 0 | 2 | 2 | 0 | 0 |
| shadowsocks_transport | 2 | 0 | 2 | 2 | 0 | 0 |
| shadowsocks_udp | 2 | 0 | 2 | 2 | 0 | 0 |
| socks4 | 25 | 25 | 24 | 23 | 20 | 0 |
| socks5 | 29 | 29 | 29 | 25 | 20 | 0 |
| trojan_tls | 1 | 1 | 1 | 1 | 0 | 0 |
| vless_grpc | 1 | 0 | 1 | 1 | 0 | 0 |
| vless_plaintext | 21 | 21 | 21 | 21 | 20 | 0 |
| vless_reality | 20 | 20 | 20 | 20 | 0 | 0 |
| vless_reality_vision | 3 | 0 | 3 | 3 | 0 | 0 |
| vless_tls | 1 | 1 | 1 | 1 | 0 | 0 |
| vless_ws | 1 | 0 | 1 | 1 | 0 | 0 |
| vless_xhttp | 1 | 0 | 1 | 1 | 0 | 0 |
| vmess_grpc | 1 | 0 | 1 | 1 | 0 | 0 |
| vmess_tcp | 1 | 0 | 1 | 1 | 0 | 0 |
| vmess_tls | 1 | 0 | 1 | 1 | 0 | 0 |
| vmess_ws | 1 | 0 | 1 | 1 | 0 | 0 |

Binary default-block confusion matrix (direct observable proxies vs controls): TP=96 FP=0 TN=307 FN=0 precision=1.0 recall=1.0 F1=1.0 FPR=0.0 abstention_rate=0.04714640198511166
- Timing: time_to_detection_ms mean=1.988 max=30.0 (n=401); time_to_enforcement_ms mean=0.0 max=0.0 (n=96)

Calibration vs held-out cohorts (separate sessions; no training performed):

| Cohort | Cases | TP | FP | TN | FN | Precision | Recall | FPR | Abstention rate |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| calibration | 203 | 47 | 0 | 155 | 0 | 1.0 | 1.0 | 0.0 | 0.04950495049504951 |
| held_out | 203 | 49 | 0 | 152 | 0 | 1.0 | 1.0 | 0.0 | 0.04477611940298507 |

### V2Ray/Xray/Shadowsocks real-traffic variants (sequential pairs)

- shadowsocks_2022_aes128_xray: client_success=True origin_success=True findings=opaque-encrypted-stream opaque=True vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_2022_aes256_xray: client_success=True origin_success=True findings=opaque-encrypted-stream opaque=True vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_aes128gcm_xray: client_success=True origin_success=True findings=opaque-encrypted-stream opaque=True vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_chacha20_xray: client_success=True origin_success=True findings=opaque-encrypted-stream opaque=True vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_tls_xray: client_success=True origin_success=True findings=tls,reality-suspected opaque=False vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_udp_2022_xray: client_success=True origin_success=True findings=opaque-encrypted-stream opaque=True vmess_legacy=False shadowsocks_specific=False auto_blocked=False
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

- curl latency ms (all requests, includes failures/blocks): count=348 mean=375.744 p50=15.283 p95=4030.157 p99=4040.748 max=8015.792
- extension-phase curl latency ms: count=290 mean=293.453 p50=15.076 p95=4029.463 p99=4031.055 max=4032.743
- Axion process samples: 4; RSS MiB first/last/max=12.3/14.6/14.6; VmHWM max MiB=14.6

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
- nft rollback: {"final_counters_before_rollback": {"counters": [{"bytes": 7312, "packets": 33, "rule": "meta l4proto { tcp, udp } counter packets 33 bytes 7312 queue flags bypass to 77 comment \"axion: dpi queue\""}], "queue_lines": ["   77  18326     0 2 65531     0     0       10  1"], "table_present": true}, "output": "[axion-nft] rolled back to exact snapshot: /opt/axion-lab/20261229T105436Z-1ebde4/work/nft-state/nft/axion_lab_127093bf.snapshots/20261229T105612Z-18251.nft\n[axion-nft] table inet axion_lab_127093bf removed (snapshot recorded no previous table)\n", "rc": 0, "snapshots_exact": true, "table_present_after": false}

### Trusted endpoint context (assisted, separate)

- bounded time-window correlation of authorized client-side event metadata (client IP, endpoint, time) with observed flow metadata; no payload decryption; classifier does not receive labels
  - f54364246b76: correlated
  - 6437c60178f3: correlated
  - 6f8478fb93cc: correlated
  - synthetic-no-flow-control: missing_data

## Host `oracle` (instance-20261227-1948)

- Status: **completed**  Axion: axion 2.1.0 (`e9f46c01c8ee95cb5bf2cf373775a105800447f86d2d1809a408f6ed6087bc33`)
- Tools: caddy=v2.11.9 h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE=, gost=gost 3.3.3 (go1.27.3 linux/amd64), sing-box=sing-box version 1.14.11, xray=Xray 26.3.27 (Xray, Penetrates Everything.) d2758a0 (go1.26.1 linux/amd64)
- Cases: 406
- Cleanup ok: True  namespaces remaining: []  routes unchanged: True  host nft unchanged: True
- Full-extension counts: {"baseline_dns": 50, "baseline_http": 100, "baseline_https": 50, "http_connect": 20, "http_proxy": 20, "https_proxy": 20, "socks4": 20, "socks5": 20, "vless_plaintext": 20, "vless_reality": 20} (targets: {"benign": 200, "p0_per_family": 20}; targets_met=True; note: Requested full-extension target counts met on this host (bounded matrix; not exhaustive or Internet-wide coverage).)

### Passive protocol evaluation

| Family | Sessions | Expected finding present | Client success | Origin success | Auto-blocked expected | Unintended block |
|---|---:|---:|---:|---:|---:|---:|
| baseline_dns | 51 | 51 | 51 | 51 | 0 | 0 |
| baseline_http | 103 | 103 | 103 | 103 | 0 | 0 |
| baseline_https | 50 | 50 | 50 | 50 | 0 | 0 |
| baseline_sftp | 1 | 1 | 1 | 1 | 0 | 0 |
| baseline_ssh | 1 | 1 | 1 | 1 | 0 | 0 |
| baseline_tls | 4 | 4 | 4 | 4 | 0 | 0 |
| baseline_tls_control | 3 | 3 | 3 | 3 | 0 | 0 |
| baseline_udp | 2 | 0 | 2 | 2 | 0 | 0 |
| baseline_websocket | 1 | 1 | 1 | 1 | 0 | 0 |
| http_connect | 25 | 24 | 24 | 21 | 20 | 0 |
| http_proxy | 26 | 26 | 24 | 24 | 0 | 0 |
| http_proxy_control | 1 | 1 | 1 | 1 | 0 | 0 |
| https_proxy | 22 | 22 | 22 | 22 | 0 | 0 |
| shadowsocks | 3 | 0 | 3 | 3 | 0 | 0 |
| shadowsocks_2022 | 2 | 0 | 2 | 2 | 0 | 0 |
| shadowsocks_transport | 2 | 0 | 2 | 2 | 0 | 0 |
| shadowsocks_udp | 2 | 0 | 2 | 2 | 0 | 0 |
| socks4 | 25 | 25 | 24 | 23 | 20 | 0 |
| socks5 | 29 | 29 | 29 | 25 | 20 | 0 |
| trojan_tls | 1 | 1 | 1 | 1 | 0 | 0 |
| vless_grpc | 1 | 0 | 1 | 1 | 0 | 0 |
| vless_plaintext | 21 | 21 | 21 | 21 | 20 | 0 |
| vless_reality | 20 | 20 | 20 | 20 | 0 | 0 |
| vless_reality_vision | 3 | 0 | 3 | 3 | 0 | 0 |
| vless_tls | 1 | 1 | 1 | 1 | 0 | 0 |
| vless_ws | 1 | 0 | 1 | 1 | 0 | 0 |
| vless_xhttp | 1 | 0 | 1 | 1 | 0 | 0 |
| vmess_grpc | 1 | 0 | 1 | 1 | 0 | 0 |
| vmess_tcp | 1 | 0 | 1 | 1 | 0 | 0 |
| vmess_tls | 1 | 0 | 1 | 1 | 0 | 0 |
| vmess_ws | 1 | 0 | 1 | 1 | 0 | 0 |

Binary default-block confusion matrix (direct observable proxies vs controls): TP=96 FP=0 TN=307 FN=0 precision=1.0 recall=1.0 F1=1.0 FPR=0.0 abstention_rate=0.04714640198511166
- Timing: time_to_detection_ms mean=2.334 max=82.0 (n=401); time_to_enforcement_ms mean=0.0 max=0.0 (n=96)

Calibration vs held-out cohorts (separate sessions; no training performed):

| Cohort | Cases | TP | FP | TN | FN | Precision | Recall | FPR | Abstention rate |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| calibration | 203 | 47 | 0 | 155 | 0 | 1.0 | 1.0 | 0.0 | 0.04950495049504951 |
| held_out | 203 | 49 | 0 | 152 | 0 | 1.0 | 1.0 | 0.0 | 0.04477611940298507 |

### V2Ray/Xray/Shadowsocks real-traffic variants (sequential pairs)

- shadowsocks_2022_aes128_xray: client_success=True origin_success=True findings=opaque-encrypted-stream opaque=True vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_2022_aes256_xray: client_success=True origin_success=True findings=opaque-encrypted-stream opaque=True vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_aes128gcm_xray: client_success=True origin_success=True findings=opaque-encrypted-stream opaque=True vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_chacha20_xray: client_success=True origin_success=True findings=opaque-encrypted-stream opaque=True vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_tls_xray: client_success=True origin_success=True findings=tls,reality-suspected opaque=False vmess_legacy=False shadowsocks_specific=False auto_blocked=False
- shadowsocks_udp_2022_xray: client_success=True origin_success=True findings=opaque-encrypted-stream opaque=True vmess_legacy=False shadowsocks_specific=False auto_blocked=False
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

- curl latency ms (all requests, includes failures/blocks): count=348 mean=383.48 p50=18.893 p95=4023.057 p99=4056.861 max=8014.235
- extension-phase curl latency ms: count=290 mean=300.771 p50=18.739 p95=4022.232 p99=4025.342 max=4056.861
- Axion process samples: 4; RSS MiB first/last/max=11.7/14.5/14.5; VmHWM max MiB=14.5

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
- nft rollback: {"final_counters_before_rollback": {"counters": [{"bytes": 5428, "packets": 40, "rule": "meta l4proto { tcp, udp } counter packets 40 bytes 5428 queue flags bypass to 77 comment \"axion: dpi queue\""}], "queue_lines": ["   77  79007     0 2 65531     0     0       10  1"], "table_present": true}, "output": "[axion-nft] rolled back to exact snapshot: /opt/axion-lab/20261229T105436Z-1ebde4/work/nft-state/nft/axion_lab_127093bf.snapshots/20261229T105931Z-78933.nft\n[axion-nft] table inet axion_lab_127093bf removed (snapshot recorded no previous table)\n", "rc": 0, "snapshots_exact": true, "table_present_after": false}

### Trusted endpoint context (assisted, separate)

- bounded time-window correlation of authorized client-side event metadata (client IP, endpoint, time) with observed flow metadata; no payload decryption; classifier does not receive labels
  - bd8864d3fa22: correlated
  - 8c5aca6aead6: correlated
  - 2c6db7346b92: correlated
  - synthetic-no-flow-control: missing_data

## Remaining failures / shortfalls

- Synthetic fixture suite and Rust/Web tests are reported separately in `docs/AXION_2_PROGRESS.md`.
- Host `vps` full-extension targets met: {"baseline_dns": 50, "baseline_http": 100, "baseline_https": 50, "http_connect": 20, "http_proxy": 20, "https_proxy": 20, "socks4": 20, "socks5": 20, "vless_plaintext": 20, "vless_reality": 20} (bounded two-VPS matrix; reaching requested counts is not exhaustive or Internet-wide coverage).
- Host `oracle` full-extension targets met: {"baseline_dns": 50, "baseline_http": 100, "baseline_https": 50, "http_connect": 20, "http_proxy": 20, "https_proxy": 20, "socks4": 20, "socks5": 20, "vless_plaintext": 20, "vless_reality": 20} (bounded two-VPS matrix; reaching requested counts is not exhaustive or Internet-wide coverage).
- Flagged regressions/misses: 0
- P1/P2 families listed in `lab/scenarios.json` with status blocked/unsupported are explicit gaps, not passes.
- Baseline comparison not provided for this report; pass `--baseline-run-id <run>` on compare.
