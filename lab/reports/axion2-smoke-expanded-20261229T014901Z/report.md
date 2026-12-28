# Axion 2.0 two-VPS lab report

- Run ID: `axion2-smoke-expanded-20261229T014901Z`  Suite: `smoke`  Candidate sha256: `b9760fe82eacab01cd78f384b6d6f2ac6ffbbd7f7841e8b066973cbd2288521d`
- Scenario manifest: `lab/scenarios.json`; sanitized case records: `cases.jsonl`
- Cross-host private peer link: **blocked** (isolated on-host namespaces used on both VPSs; see summary.json for reason and next step)

## Host `vps` (octopus-holiday)

- Status: **completed**  Axion: axion 2.0.0 (`b9760fe82eacab01cd78f384b6d6f2ac6ffbbd7f7841e8b066973cbd2288521d`)
- Tools: caddy=v2.11.9 h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE=, gost=gost 3.3.3 (go1.27.3 linux/amd64), sing-box=Error: unknown flag: --version, xray=Xray 26.3.27 (Xray, Penetrates Everything.) d2758a0 (go1.26.1 linux/amd64)
- Cases: 43
- Cleanup ok: True  namespaces remaining: []  routes unchanged: True  host nft unchanged: True

### Passive protocol evaluation

| Family | Sessions | Expected finding present | Client success | Origin success | Unintended block |
|---|---:|---:|---:|---:|---:|
| baseline_dns | 1 | 1 | 1 | 1 | 0 |
| baseline_http | 1 | 1 | 1 | 1 | 0 |
| baseline_tls | 3 | 3 | 3 | 3 | 0 |
| baseline_tls_control | 3 | 3 | 3 | 3 | 0 |
| http_connect | 5 | 4 | 4 | 1 | 0 |
| http_proxy | 6 | 6 | 4 | 4 | 0 |
| http_proxy_control | 1 | 1 | 1 | 1 | 0 |
| https_proxy | 2 | 2 | 2 | 2 | 0 |
| shadowsocks | 1 | 0 | 1 | 1 | 0 |
| socks4 | 5 | 5 | 4 | 3 | 0 |
| socks5 | 9 | 9 | 9 | 5 | 0 |
| trojan_tls | 1 | 1 | 1 | 1 | 0 |
| vless_plaintext | 1 | 1 | 1 | 1 | 0 |
| vless_reality_vision | 3 | 0 | 3 | 3 | 0 |
| vless_tls | 1 | 1 | 1 | 1 | 0 |

Binary default-block confusion matrix (direct observable proxies vs controls): TP=16 FP=0 TN=24 FN=0 precision=1.0 recall=1.0

### VLESS + REALITY + XTLS Vision — passive

- Sessions: 3, verified transfers: 3, VLESS identified passively: 0, abstained: 3
- Passive observation reports outer TLS metadata and abstains on the encrypted VLESS/REALITY/Vision inner protocol; no credit is claimed for protocol identification.

### Encrypted proxy transports (real transfer; abstain/opaque expectations)

- shadowsocks_aead_xray: client_success=True origin_success=True protocol_findings=vmess-suspected classification=abstain: Shadowsocks AEAD payload is not identifiable from this observation point
- trojan_tls_xray: client_success=True origin_success=True protocol_findings=tls,reality-suspected classification=abstain: outer TLS metadata only; inner Trojan not claimed
- vless_tls_xray: client_success=True origin_success=True protocol_findings=tls,reality-suspected classification=abstain: outer TLS metadata only; inner VLESS not claimed

### Resource / latency observations

- curl latency ms (all requests, includes failures/blocks): count=41 mean=1096.141 p50=22.238 p95=8013.93 p99=8016.425 max=8016.425
- Axion process samples: 3; RSS MiB first/last/max=11.5/10.2/11.5; VmHWM max MiB=11.5

### Known dedicated endpoint policy (separate; no protocol-detection credit)

- Pre-policy xray client success/origin: True/True
- Denied: xray client success=False origin_success=False transfer_prevented=True matched_by_endpoint_policy=True no_protocol_credit=True
- Same-endpoint benign collateral: {"collateral_observed": true, "during_error": "curl: (28) Connection timed out after 8002 milliseconds\n", "during_rc": 28, "pre_http": "200", "pre_rc": 0}
- Rollback recovered: True

### Enforcement (isolated gateway namespace)

- Dry-run: client_success=True origin_success=True would_drop_event=True dropped_packets=0
- Armed: client_success=False origin_success=False drop_verdict_issued=True dropped_packets_delta=7 transfer_prevented=True
- Same-port benign control: {"client_success": true, "destination_ip": "10.250.2.3", "flow_action": "allow", "not_blocked": true, "origin_success": true, "port": 18080}
- Disarm recovery: {"client_success": true, "disarm_response": {"dry_run": true, "enforcement_active": false, "message": "enforcement disarmed: monitor mode with dry-run enabled", "mode": "monitor"}, "origin_success": true, "recovered": true}
- nft rollback: {"final_counters_before_rollback": {"counters": [{"bytes": 7335, "packets": 34, "rule": "meta l4proto { tcp, udp } counter packets 34 bytes 7335 queue flags bypass to 77 comment \"axion: dpi queue\""}], "queue_lines": ["   77  38757     0 2 65531     0     0       10  1"], "table_present": true}, "output": "[axion-nft] rolled back to exact snapshot: /opt/axion-lab/axion2-smoke-expanded-20261229T014901Z/work/nft-state/nft/axion_lab_61078feb.snapshots/20261228T145043Z-38683.nft\n[axion-nft] table inet axion_lab_61078feb removed (snapshot recorded no previous table)\n", "rc": 0, "snapshots_exact": true, "table_present_after": false}

### Trusted endpoint context (assisted, separate)

- bounded time-window correlation of authorized client-side event metadata (client IP, endpoint, time) with observed flow metadata; no payload decryption; classifier does not receive labels
  - 62ad1c2e88c6: correlated
  - ae0c3d5f8c80: correlated
  - 0278aaa306af: correlated
  - synthetic-no-flow-control: missing_data

## Host `oracle` (instance-20261227-1948)

- Status: **completed**  Axion: axion 2.0.0 (`b9760fe82eacab01cd78f384b6d6f2ac6ffbbd7f7841e8b066973cbd2288521d`)
- Tools: caddy=v2.11.9 h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE=, gost=gost 3.3.3 (go1.27.3 linux/amd64), sing-box=Error: unknown flag: --version, xray=Xray 26.3.27 (Xray, Penetrates Everything.) d2758a0 (go1.26.1 linux/amd64)
- Cases: 43
- Cleanup ok: True  namespaces remaining: []  routes unchanged: True  host nft unchanged: True

### Passive protocol evaluation

| Family | Sessions | Expected finding present | Client success | Origin success | Unintended block |
|---|---:|---:|---:|---:|---:|
| baseline_dns | 1 | 1 | 1 | 1 | 0 |
| baseline_http | 1 | 1 | 1 | 1 | 0 |
| baseline_tls | 3 | 3 | 3 | 3 | 0 |
| baseline_tls_control | 3 | 3 | 3 | 3 | 0 |
| http_connect | 5 | 4 | 4 | 1 | 0 |
| http_proxy | 6 | 6 | 4 | 4 | 0 |
| http_proxy_control | 1 | 1 | 1 | 1 | 0 |
| https_proxy | 2 | 2 | 2 | 2 | 0 |
| shadowsocks | 1 | 0 | 1 | 1 | 0 |
| socks4 | 5 | 5 | 4 | 3 | 0 |
| socks5 | 9 | 9 | 9 | 5 | 0 |
| trojan_tls | 1 | 1 | 1 | 1 | 0 |
| vless_plaintext | 1 | 1 | 1 | 1 | 0 |
| vless_reality_vision | 3 | 0 | 3 | 3 | 0 |
| vless_tls | 1 | 1 | 1 | 1 | 0 |

Binary default-block confusion matrix (direct observable proxies vs controls): TP=16 FP=0 TN=24 FN=0 precision=1.0 recall=1.0

### VLESS + REALITY + XTLS Vision — passive

- Sessions: 3, verified transfers: 3, VLESS identified passively: 0, abstained: 3
- Passive observation reports outer TLS metadata and abstains on the encrypted VLESS/REALITY/Vision inner protocol; no credit is claimed for protocol identification.

### Encrypted proxy transports (real transfer; abstain/opaque expectations)

- shadowsocks_aead_xray: client_success=True origin_success=True protocol_findings=vmess-suspected classification=abstain: Shadowsocks AEAD payload is not identifiable from this observation point
- trojan_tls_xray: client_success=True origin_success=True protocol_findings=tls,reality-suspected classification=abstain: outer TLS metadata only; inner Trojan not claimed
- vless_tls_xray: client_success=True origin_success=True protocol_findings=tls,reality-suspected classification=abstain: outer TLS metadata only; inner VLESS not claimed

### Resource / latency observations

- curl latency ms (all requests, includes failures/blocks): count=41 mean=1097.382 p50=18.615 p95=8013.698 p99=8014.638 max=8014.638
- Axion process samples: 3; RSS MiB first/last/max=11.1/10.1/11.1; VmHWM max MiB=11.3

### Known dedicated endpoint policy (separate; no protocol-detection credit)

- Pre-policy xray client success/origin: True/True
- Denied: xray client success=False origin_success=False transfer_prevented=True matched_by_endpoint_policy=True no_protocol_credit=True
- Same-endpoint benign collateral: {"collateral_observed": true, "during_error": "curl: (28) Connection timed out after 8002 milliseconds\n", "during_rc": 28, "pre_http": "200", "pre_rc": 0}
- Rollback recovered: True

### Enforcement (isolated gateway namespace)

- Dry-run: client_success=True origin_success=True would_drop_event=True dropped_packets=0
- Armed: client_success=False origin_success=False drop_verdict_issued=True dropped_packets_delta=7 transfer_prevented=True
- Same-port benign control: {"client_success": true, "destination_ip": "10.250.2.3", "flow_action": "allow", "not_blocked": true, "origin_success": true, "port": 18080}
- Disarm recovery: {"client_success": true, "disarm_response": {"dry_run": true, "enforcement_active": false, "message": "enforcement disarmed: monitor mode with dry-run enabled", "mode": "monitor"}, "origin_success": true, "recovered": true}
- nft rollback: {"final_counters_before_rollback": {"counters": [{"bytes": 5284, "packets": 37, "rule": "meta l4proto { tcp, udp } counter packets 37 bytes 5284 queue flags bypass to 77 comment \"axion: dpi queue\""}], "queue_lines": ["   77  53635     0 2 65531     0     0       10  1"], "table_present": true}, "output": "[axion-nft] rolled back to exact snapshot: /opt/axion-lab/axion2-smoke-expanded-20261229T014901Z/work/nft-state/nft/axion_lab_61078feb.snapshots/20261228T145200Z-53561.nft\n[axion-nft] table inet axion_lab_61078feb removed (snapshot recorded no previous table)\n", "rc": 0, "snapshots_exact": true, "table_present_after": false}

### Trusted endpoint context (assisted, separate)

- bounded time-window correlation of authorized client-side event metadata (client IP, endpoint, time) with observed flow metadata; no payload decryption; classifier does not receive labels
  - 83a992f803e8: correlated
  - 4eff18eac739: correlated
  - d0e128647a81: correlated
  - synthetic-no-flow-control: missing_data

## Remaining failures / shortfalls

- Synthetic fixture suite and Rust/Web tests are reported separately in `docs/AXION_2_PROGRESS.md`.
- Suite `smoke`: no full-extension batch (`full_extension`) was collected; full targets (100 P0/family, 3,000 benign) were not attempted in this suite. Treat as shortfall, not full coverage.
- Flagged regressions/misses: 0
- P1/P2 families listed in `lab/scenarios.json` with status blocked/unsupported are explicit gaps, not passes.
- Baseline comparison not provided for this report; pass `--baseline-run-id <run>` on compare.
