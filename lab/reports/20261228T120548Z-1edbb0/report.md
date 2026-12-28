# Axion 2.0 two-VPS lab report

- Run ID: `20261228T120548Z-1edbb0`  Suite: `smoke`  Candidate sha256: `7a6cf9e48c273cd025992a573c5a7bc4619eaabc202104e56865fd3c4927f77e`
- Scenario manifest: `lab/scenarios.json`; sanitized case records: `cases.jsonl`
- Cross-host private peer link: **blocked** (isolated on-host namespaces used on both VPSs; see summary.json for reason and next step)

## Host `oracle` (instance-20261227-1948)

- Status: **completed**  Axion: axion 1.2.0 (`7a6cf9e48c273cd025992a573c5a7bc4619eaabc202104e56865fd3c4927f77e`)
- Tools: caddy=v2.11.9 h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE=, gost=gost 3.3.3 (go1.27.3 linux/amd64), sing-box=Error: unknown flag: --version, xray=Xray 26.3.27 (Xray, Penetrates Everything.) d2758a0 (go1.26.1 linux/amd64)
- Cases: 24
- Cleanup ok: True  namespaces remaining: []  routes unchanged: True  host nft unchanged: True

### Passive protocol evaluation

| Family | Sessions | Expected finding present | Client success | Origin success | Unintended block |
|---|---:|---:|---:|---:|---:|
| baseline_dns | 1 | 1 | 1 | 1 | 0 |
| baseline_http | 1 | 1 | 1 | 1 | 0 |
| baseline_tls | 2 | 2 | 2 | 2 | 0 |
| baseline_tls_control | 3 | 3 | 3 | 3 | 0 |
| http_connect | 1 | 1 | 1 | 1 | 0 |
| http_proxy | 3 | 3 | 2 | 2 | 0 |
| http_proxy_control | 1 | 1 | 0 | 0 | 0 |
| https_proxy | 2 | 2 | 2 | 2 | 0 |
| socks4 | 2 | 2 | 2 | 2 | 0 |
| socks5 | 4 | 4 | 4 | 3 | 0 |
| vless_plaintext | 1 | 1 | 1 | 1 | 0 |
| vless_reality_vision | 3 | 0 | 3 | 3 | 0 |

Binary default-block confusion matrix (direct observable proxies vs controls): TP=7 FP=0 TN=14 FN=0 precision=1.0 recall=1.0

### VLESS + REALITY + XTLS Vision — passive

- Sessions: 3, verified transfers: 3, VLESS identified passively: 0, abstained: 3
- Passive observation reports outer TLS metadata and abstains on the encrypted VLESS/REALITY/Vision inner protocol; no credit is claimed for protocol identification.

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
- nft rollback: {"final_counters_before_rollback": {"counters": [{"bytes": 5106, "packets": 34, "rule": "meta l4proto { tcp, udp } counter packets 34 bytes 5106 queue flags bypass to 77 comment \"axion: dpi queue\""}], "queue_lines": ["   77  22713     0 2 65531     0     0       10  1"], "table_present": true}, "output": "[axion-nft] rolled back to exact snapshot: /opt/axion-lab/20261228T120548Z-1edbb0/work/nft-state/nft/axion_lab_cd20f0cc.snapshots/20261228T120645Z-22664.nft\n[axion-nft] table inet axion_lab_cd20f0cc removed (snapshot recorded no previous table)\n", "rc": 0, "snapshots_exact": true, "table_present_after": false}

### Trusted endpoint context (assisted, separate)

- bounded time-window correlation of authorized client-side event metadata (client IP, endpoint, time) with observed flow metadata; no payload decryption; classifier does not receive labels
  - 6917ca679038: correlated
  - 072a0b24ab44: correlated
  - 77df0154ed19: correlated
  - synthetic-no-flow-control: missing_data

## Remaining failures / shortfalls

- Synthetic fixture suite and Rust/Web tests are reported separately in `docs/AXION_2_PROGRESS.md`.
- Full suite default targets (100 P0/family, 3,000 benign) were not reached; bounded batch counts are in `summary.json` (`full_extension`). Treat as shortfall, not full coverage.
- P1/P2 families listed in `lab/scenarios.json` with status blocked/unsupported are explicit gaps, not passes.
