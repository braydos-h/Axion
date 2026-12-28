# Axion 2.0 two-VPS lab report

- Run ID: `axion2-full-expanded-20261229T015359Z`  Suite: `full`  Candidate sha256: `b9760fe82eacab01cd78f384b6d6f2ac6ffbbd7f7841e8b066973cbd2288521d`
- Scenario manifest: `lab/scenarios.json`; sanitized case records: `cases.jsonl`
- Cross-host private peer link: **blocked** (isolated on-host namespaces used on both VPSs; see summary.json for reason and next step)

## Host `vps` (octopus-holiday)

- Status: **completed**  Axion: axion 2.0.0 (`b9760fe82eacab01cd78f384b6d6f2ac6ffbbd7f7841e8b066973cbd2288521d`)
- Tools: caddy=v2.11.9 h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE=, gost=gost 3.3.3 (go1.27.3 linux/amd64), sing-box=sing-box version 1.14.11, xray=Xray 26.3.27 (Xray, Penetrates Everything.) d2758a0 (go1.26.1 linux/amd64)
- Cases: 3743
- Cleanup ok: True  namespaces remaining: []  routes unchanged: True  host nft unchanged: True
- Full-extension counts: {"baseline_dns": 750, "baseline_http": 1500, "baseline_https": 750, "http_connect": 100, "http_proxy": 100, "https_proxy": 100, "socks4": 100, "socks5": 100, "vless_plaintext": 100, "vless_reality": 100} (targets: {"benign": 3000, "p0_per_family": 100}; targets_met=True; note: Requested full-extension target counts met on this host (bounded matrix; not exhaustive or Internet-wide coverage).)

### Passive protocol evaluation

| Family | Sessions | Expected finding present | Client success | Origin success | Auto-blocked expected | Unintended block |
|---|---:|---:|---:|---:|---:|---:|
| baseline_dns | 751 | 751 | 751 | 751 | 0 | 0 |
| baseline_http | 1501 | 1501 | 1501 | 1501 | 0 | 0 |
| baseline_https | 750 | 750 | 750 | 750 | 0 | 0 |
| baseline_tls | 3 | 3 | 3 | 3 | 0 | 0 |
| baseline_tls_control | 3 | 3 | 3 | 3 | 0 | 0 |
| http_connect | 105 | 104 | 104 | 101 | 100 | 0 |
| http_proxy | 106 | 106 | 104 | 104 | 0 | 0 |
| http_proxy_control | 1 | 1 | 1 | 1 | 0 | 0 |
| https_proxy | 102 | 102 | 102 | 102 | 0 | 0 |
| shadowsocks | 1 | 0 | 1 | 1 | 0 | 0 |
| socks4 | 105 | 105 | 104 | 103 | 100 | 0 |
| socks5 | 109 | 109 | 109 | 105 | 100 | 0 |
| trojan_tls | 1 | 1 | 1 | 1 | 0 | 0 |
| vless_plaintext | 101 | 101 | 101 | 101 | 100 | 0 |
| vless_reality | 100 | 100 | 100 | 100 | 0 | 0 |
| vless_reality_vision | 3 | 0 | 3 | 3 | 0 | 0 |
| vless_tls | 1 | 1 | 1 | 1 | 0 | 0 |

Binary default-block confusion matrix (direct observable proxies vs controls): TP=416 FP=0 TN=3324 FN=0 precision=1.0 recall=1.0

### VLESS + REALITY + XTLS Vision — passive

- Sessions: 3, verified transfers: 3, VLESS identified passively: 0, abstained: 3
- Passive observation reports outer TLS metadata and abstains on the encrypted VLESS/REALITY/Vision inner protocol; no credit is claimed for protocol identification.

### Encrypted proxy transports (real transfer; abstain/opaque expectations)

- shadowsocks_aead_xray: client_success=True origin_success=True protocol_findings=vmess-suspected classification=abstain: opaque encrypted TCP; no inner protocol claim (a weak high-entropy vmess-suspected heuristic may appear and is never auto-block eligible)
- trojan_tls_xray: client_success=True origin_success=True protocol_findings=tls,reality-suspected classification=abstain: outer TLS metadata only; inner Trojan not claimed (weak reality-suspected heuristic may appear and is non-blocking)
- vless_tls_xray: client_success=True origin_success=True protocol_findings=tls,reality-suspected classification=abstain: outer TLS metadata only; inner VLESS not claimed (weak reality-suspected heuristic may appear and is non-blocking)

### Resource / latency observations

- curl latency ms (all requests, includes failures/blocks): count=2991 mean=164.735 p50=14.428 p95=24.923 p99=4032.853 max=8017.66
- extension-phase curl latency ms: count=2950 mean=151.791 p50=14.4 p95=23.891 p99=4031.247 max=4051.696
- Axion process samples: 4; RSS MiB first/last/max=11.5/38.7/38.7; VmHWM max MiB=38.7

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
- nft rollback: {"final_counters_before_rollback": {"counters": [{"bytes": 7336, "packets": 34, "rule": "meta l4proto { tcp, udp } counter packets 34 bytes 7336 queue flags bypass to 77 comment \"axion: dpi queue\""}], "queue_lines": ["   77  40337     0 2 65531     0     0       10  1"], "table_present": true}, "output": "[axion-nft] rolled back to exact snapshot: /opt/axion-lab/axion2-full-expanded-20261229T015359Z/work/nft-state/nft/axion_lab_319c7b43.snapshots/20261228T145540Z-40263.nft\n[axion-nft] table inet axion_lab_319c7b43 removed (snapshot recorded no previous table)\n", "rc": 0, "snapshots_exact": true, "table_present_after": false}

### Trusted endpoint context (assisted, separate)

- bounded time-window correlation of authorized client-side event metadata (client IP, endpoint, time) with observed flow metadata; no payload decryption; classifier does not receive labels
  - 90be9ed13479: correlated
  - 0c6b6f61e529: correlated
  - b30030c99e8e: correlated
  - synthetic-no-flow-control: missing_data

## Host `oracle` (instance-20261227-1948)

- Status: **completed**  Axion: axion 2.0.0 (`b9760fe82eacab01cd78f384b6d6f2ac6ffbbd7f7841e8b066973cbd2288521d`)
- Tools: caddy=v2.11.9 h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE=, gost=gost 3.3.3 (go1.27.3 linux/amd64), sing-box=sing-box version 1.14.11, xray=Xray 26.3.27 (Xray, Penetrates Everything.) d2758a0 (go1.26.1 linux/amd64)
- Cases: 3743
- Cleanup ok: True  namespaces remaining: []  routes unchanged: True  host nft unchanged: True
- Full-extension counts: {"baseline_dns": 750, "baseline_http": 1500, "baseline_https": 750, "http_connect": 100, "http_proxy": 100, "https_proxy": 100, "socks4": 100, "socks5": 100, "vless_plaintext": 100, "vless_reality": 100} (targets: {"benign": 3000, "p0_per_family": 100}; targets_met=True; note: Requested full-extension target counts met on this host (bounded matrix; not exhaustive or Internet-wide coverage).)

### Passive protocol evaluation

| Family | Sessions | Expected finding present | Client success | Origin success | Auto-blocked expected | Unintended block |
|---|---:|---:|---:|---:|---:|---:|
| baseline_dns | 751 | 751 | 751 | 751 | 0 | 0 |
| baseline_http | 1501 | 1501 | 1501 | 1501 | 0 | 0 |
| baseline_https | 750 | 750 | 750 | 750 | 0 | 0 |
| baseline_tls | 3 | 3 | 3 | 3 | 0 | 0 |
| baseline_tls_control | 3 | 3 | 3 | 3 | 0 | 0 |
| http_connect | 105 | 104 | 104 | 101 | 100 | 0 |
| http_proxy | 106 | 106 | 104 | 104 | 0 | 0 |
| http_proxy_control | 1 | 1 | 1 | 1 | 0 | 0 |
| https_proxy | 102 | 102 | 102 | 102 | 0 | 0 |
| shadowsocks | 1 | 0 | 1 | 1 | 0 | 0 |
| socks4 | 105 | 105 | 104 | 103 | 100 | 0 |
| socks5 | 109 | 109 | 109 | 105 | 100 | 0 |
| trojan_tls | 1 | 1 | 1 | 1 | 0 | 0 |
| vless_plaintext | 101 | 101 | 101 | 101 | 100 | 0 |
| vless_reality | 100 | 100 | 100 | 100 | 0 | 0 |
| vless_reality_vision | 3 | 0 | 3 | 3 | 0 | 0 |
| vless_tls | 1 | 1 | 1 | 1 | 0 | 0 |

Binary default-block confusion matrix (direct observable proxies vs controls): TP=416 FP=0 TN=3324 FN=0 precision=1.0 recall=1.0

### VLESS + REALITY + XTLS Vision — passive

- Sessions: 3, verified transfers: 3, VLESS identified passively: 0, abstained: 3
- Passive observation reports outer TLS metadata and abstains on the encrypted VLESS/REALITY/Vision inner protocol; no credit is claimed for protocol identification.

### Encrypted proxy transports (real transfer; abstain/opaque expectations)

- shadowsocks_aead_xray: client_success=True origin_success=True protocol_findings=vmess-suspected classification=abstain: opaque encrypted TCP; no inner protocol claim (a weak high-entropy vmess-suspected heuristic may appear and is never auto-block eligible)
- trojan_tls_xray: client_success=True origin_success=True protocol_findings=tls,reality-suspected classification=abstain: outer TLS metadata only; inner Trojan not claimed (weak reality-suspected heuristic may appear and is non-blocking)
- vless_tls_xray: client_success=True origin_success=True protocol_findings=tls,reality-suspected classification=abstain: outer TLS metadata only; inner VLESS not claimed (weak reality-suspected heuristic may appear and is non-blocking)

### Resource / latency observations

- curl latency ms (all requests, includes failures/blocks): count=2991 mean=171.873 p50=17.78 p95=52.593 p99=4023.116 max=8014.802
- extension-phase curl latency ms: count=2950 mean=159.039 p50=17.747 p95=52.316 p99=4023.006 max=4055.111
- Axion process samples: 4; RSS MiB first/last/max=11.1/35.8/35.8; VmHWM max MiB=35.8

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
- nft rollback: {"final_counters_before_rollback": {"counters": [{"bytes": 5232, "packets": 36, "rule": "meta l4proto { tcp, udp } counter packets 36 bytes 5232 queue flags bypass to 77 comment \"axion: dpi queue\""}], "queue_lines": ["   77  55754     0 2 65531     0     0       10  1"], "table_present": true}, "output": "[axion-nft] rolled back to exact snapshot: /opt/axion-lab/axion2-full-expanded-20261229T015359Z/work/nft-state/nft/axion_lab_319c7b43.snapshots/20261228T150733Z-55680.nft\n[axion-nft] table inet axion_lab_319c7b43 removed (snapshot recorded no previous table)\n", "rc": 0, "snapshots_exact": true, "table_present_after": false}

### Trusted endpoint context (assisted, separate)

- bounded time-window correlation of authorized client-side event metadata (client IP, endpoint, time) with observed flow metadata; no payload decryption; classifier does not receive labels
  - d31fc32ba260: correlated
  - a69f8c329e85: correlated
  - c96ef4f42019: correlated
  - synthetic-no-flow-control: missing_data

## Baseline vs candidate

- Baseline run: `axion2-baseline-full-20261228T235338Z` v1.2.0 sha256 `1082fe29684250118c18499c2700ded875bfd723de52ef4e7694773ee1d4525e`
- Candidate sha256: `b9760fe82eacab01cd78f384b6d6f2ac6ffbbd7f7841e8b066973cbd2288521d`

| Family | Baseline present / sessions | Candidate present / sessions | Delta present | Baseline unintended blocks | Candidate unintended blocks |
|---|---:|---:|---:|---:|---:|
| baseline_dns | 1501 / 1502 | 1502 / 1502 | +1 | 0 | 0 |
| baseline_http | 3000 / 3002 | 3002 / 3002 | +2 | 0 | 0 |
| baseline_https | 1494 / 1500 | 1500 / 1500 | +6 | 0 | 0 |
| baseline_tls | 4 / 4 | 4 / 4 | +0 | 0 | 0 |
| baseline_tls_control | 6 / 6 | 6 / 6 | +0 | 0 | 0 |
| http_connect | 201 / 202 | 202 / 202 | +1 | 0 | 0 |
| http_proxy | 2 / 206 | 206 / 206 | +204 | 0 | 0 |
| http_proxy_control | 0 / 2 | 2 / 2 | +2 | 0 | 0 |
| https_proxy | 204 / 204 | 204 / 204 | +0 | 0 | 0 |
| socks4 | 204 / 204 | 204 / 204 | +0 | 0 | 0 |
| socks5 | 208 / 208 | 208 / 208 | +0 | 0 | 0 |
| vless_plaintext | 202 / 202 | 202 / 202 | +0 | 0 | 0 |
| vless_reality | 200 / 200 | 200 / 200 | +0 | 0 | 0 |
| vless_reality_vision | 0 / 6 | 0 / 4 | +0 | 0 | 0 |

Intended auto-block decisions on direct-proxy sessions are tracked separately as `auto_blocked_expected` in `summary.json`; `unintended_block` counts only blocks on allow-expected controls/abstentions.

Binary default-block confusion matrix (aggregate both hosts): baseline TP=811 FP=0 TN=6628 FN=3 precision=1.0 recall=0.9963144963144963 F1=0.9981538461538462; candidate TP=814 FP=0 TN=6628 FN=0 precision=1.0 recall=1.0 F1=1.0

- Improvements: baseline_dns, baseline_http, baseline_https, http_connect, http_proxy, http_proxy_control
- Regressions: none
- Comparison scope: common scenarios only (33 scenarios; baseline-only 0; candidate-only 20 scenarios / 40 cases).

Candidate-only expanded scenarios (not in baseline run; no baseline comparison):

| Family | Scenarios | Sessions | Expected finding present | Client success | Origin success | Unintended block |
|---|---:|---:|---:|---:|---:|---:|
| baseline_tls | 1 | 2 | 2 | 2 | 2 | 0 |
| http_connect | 4 | 8 | 6 | 6 | 0 | 0 |
| http_proxy | 3 | 6 | 6 | 4 | 4 | 0 |
| shadowsocks | 1 | 2 | 0 | 2 | 2 | 0 |
| socks4 | 3 | 6 | 6 | 4 | 2 | 0 |
| socks5 | 5 | 10 | 10 | 10 | 4 | 0 |
| trojan_tls | 1 | 2 | 2 | 2 | 2 | 0 |
| vless_reality_vision | 1 | 2 | 0 | 2 | 2 | 0 |
| vless_tls | 1 | 2 | 2 | 2 | 2 | 0 |
- Note: Baseline v1.2.0 predates structured findings; baseline scoring uses legacy detected_protocols synthesized into protocol labels only (no stage/evidence-source/timing fields exist in that binary).
- Note: Baseline v1.2.0 lacks /api/v1/readiness, /api/v1/export/*, endpoint-policy and enforcement arm/disarm APIs; enforcement and endpoint-policy comparison is not available from the baseline run. Candidate enforcement evidence stands alone in the host sections.
- Note: Both runs use the same topology (isolated client -> gateway -> server/origin namespaces), observation point (gateway client-facing veth), and policy profile; real lab evidence, not Internet-wide accuracy.
- Note: Comparison is restricted to scenario names present in both runs (common=33, baseline-only=0, candidate-only=20). Candidate-only expanded scenarios are reported separately in candidate_only_scenarios/candidate_only_families.
- Note: Reported counts are sum totals across both hosts; percentages are not normalized across differing scenario sets.

## Remaining failures / shortfalls

- Synthetic fixture suite and Rust/Web tests are reported separately in `docs/AXION_2_PROGRESS.md`.
- Host `vps` full-extension targets met: {"baseline_dns": 750, "baseline_http": 1500, "baseline_https": 750, "http_connect": 100, "http_proxy": 100, "https_proxy": 100, "socks4": 100, "socks5": 100, "vless_plaintext": 100, "vless_reality": 100} (bounded two-VPS matrix; reaching requested counts is not exhaustive or Internet-wide coverage).
- Host `oracle` full-extension targets met: {"baseline_dns": 750, "baseline_http": 1500, "baseline_https": 750, "http_connect": 100, "http_proxy": 100, "https_proxy": 100, "socks4": 100, "socks5": 100, "vless_plaintext": 100, "vless_reality": 100} (bounded two-VPS matrix; reaching requested counts is not exhaustive or Internet-wide coverage).
- Flagged regressions/misses: 0
- P1/P2 families listed in `lab/scenarios.json` with status blocked/unsupported are explicit gaps, not passes.
