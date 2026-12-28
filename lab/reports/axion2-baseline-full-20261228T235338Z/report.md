# Axion 2.0 two-VPS lab report

- Run ID: `axion2-baseline-full-20261228T235338Z`  Suite: `full`  Candidate sha256: `1082fe29684250118c18499c2700ded875bfd723de52ef4e7694773ee1d4525e`
- Scenario manifest: `lab/scenarios.json`; sanitized case records: `cases.jsonl`
- Cross-host private peer link: **blocked** (isolated on-host namespaces used on both VPSs; see summary.json for reason and next step)

## Host `vps` (octopus-holiday)

- Status: **completed**  Axion: axion 1.2.0 (`1082fe29684250118c18499c2700ded875bfd723de52ef4e7694773ee1d4525e`)
- Tools: caddy=v2.11.9 h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE=, gost=gost 3.3.3 (go1.27.3 linux/amd64), sing-box=Error: unknown flag: --version, xray=Xray 26.3.27 (Xray, Penetrates Everything.) d2758a0 (go1.26.1 linux/amd64)
- Cases: 3724
- Cleanup ok: True  namespaces remaining: []  routes unchanged: True  host nft unchanged: True
- Full-extension counts: {"baseline_dns": 750, "baseline_http": 1500, "baseline_https": 750, "http_connect": 100, "http_proxy": 100, "https_proxy": 100, "socks4": 100, "socks5": 100, "vless_plaintext": 100, "vless_reality": 100} (targets: {"benign": 3000, "p0_per_family": 100}; targets_met=True; note: Requested full-extension target counts met on this host (bounded matrix; not exhaustive or Internet-wide coverage).)

### Passive protocol evaluation

| Family | Sessions | Expected finding present | Client success | Origin success | Auto-blocked expected | Unintended block |
|---|---:|---:|---:|---:|---:|---:|
| baseline_dns | 751 | 750 | 751 | 751 | 0 | 0 |
| baseline_http | 1501 | 1501 | 1501 | 1501 | 0 | 0 |
| baseline_https | 750 | 750 | 750 | 750 | 0 | 0 |
| baseline_tls | 2 | 2 | 2 | 2 | 0 | 0 |
| baseline_tls_control | 3 | 3 | 3 | 3 | 0 | 0 |
| http_connect | 101 | 100 | 101 | 101 | 100 | 0 |
| http_proxy | 103 | 1 | 102 | 102 | 0 | 0 |
| http_proxy_control | 1 | 0 | 1 | 1 | 0 | 0 |
| https_proxy | 102 | 102 | 102 | 102 | 0 | 0 |
| socks4 | 102 | 102 | 102 | 102 | 100 | 0 |
| socks5 | 104 | 104 | 104 | 103 | 100 | 0 |
| vless_plaintext | 101 | 101 | 101 | 101 | 100 | 0 |
| vless_reality | 100 | 100 | 100 | 100 | 0 | 0 |
| vless_reality_vision | 3 | 0 | 3 | 3 | 0 | 0 |

Binary default-block confusion matrix (direct observable proxies vs controls): TP=405 FP=0 TN=3314 FN=2 precision=1.0 recall=0.995085995085995

### VLESS + REALITY + XTLS Vision — passive

- Sessions: 3, verified transfers: 3, VLESS identified passively: 0, abstained: 3
- Passive observation reports outer TLS metadata and abstains on the encrypted VLESS/REALITY/Vision inner protocol; no credit is claimed for protocol identification.

### Known dedicated endpoint policy (separate; no protocol-detection credit)

- Not supported by baseline binary: baseline 1.2.0 predates Axion 2.0 /api/v1/readiness, endpoint-policy and enforcement arm/disarm APIs; passive family scoring runs the same scenarios, while enforcement/endpoint-policy evidence is reported only in the candidate run

### Enforcement (isolated gateway namespace)

- Not supported by baseline binary: baseline 1.2.0 predates Axion 2.0 /api/v1/readiness, endpoint-policy and enforcement arm/disarm APIs; passive family scoring runs the same scenarios, while enforcement/endpoint-policy evidence is reported only in the candidate run

### Trusted endpoint context (assisted, separate)

- bounded time-window correlation of authorized client-side event metadata (client IP, endpoint, time) with observed flow metadata; no payload decryption; classifier does not receive labels
  - c3b541ca6a74: correlated
  - fc5e64109d33: correlated
  - de46d543d2b3: correlated
  - synthetic-no-flow-control: missing_data

## Host `oracle` (instance-20261227-1948)

- Status: **completed**  Axion: axion 1.2.0 (`1082fe29684250118c18499c2700ded875bfd723de52ef4e7694773ee1d4525e`)
- Tools: caddy=v2.11.9 h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE=, gost=gost 3.3.3 (go1.27.3 linux/amd64), sing-box=Error: unknown flag: --version, xray=Xray 26.3.27 (Xray, Penetrates Everything.) d2758a0 (go1.26.1 linux/amd64)
- Cases: 3724
- Cleanup ok: True  namespaces remaining: []  routes unchanged: True  host nft unchanged: True
- Full-extension counts: {"baseline_dns": 750, "baseline_http": 1500, "baseline_https": 750, "http_connect": 100, "http_proxy": 100, "https_proxy": 100, "socks4": 100, "socks5": 100, "vless_plaintext": 100, "vless_reality": 100} (targets: {"benign": 3000, "p0_per_family": 100}; targets_met=True; note: Requested full-extension target counts met on this host (bounded matrix; not exhaustive or Internet-wide coverage).)

### Passive protocol evaluation

| Family | Sessions | Expected finding present | Client success | Origin success | Auto-blocked expected | Unintended block |
|---|---:|---:|---:|---:|---:|---:|
| baseline_dns | 751 | 751 | 751 | 751 | 0 | 0 |
| baseline_http | 1501 | 1499 | 1501 | 1501 | 0 | 0 |
| baseline_https | 750 | 744 | 750 | 750 | 0 | 0 |
| baseline_tls | 2 | 2 | 2 | 2 | 0 | 0 |
| baseline_tls_control | 3 | 3 | 3 | 3 | 0 | 0 |
| http_connect | 101 | 101 | 101 | 101 | 100 | 0 |
| http_proxy | 103 | 1 | 102 | 102 | 0 | 0 |
| http_proxy_control | 1 | 0 | 1 | 1 | 0 | 0 |
| https_proxy | 102 | 102 | 102 | 102 | 0 | 0 |
| socks4 | 102 | 102 | 102 | 102 | 100 | 0 |
| socks5 | 104 | 104 | 104 | 103 | 100 | 0 |
| vless_plaintext | 101 | 101 | 101 | 101 | 100 | 0 |
| vless_reality | 100 | 100 | 100 | 100 | 0 | 0 |
| vless_reality_vision | 3 | 0 | 3 | 3 | 0 | 0 |

Binary default-block confusion matrix (direct observable proxies vs controls): TP=406 FP=0 TN=3314 FN=1 precision=1.0 recall=0.9975429975429976

### VLESS + REALITY + XTLS Vision — passive

- Sessions: 3, verified transfers: 3, VLESS identified passively: 0, abstained: 3
- Passive observation reports outer TLS metadata and abstains on the encrypted VLESS/REALITY/Vision inner protocol; no credit is claimed for protocol identification.

### Known dedicated endpoint policy (separate; no protocol-detection credit)

- Not supported by baseline binary: baseline 1.2.0 predates Axion 2.0 /api/v1/readiness, endpoint-policy and enforcement arm/disarm APIs; passive family scoring runs the same scenarios, while enforcement/endpoint-policy evidence is reported only in the candidate run

### Enforcement (isolated gateway namespace)

- Not supported by baseline binary: baseline 1.2.0 predates Axion 2.0 /api/v1/readiness, endpoint-policy and enforcement arm/disarm APIs; passive family scoring runs the same scenarios, while enforcement/endpoint-policy evidence is reported only in the candidate run

### Trusted endpoint context (assisted, separate)

- bounded time-window correlation of authorized client-side event metadata (client IP, endpoint, time) with observed flow metadata; no payload decryption; classifier does not receive labels
  - 151495d57a23: correlated
  - 40a8ae6fd370: correlated
  - 26416f5c3c77: correlated
  - synthetic-no-flow-control: missing_data

## Remaining failures / shortfalls

- Synthetic fixture suite and Rust/Web tests are reported separately in `docs/AXION_2_PROGRESS.md`.
- Host `vps` full-extension targets met: {"baseline_dns": 750, "baseline_http": 1500, "baseline_https": 750, "http_connect": 100, "http_proxy": 100, "https_proxy": 100, "socks4": 100, "socks5": 100, "vless_plaintext": 100, "vless_reality": 100} (bounded two-VPS matrix; reaching requested counts is not exhaustive or Internet-wide coverage).
- Host `oracle` full-extension targets met: {"baseline_dns": 750, "baseline_http": 1500, "baseline_https": 750, "http_connect": 100, "http_proxy": 100, "https_proxy": 100, "socks4": 100, "socks5": 100, "vless_plaintext": 100, "vless_reality": 100} (bounded two-VPS matrix; reaching requested counts is not exhaustive or Internet-wide coverage).
- Flagged regressions/misses: 216
  - expected_finding_missing: scenario `baseline_dns` family `baseline_dns` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `baseline_dns` in lab/vps_lab.py
  - expected_finding_missing: scenario `benign_origin_absolute_form` family `http_proxy_control` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `benign_origin_absolute_form` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_forward_absolute_get` family `http_proxy` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_forward_absolute_get` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_forward_absolute_post` family `http_proxy` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_forward_absolute_post` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_connect_https_origin` family `http_connect` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_connect_https_origin` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_proxy_batch` family `http_proxy` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_proxy_batch` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_proxy_batch` family `http_proxy` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_proxy_batch` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_proxy_batch` family `http_proxy` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_proxy_batch` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_proxy_batch` family `http_proxy` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_proxy_batch` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_proxy_batch` family `http_proxy` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_proxy_batch` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_proxy_batch` family `http_proxy` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_proxy_batch` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_proxy_batch` family `http_proxy` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_proxy_batch` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_proxy_batch` family `http_proxy` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_proxy_batch` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_proxy_batch` family `http_proxy` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_proxy_batch` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_proxy_batch` family `http_proxy` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_proxy_batch` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_proxy_batch` family `http_proxy` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_proxy_batch` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_proxy_batch` family `http_proxy` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_proxy_batch` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_proxy_batch` family `http_proxy` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_proxy_batch` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_proxy_batch` family `http_proxy` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_proxy_batch` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_proxy_batch` family `http_proxy` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_proxy_batch` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_proxy_batch` family `http_proxy` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_proxy_batch` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_proxy_batch` family `http_proxy` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_proxy_batch` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_proxy_batch` family `http_proxy` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_proxy_batch` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_proxy_batch` family `http_proxy` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_proxy_batch` in lab/vps_lab.py
  - expected_finding_missing: scenario `http_proxy_batch` family `http_proxy` — re-run `python lab/run.py --suite smoke --hosts vps,oracle --action all` and inspect scenario `http_proxy_batch` in lab/vps_lab.py
- P1/P2 families listed in `lab/scenarios.json` with status blocked/unsupported are explicit gaps, not passes.
- Baseline comparison not provided for this report; pass `--baseline-run-id <run>` on compare.
