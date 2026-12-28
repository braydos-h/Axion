# Axion 2.0 two-VPS lab report

- Run ID: `20261228T113716Z-36c2b2`  Suite: `smoke`  Candidate sha256: `None`
- Scenario manifest: `lab/scenarios.json`; sanitized case records: `cases.jsonl`
- Cross-host private peer link: **blocked** (isolated on-host namespaces used on both VPSs; see summary.json for reason and next step)

## Host `oracle` (?)

- Status: **missing**  error: None

## Remaining failures / shortfalls

- Synthetic fixture suite and Rust/Web tests are reported separately in `docs/AXION_2_PROGRESS.md`.
- Full suite default targets (100 P0/family, 3,000 benign) were not reached; bounded batch counts are in `summary.json` (`full_extension`). Treat as shortfall, not full coverage.
- P1/P2 families listed in `lab/scenarios.json` with status blocked/unsupported are explicit gaps, not passes.
