# Axion 2.0 two-VPS lab report

- Run ID: `20261228T113811Z-6751b4`  Suite: `smoke`  Candidate sha256: `82a584f2db74780a2f9b2628bd88954c490114f94ac0370656cfecda2b97aaa3`
- Scenario manifest: `lab/scenarios.json`; sanitized case records: `cases.jsonl`
- Cross-host private peer link: **blocked** (isolated on-host namespaces used on both VPSs; see summary.json for reason and next step)

## Host `oracle` (instance-20261227-1948)

- Status: **failed**  error: IndexError: list index out of range

## Remaining failures / shortfalls

- Synthetic fixture suite and Rust/Web tests are reported separately in `docs/AXION_2_PROGRESS.md`.
- Full suite default targets (100 P0/family, 3,000 benign) were not reached; bounded batch counts are in `summary.json` (`full_extension`). Treat as shortfall, not full coverage.
- P1/P2 families listed in `lab/scenarios.json` with status blocked/unsupported are explicit gaps, not passes.
