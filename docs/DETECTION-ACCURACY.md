# Detection Accuracy

The **Detection Accuracy** view accepts a browser-lab `browser-summary.json`
or a historic Axion laboratory summary. Import and analysis occur locally in
operator browser memory. Files over 64 MiB, malformed browser reports, duplicate
session IDs, inconsistent totals and invalid confidence values are rejected.
JSON and CSV exports contain only aggregate counters: no session records,
identifiers, addresses or free-form imported strings. Existing Detection quality
continues to support legacy summaries that do not identify the semantics of
individual matrices.

A browser launch is a session, not an independent connection or flow. The
browser report currently has no independently correlated Axion capture, so
protocol accuracy, coverage, policy and enforcement cannot be calculated from
it. The page labels these outcomes unavailable. Session reuse and HTTP/2
multiplexing create correlation even where future flow-level labels are added.
The historic two-VPS `binary_default_block` matrix describes policy decisions;
it does not establish protocol identification or actual enforcement. A missing
host matrix is not replaced with zero counts.

For complete labelled binary decision matrices, the page reports:

- precision = TP / (TP + FP);
- recall = TP / (TP + FN);
- F1 = 2 TP / (2 TP + FP + FN);
- false-positive rate = FP / (FP + TN).

A zero denominator is unavailable. It shows the numerator and denominator and a
95% Wilson score interval for the false-positive rate. With p = FP/n,
z = 1.95996398454 and n = FP + TN, its center is
`(p + z²/(2n))/(1 + z²/n)` and its half-width is
`z sqrt(p(1-p)/n + z²/(4n²))/(1+z²/n)`. The interval assumes independent trials;
shared runs and workloads may violate that assumption. Zero observed false
positives do not establish a zero underlying false-positive rate.

The current view does not implement an exhaustive multiclass confusion matrix, per-protocol false-positive rates, historical comparison, or accuracy reports for actual enforced outcomes. These require exhaustive independent layer-specific labels and real enforcement observations. No conclusions about Internet-wide accuracy follow from
controlled lab traffic. Classification confidence is not a calibrated
probability.

The following console capture shows the controlled browser smoke report imported
locally at 1366 × 768. It is an interface example, not a protocol accuracy
measurement.

![Detection Accuracy showing the controlled browser smoke summary](assets/detection-accuracy-v25-1366x768.png)

## Console screenshot

![Detection Accuracy at 1366 × 768](assets/detection-accuracy-v25-1366x768.png)

The screenshot uses an actual controlled browser smoke report, not production traffic. A [1920 × 1080 view](assets/detection-accuracy-v25-1920x1080.png) is also available.

## Correlated flow evaluation

For new browser-lab reports, each session may carry zero or more separately identified flow observations. The importer validates bounded report size, protocol IDs, confidence ranges and record types. It deduplicates transitively by capture SHA-256 plus Axion flow ID and by the origin connection group, and excludes conflicting duplicates, failed sessions, incomplete captures, unmatched tuples and unavailable independent labels. Filtering is available by browser, scenario, expected protocol, evidence strength, decision and score. The displayed numerator is the number of eligible flows whose finding set contains the independently verified expected observable protocol; its denominator is the number of eligible flows. Additional findings are not automatically errors because independent labels do not exhaustively describe every protocol layer. “Other findings only” is reported separately from no finding. The score histogram excludes missing scores; latency percentiles use the nearest-rank convention and exclude missing timestamps.

The policy matrix for these browser reports is **offline simulated policy preview**, not an actual policy or kernel-enforcement result. Replay explicitly overrides Axion's normal 127/8 bypass in a temporary offline-only configuration so the test can analyze loopback traffic; do not generalize those decisions to production loopback behavior. The expected policy is a laboratory expectation, not a protocol label. A detected endpoint policy can contribute to a preview result but never earns protocol-identification credit. The aggregate JSON/CSV exports contain counts only and identify the simulated preview separately.

Expected-protocol recognition does not establish multiclass accuracy, precision or a protocol false-positive rate: the report does not contain independently verified negative labels for every possible finding. Wilson intervals assume independent flow trials; simultaneous captures, reused connections, shared runs and workloads can remain correlated even after duplicate identification. Historical reports with no flow data remain valid and do not become new measurements.
