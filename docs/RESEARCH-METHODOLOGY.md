# Research methodology

The central question is: **How trustworthy are network security decisions when
an inspection engine has incomplete visibility into encrypted traffic?**
Distinguish what a server and browser independently establish from what Axion
actually observes. An origin access record verifies that it received a request;
its TLS stack can establish its negotiated version and ALPN. These records are
not classification labels from Axion and do not establish what Axion saw.
Traffic inside TLS or QUIC is not identified solely because its outer transport
was identified. Likewise a policy decision, a protocol finding, and an actual
enforced drop are different outcomes. Simulation is not enforcement.

## Evaluation design

1. Specify expected observable outer protocol, controlled workload and expected
   policy disposition before each run. Capture provenance and environment.
2. Obtain independent endpoint or server-side evidence of the actual negotiated
   protocol and outcome. Bind that evidence to a real capture and its Axion
   flow with explicit connection identifiers and timestamps. Record capture
   completeness and failures. Never use Axion's own prediction as ground truth.
3. Keep protocol identification, policy decisions, enforcement, and coverage in
   distinct analyses. A successful endpoint-policy denial gives no protocol
   identification credit. Exclude unlabelled or unmatched records from accuracy
   denominators and disclose the exclusions. An insufficient-evidence
   abstention is distinct from an incorrect protocol prediction.
4. Separate development and held-out cohorts by run and, where useful, browser
   version and workload. Replayed captures are repeated observations, not new
   independent examples. Browser sessions, multiplexed connections and HTTP
   requests are distinct; flows sharing a browser, run or workload may be
   correlated. Disclose clustering and avoid confidence intervals that assume
   independent samples when this assumption is unsupported.
5. Report numerator and denominator alongside each metric. For a binary target,
   precision = TP/(TP+FP), recall = TP/(TP+FN), F1 = 2TP/(2TP+FP+FN),
   false-positive rate = FP/(FP+TN), and coverage = classified/eligible.
   Undefined denominators are unavailable. Use an appropriate interval such
   as Wilson for proportions under an independent-binomial model and report
   its assumptions. Zero observed false positives in finite data is not proof
   of a zero underlying false-positive rate.

## Executed browser workload

The controlled WSL smoke run documented in [BROWSER-LAB.md](BROWSER-LAB.md)
used Chromium 134.0.6998.35 with Python 3.14.4, Playwright 1.51.0 and Linux
6.18.58.1 on WSL2. The managed Chromium build used Playwright's Ubuntu 24.04
fallback on an Ubuntu 26.04 environment; that combination is not officially
supported by the pinned Playwright release. Run ID
`auscert-browser-smoke-wsl-bounded-20261230`, seed 2027, development cohort:
20 scheduled sessions, 15 completed, 5 unsupported. These are browser workload
counts, not 20 independent flow samples and not detection results. The report
is under `lab/reports/auscert-browser-smoke-wsl-bounded-20261230/`.

No traffic capture, Axion flow matching, enforcement experiment, resource
measurement or VPS validation was performed by this browser run. Consequently
no protocol accuracy, policy accuracy, enforcement accuracy, detection latency,
false-positive rate or confidence interval can be computed from it. The
existing two-VPS laboratory reports are separate experiments with their own
scope; see [lab coverage](../lab/coverage.md). Do not combine those results
with browser counts as though they were the same sample. Controlled laboratory
results do not support Internet-wide accuracy claims.

## Isolated correlation update

The newer optional loopback capture uses a separate Linux user and network
namespace, bounded per-session captures and server-confirmed tuple matching.
A temporary Axion replay configuration removes the normal loopback CIDR bypass;
this does not describe default live monitoring. The report separately records
actual enforcement as not measured and offline decisions as simulated. A
captured session is not automatically complete: it must meet the strict TCP
handshake, close, no-loss and unique-tuple conditions in [Browser Lab](BROWSER-LAB.md).
The small controlled run is a development smoke test, not a held-out or
Internet-wide accuracy estimate.

## Held-out correlated browser run

The subsequent isolated WSL run `browser-correlation-small-verified-wsl-20261230` scheduled 100 sessions, with 90 completed and ten unsupported. It matched 103 of 108 origin-connection observations to Axion offline flows; fifteen had a complete capture and independently verified outer protocol, and all fifteen contained the expected protocol. The remaining 93 observations were excluded. This is a selectively observed controlled sample, not an estimate of Internet-wide accuracy. HTTP/2, audio/video and browser-cache outcomes were verified at the controlled origin or browser independently; encrypted HTTP/2 payload identification was not credited to Axion. The offline replay config explicitly removes the default loopback CIDR bypass and policy results are simulated.

The source worktree status is unknown. Capture times were sampled on userspace AF_PACKET receipt and include scheduling and queueing; they are not parser-only or precise wire latency. A [sanitized aggregate](research/browser-heldout-small-sanitized.json) records the counts and binary digest. The local report's provenance correction explains the unavailable status field and identifies the originally measured runner digest. Resource measurement around the launcher was 98.30 seconds wall time and 100,020 KiB maximum child RSS; that is not total browser-process-tree memory.
