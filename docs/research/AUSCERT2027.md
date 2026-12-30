# AUSCERT2027 research work in progress

## Research question

How trustworthy are network security decisions when an inspection engine has incomplete visibility into encrypted traffic? Supporting questions are which outer layers are observed, what the findings prove, when the engine abstains, and whether a disposition was actually enforced. This small controlled study provides only preliminary outer-protocol observations and does not answer these questions generally.

## Method and data provenance

The browser runner drives Playwright against temporary loopback HTTP/TLS origins. The origin independently records request results, HTTP version, TLS version and server-side socket identity; sessions, connections and requests are distinct. See [browser methodology](../RESEARCH-METHODOLOGY.md) and [browser lab](../BROWSER-LAB.md). A session or replay is not an independent flow. Cohorts are assigned at run level; workload overlap across runs is still possible.

The development smoke report is [auscert-browser-smoke-wsl-bounded-20261230](../../lab/reports/auscert-browser-smoke-wsl-bounded-20261230/browser-report.md), on WSL2 Linux 6.18.58.1, Python 3.14.4, Playwright 1.51.0 using an experimental Ubuntu 24.04 Chromium fallback on Ubuntu 26.04. The report records the source commit; it did not run an Axion binary and therefore has no measured binary version. Hardware model, CPU utilization and peak memory were not measured for that browser run. A separate single offline command, `/usr/bin/time -f "elapsed_seconds=%e max_rss_kib=%M cpu_percent=%P" target/release/axion inspect --pcap tests/fixtures/benign_tls.pcap --json`, reported 0.06 s elapsed and 8,088 KiB maximum RSS on this WSL host. This tiny fixture and one run are not a throughput benchmark or a measurement of feature overhead.

## Measured results and limitations

The controlled development report [browser-correlation-h2-final-wsl-20261230](../../lab/reports/browser-correlation-h2-final-wsl-20261230/browser-report.md) scheduled 20 Chromium sessions: 16 completed and four were unsupported. The origin independently recorded HTTP/2 over TLS 1.3 with ALPN `h2`; the matching HTTP/2 capture was partial and was not eligible for classification scoring. Twenty-two server-confirmed connections were matched to Axion replay flows. Only two met the conservative capture-completeness criteria; both contained the independently expected outer protocol, one HTTP/1.1 and one TLS. Twenty flow observations were excluded as partial. These two observations do not support a general accuracy or false-positive claim, and protocol labels are multilabel outer-protocol observations rather than exhaustive inner-application labels.

The WSL test used an isolated user and network namespace and a temporary offline replay configuration that clears Axion's default loopback CIDR bypass. It does not show what an unmodified Axion instance monitors on loopback. The report records the executable digest, dirty worktree status and source commit; the binary identified itself as Axion 2.4.0. Server and browser ran on one machine. Both configured VPS SSH aliases accepted noninteractive connections, but no cross-host browser validation has been performed. HTTP/3, media, browser caching and normal background activity remained unsupported in this run.

No live policy or actual enforcement measurement was made. Offline replay policy outcomes are simulated, not enforced; endpoint-policy decisions are not protocol identification. No false-positive rate can be estimated from these two positive outer-protocol observations. Live visibility is an operational snapshot without independently verified ground truth and cannot establish accuracy. Existing synthetic fixtures are regression tests, not Internet-wide measurements.

## Statistical and validity considerations

An independent labelled flow denominator is required before accuracy or confidence intervals can be estimated. Shared sessions, connection reuse, repeated workloads and multiplexed requests introduce correlation; confidence intervals that assume independent trials can be overly narrow. A held-out run must be separated by suitable run, workload or browser-version groups. This controlled origin cannot establish performance across the Internet. Only two complete labelled flows were observed; the held-out evaluation and broader browser/protocol coverage remain outstanding.

## Reproduction and offline demonstration

Follow [Browser Lab](../BROWSER-LAB.md) for dependencies and smoke, standard and extended commands. To inspect the delivered offline subset, run `cargo build --release --locked`, start the console, choose PCAP Lab, analyze a synthetic capture and open Packet Explorer. It shows the first bounded capture-order metadata snapshots, with simulated policy outcomes. Import the smoke `browser-summary.json` in Detection Accuracy to see the workload composition and unavailable accuracy measures; open Visibility to inspect retained flow evidence. Details and omissions are documented in [Packet Explorer](../PACKET-EXPLORER.md), [Detection Accuracy](../DETECTION-ACCURACY.md), and [Visibility](../VISIBILITY.md). This is not yet the complete requested conference demonstration.
