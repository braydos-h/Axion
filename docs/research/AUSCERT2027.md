# AUSCERT2027 research notes

## Research question

How trustworthy are network security decisions when an inspection engine has
incomplete visibility into encrypted traffic? Supporting questions are which
outer layers are observed, what the findings prove, when the engine abstains and
what a label-only disposition means. This small controlled study provides only
preliminary outer-protocol observations and does not answer these questions
generally.

## Method and data provenance

The archived browser runner drove Playwright against temporary loopback HTTP/TLS
origins. The origin independently recorded request results, HTTP version, TLS
version and server-side socket identity; sessions, connections and requests are
distinct. A session or replay is not an independent flow. Cohorts were assigned
at run level; workload overlap across runs is still possible. See
[research methodology](../RESEARCH-METHODOLOGY.md).

The browser workload harness, its lab reports and per-session artifacts are not
shipped in this detection-only tree. The sanitized aggregate retained at
[browser-heldout-small-sanitized.json](browser-heldout-small-sanitized.json)
records the held-out run counts, binary digest and warnings.

## Measured results and limitations

An earlier controlled development run scheduled 20 Chromium sessions (16
completed, four unsupported). The matching HTTP/2 capture was partial and not
eligible for classification scoring; only a small subset met strict
capture-completeness criteria and those observations do not support a general
accuracy or false-positive claim.

The held-out isolated WSL run `browser-correlation-small-verified-wsl-20261230`
used seed 2028, Chromium 134.0.6998.35 and Axion 2.4.3. Of 100 scheduled
sessions, 90 completed and ten were unsupported (five HTTP/3 and five
normal-background scenarios). The run recorded 108 origin-connection
observations; 103 matched Axion offline replay flows. Fifteen observations passed
strict capture criteria, and all 15 contained the expected observable outer
protocol: ten HTTP/1.1 and five TLS. Ninety-three were excluded as partial or
unavailable. Sessions, requests and flows are not interchangeable; multiple
flows in one workload can be correlated. These positive observations do not
establish precision, Internet-wide accuracy, a calibrated score or a
false-positive rate.

Each of the five scored TLS flows also carried Axion's `reality-suspected` label
in the report. It is a weak heuristic, not proof of REALITY inside the
controlled TLS origin and not a traffic action. This is a useful benign-control
observation, but five correlated TLS flows are insufficient to estimate a
general false-positive rate or establish the meaning of every possible rule that
might match that label. Offline policy previews were label-only; actual traffic
enforcement was not measured (this detection-only build has no enforcement).

The archived run cleared the default loopback CIDR bypass only in its temporary
offline replay configuration and does not describe default live loopback
monitoring. Capture arrival timing used userspace receive timestamps and includes
scheduling and queueing; classification latency is not parser execution time or
precise wire latency. The launcher measured 98.30 seconds elapsed and maximum
child RSS of 100,020 KiB; this is not total browser process-tree memory, an
overhead comparison or a throughput benchmark.

## Statistical and validity considerations

An independent labelled flow denominator is required before accuracy or
confidence intervals can be estimated. Shared sessions, connection reuse,
repeated workloads and multiplexed requests introduce correlation; confidence
intervals that assume independent trials can be overly narrow. A held-out run
must be separated by suitable run, workload or browser-version groups. This
controlled origin cannot establish performance across the Internet. Only 15
complete held-out flow observations were available; broader browser, host and
protocol coverage remain outstanding.

## Offline inspection

To inspect the delivered offline subset, run `cargo build --release --locked`,
start the console, choose PCAP Lab, analyze a synthetic capture and open Packet
Explorer. It shows the first bounded capture-order metadata snapshots with
label-only policy outcomes. Import a supported evaluation summary (for example
the retained sanitized aggregate) in Detection Accuracy to review eligible
observations and exclusions, and open Visibility to inspect retained flow
evidence. Details and omissions are documented in
[Packet Explorer](../PACKET-EXPLORER.md),
[Detection Accuracy](../DETECTION-ACCURACY.md) and
[Visibility](../VISIBILITY.md).
