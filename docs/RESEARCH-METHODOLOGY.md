# Research methodology

The central question is: **How trustworthy are network security decisions when
an inspection engine has incomplete visibility into encrypted traffic?**
Distinguish what a server and browser independently establish from what Axion
actually observes. An origin access record verifies that it received a request;
its TLS stack can establish its negotiated version and ALPN. These records are
not classification labels from Axion and do not establish what Axion saw.
Traffic inside TLS or QUIC is not identified solely because its outer transport
was identified. Likewise a protocol finding, a label-only rule decision, and a
traffic-blocking outcome are different outcomes. This detection-only build never
enforces or alters traffic.

## Evaluation design

1. Specify expected observable outer protocol, controlled workload and expected
   policy disposition before each run. Capture provenance and environment.
2. Obtain independent endpoint or server-side evidence of the actual negotiated
   protocol and outcome. Bind that evidence to a real capture and its Axion
   flow with explicit connection identifiers and timestamps. Record capture
   completeness and failures. Never use Axion's own prediction as ground truth.
3. Keep protocol identification, policy decisions and coverage in distinct
   analyses. Exclude unlabelled or unmatched records from accuracy denominators
   and disclose exclusions. An insufficient-evidence abstention is distinct from
   an incorrect protocol prediction.
4. Separate development and held-out cohorts by run and, where useful, browser
   version and workload. Replayed captures are repeated observations, not new
   independent examples. Browser sessions, multiplexed connections and HTTP
   requests are distinct; flows sharing a browser, run or workload may be
   correlated. Disclose clustering and avoid confidence intervals that assume
   independent samples when this assumption is unsupported.
5. Report numerator and denominator alongside each metric. For a binary target,
   precision = TP/(TP+FP), recall = TP/(TP+FN), F1 = 2TP/(2TP+FP+FN),
   false-positive rate = FP/(FP+TN), and coverage = classified/eligible.
   Undefined denominators are unavailable. Use an appropriate interval such as
   Wilson for proportions under an independent-binomial model and report its
   assumptions. Zero observed false positives in finite data is not proof of a
   zero underlying false-positive rate.

## Archived browser workload results

The controlled browser workload runner and its lab artifacts were removed from
this detection-only tree. The research record and sanitized aggregate remain
under `docs/research/`. The archived workload used Chromium with Python and
Playwright on WSL2; browser sessions are workload counts, not independent flow
samples or detection results.

A later isolated WSL run `browser-correlation-small-verified-wsl-20261230`
scheduled 100 sessions: 90 completed, 10 unsupported (HTTP/3 and normal-background
scenarios). It recorded 108 origin-connection observations and matched 103 to
Axion offline replay flows; fifteen passed strict capture criteria and all
fifteen contained the expected observable outer protocol (ten HTTP/1.1, five
TLS). Ninety-three observations were excluded as partial or unavailable. The
[sanitized aggregate](research/browser-heldout-small-sanitized.json) records the
counts, binary digest and warnings.

These are selectively observed controlled samples, not estimates of
Internet-wide accuracy. HTTP/2, audio/video and browser-cache outcomes were
verified independently at the controlled origin or browser; encrypted HTTP/2
payload identification was not credited to Axion. The archived replay
configuration explicitly removed the normal loopback CIDR bypass only for that
test and does not describe default live loopback monitoring. Policy preview
results are label-only/simulated, not actual traffic enforcement.

Capture timestamps in the archived run were sampled on userspace AF_PACKET
receipt and include scheduling and queueing; they are not parser-only or precise
wire latency. Resource measurement around the launcher was 98.30 seconds wall
time and 100,020 KiB maximum child RSS; that is not total browser-process-tree
memory. No live enforcement experiment was performed. Archived synthetic
fixtures are regression tests, not Internet-wide measurements. See
[AUSCERT2027.md](research/AUSCERT2027.md) for the research notes.
