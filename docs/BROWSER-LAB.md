# Controlled browser laboratory

`lab/browser_lab.py` runs local Playwright workloads against ephemeral,
loopback-only HTTP and TLS origins. The server records its own HTTP version,
TLS version, ALPN, request status and peer socket. Browser sessions, server
connections and HTTP requests are distinct entities: HTTP keep-alive can reuse
a socket, and neither a browser launch nor a request is an independent flow.
Random session IDs and generated content are used; request headers, bodies,
credentials and packet payloads are not written to reports. The TLS key and
self-signed certificate are temporary. Browser certificate verification is
relaxed only for these local controlled sessions. No remote host is modified.

## Scope and limitations

Capture is optional. With `--capture`, each session uses a bounded AF_PACKET
socket on `lo`, discards duplicate inbound loopback copies, writes a temporary
8 MiB maximum PCAP, and replays it through the specified real Axion binary.
The capture is deleted after replay. Matching requires an origin-confirmed peer
and listening-port tuple and exactly one Axion flow. Complete scoring also
requires a captured SYN/SYN-ACK, both FINs, no RST, one initial SYN, a
successful browser and origin outcome, and no kernel drops, fragments, capture
limit or snap-length truncation. Reasons and capture counters are recorded;
ambiguous, incomplete and repeated tuple observations are excluded. This
conservative rule can exclude successful browser sessions. Correlation does
not turn requests or a browser launch into independent flows.

**Offline-only configuration override:** Axion normally bypasses 127.0.0.0/8.
Replay explicitly uses a temporary configuration with
`firewall.bypass_cidrs = []` to analyze this laboratory loopback capture. No
live configuration, listener, firewall or routing is changed. Results do not
show what the default live configuration would monitor. Offline decisions are
simulated, and actual enforcement is never measured. The report records the
binary digest, source commit (which may be dirty), runner/module digests and
configuration override; it cannot prove that the binary corresponds to the
source commit. Scoring tests expected outer TLS versus observed outer TLS;
HTTP/2 negotiated inside TLS is not credited as a visible application finding.
Repeated captures of one connection are not new independent samples.

The local origins support HTTP/1.1, HTTP/2 with independently verified `h2` ALPN and stream IDs, TLS 1.2 and TLS 1.3. HTTP/3,
media, cache and normal background activity are excluded with a
specific reason. In particular request routing isolates browser requests to
loopback and disables Playwright's HTTP cache. Other workloads include normal
navigation, WebSocket echo, SSE, a large browser download, upload, tabs, persistent requests,
generated images, JSON, compression and redirects. Chromium background
networking is disabled; no assertion is made about normal background behavior.
Firefox, WebKit and installed Edge are attempted when selected; absent browser
executables or dependencies produce excluded records, not successes.

Run the following in WSL with Python virtual environment support, OpenSSL and
the relevant Playwright system dependencies installed:

```bash
python3 -m venv .venv-browser
source .venv-browser/bin/activate
pip install -r lab/requirements-browser.txt
python -m playwright install chromium firefox webkit
# Optional capture in a new unprivileged namespace: only its loopback is changed.
unshare --user --map-root-user --net -- sh -c 'ip link set lo up && python lab/browser_lab.py --cohort development --size smoke --browsers chromium --concurrency 1 --capture'
python lab/browser_lab.py --cohort held_out --size standard --seed 2027
python lab/browser_lab.py --cohort held_out --size extended --seed 2028 --concurrency 2
```

The size profiles schedule 20, 100, 1,000 and 10,000 sessions, including
unsupported cases. `--concurrency` is limited to 1–8, `--timeout` to 1–300
seconds. Schedules are deterministic for seed, size and browser order, while
session IDs are unique. Cohort is assigned to the **whole run**; select
separate runs and vary workload or browser versions before interpreting an
independent held-out evaluation. The runner does not prevent an investigator
from repeating the same workload across cohorts. It does not claim such repeats
are independent. For a stopped run, repeat the original options with
`--run-id ID --resume`; committed JSONL sessions are not replayed, and changed
seed, size, browsers, cohort, source commit or runner digest is rejected. Checkpoint summaries
are updated periodically. A crash may leave the last JSONL line incomplete and
require manual repair; retain the damaged original for provenance.

Reports are written under `lab/reports/<run-id>/`: `manifest.json` contains the
schedule parameters and commit, `environment.json` the environment,
`browser-sessions.jsonl` each session and server-confirmed requests,
`browser-summary.json` the same records and aggregate status counts,
`exclusions.json` explicit reasons, and `browser-report.md` the scope summary.
An interrupted run can have more JSONL records than its most recent summary;
resume regenerates the summary. No additional sample is created from capture
replay. Reports contain local ephemeral peer port numbers; review before
sharing.

Ubuntu 26.04 is not an officially supported platform for Playwright 1.51.0.
The actual WSL smoke validation used the Ubuntu 24.04 browser build via
`PLAYWRIGHT_HOST_PLATFORM_OVERRIDE=ubuntu24.04-x64`, with packages installed
into a temporary Python target because this WSL image lacks `python3-venv` and
pip. This fallback is an experimental compatibility workaround, not an
upstream support claim. The report is
`lab/reports/auscert-browser-smoke-wsl-bounded-20261230/`: 20 scheduled Chromium
sessions, 15 completed and 5 unsupported. Earlier development runs remain
separately recorded. These numbers describe workload
completion only and cannot establish classifier accuracy or false-positive rate.

The optional namespace command requires Linux user namespaces and `ip`, and may
be prohibited by local configuration. Without capture privileges, runs continue
but record capture as unavailable; they cannot produce eligible flow results.
Capture is loopback-only; remote/VPS capture and cross-host ground-truth
correlation are not implemented. Captured bytes are temporary and may contain
locally generated application content, so use an appropriate private temporary
filesystem. The retained report contains metadata and capture hashes only.

## Capture-correlated WSL development smoke

A controlled run is recorded in
`lab/reports/browser-correlation-h2-final-wsl-20261230/`. It scheduled 20
Chromium sessions: 16 completed, four were unsupported, and 22 server-confirmed
connections matched Axion replay flows. Two met the strict capture eligibility
rule and both included their independently verified expected outer protocol;
20 were excluded as partial. Nineteen excluded connections had a TCP reset or
missing bidirectional FIN; one of these also had kernel packet drops. The HTTP/2
origin independently verified ALPN `h2`, an HTTP/2 stream and TLS 1.3, but its
capture was partial and excluded from protocol scoring. This is a small
controlled development smoke run, not a held-out accuracy estimate. No real
policy or enforcement result was measured. The binary was replayed with the
explicit offline-only loopback-bypass override described above.
