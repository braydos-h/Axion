# Offline Packet Explorer

The PCAP Lab includes a Packet Explorer tab for a newly completed analysis.
Upload an explicitly selected PCAP/PCAPNG or run an embedded synthetic sample,
then select the job and open **Packet Explorer**. The job runs the existing
Axion capture parser, TCP reassembly, classifiers and rules in an isolated,
monitor-only engine. The decision shown is a simulated policy disposition;
no packet was dropped by this offline job.

The capture-order timeline records parser status, source and destination,
transport, TCP flags, captured/original lengths, flow ID, current protocols,
current finding metadata, policy reason codes, matched finding metadata, and current policy disposition immediately after each
packet is processed. It never uses the flow's final classification to fill
in an earlier packet. This is a metadata projection, not a packet-byte store.
Findings retain their registry evidence strength, stage, reason codes,
limitation and automatic-action eligibility. The confidence score is not a
calibrated probability. Empty protocol lists mean no protocol was identified
at that point; they do not establish that traffic is benign.

Playback includes stepping, restart, play/pause, timeline scrubbing, speed
selection and jumps to the first retained finding or matched rule. For a
missing timestamp or one earlier than the first packet, the relative time is unavailable and playback uses a 500 ms interval. Intervals are
clamped to 25–5,000 ms for usability, so playback is not a timing benchmark.
A matched rule is not necessarily the first policy evaluation. The recorded policy explanation comes from the flow snapshot at that packet; it does not reconstruct a rule-by-rule trace. Packet search, capture-order/length sorting, and 25-row pagination keep the rendered list bounded; presentation mode and
fullscreen increase readability. Selection uses native keyboard controls.

At most the first 1,000 packets are retained, with the number omitted shown
explicitly; the capture is still fully analysed unless cancelled. This cap
bounds the timeline (each packet retains up to 16 findings and reason codes)
and the existing job manager limits concurrency, job count and retention.
The underlying capture is deleted after the job. No bytes, raw payloads,
HTTP targets or credential-bearing fields are added to the report. The
existing PCAP job detail API returns the additive
`packet_timeline` and `packet_timeline_omitted` fields; configured management API access controls and same-origin protections apply. A deployment with no configured token can permit read-only API access; this timeline never exposes raw bytes.

## Decoded fields and redacted byte map

For packets decoded by Axion, expandable Ethernet, VLAN, IPv4, IPv6, TCP, UDP,
and ICMP groups show parser-derived values, capture-record-relative offsets,
field lengths, interpretation and parser status. IPv6 extension headers are
skipped when locating the transport header; unsupported or malformed packet
layouts provide no guessed offsets. Selecting a field highlights its range in a
keyboard-navigable, 128-byte maximum byte map. An explicit allowlist of exact fixed-width, already-decoded header values is projected into hexadecimal and ASCII; all other positions remain masked. These projections are derived values, not bytes read from the capture. No original byte values are sent to the API or stored in the report, so this is not a true packet hex viewer.
Truncation and omitted preview bytes are explicitly indicated. The raw
Ethernet hardware addresses, packet data and application content are excluded
from these new fields. IPv4/IPv6 addresses and ports follow the pre-existing
flow metadata policy and should be treated as sensitive.

## Per-packet flow and TCP reconstruction

The selected packet displays direction and the isolated engine's actual
post-packet per-direction contiguous and pending reassembly byte counts and
truncation flags. For up to 25 retained packets in the same flow through the
selected ordinal, the flow timeline shows direction, relative time, observed
SYN/ACK/FIN/RST flags, sequence observations, findings and simulated policy.
Later packet analysis state is never used to populate the timeline.

Sequence labels compare the packet with the previous reassembly state and the
stream's observed base. A sequence gap is observable but does not prove whether
packets were transmitted or lost. A covered sequence range could be a TCP
retransmission, duplicate capture, or conflicting data: payload bytes are not
compared and no definitive retransmission count is claimed. A segment before
the observed stream base is explicitly marked, and a truncated reassembler
precludes subsequent sequence conclusions. Flows absent from the engine after
processing, unsupported packets and missing directions are unavailable. The
counters describe bounded retained reassembly, not total application bytes or a
full reconstructed conversation.

## Current limitations

The explorer does not yet provide actual packet-byte/ASCII values, server-side
packet pagination, streamed capture results, definitive retransmission
analysis, complete handshake/policy-event tracing, Decision Trace navigation,
or an unbounded flow reconstruction graph. The timeline is a bounded prefix rather than a random-access capture
index; later packets cannot be explored after the temporary file is removed.
It does not expose raw packet data because existing Axion privacy rules forbid
payloads in reports and safe selective payload redaction has not been implemented. It does not infer classifications for IP fragments
before the engine can associate them with a flow. A flow that is already
finalized when its packet is inspected may lack a current snapshot. DNS, TLS,
HTTP and QUIC application field-level decoding and offsets are not represented. A
presentation mode is available. The embedded console was exercised in WSL
with Chromium at 1920 × 1080 and 1366 × 768; the screenshots below show the
synthetic paired-TLS fixture, not production traffic. Both viewports passed
the browser test for page-level horizontal overflow.

For offline inspection from the command line:

```sh
cargo run --locked -- inspect --pcap tests/fixtures/benign_tls.pcap
```

The API does not retain live traffic payloads. Treat endpoint addresses and
other existing flow metadata in job reports as sensitive even though the new
packet projection excludes application content.

![Packet Explorer at 1920 × 1080](assets/packet-explorer-1920x1080.png)

![Packet Explorer at 1366 × 768](assets/packet-explorer-1366x768.png)

The byte map reconstructs only an explicit allowlist of fixed-width header values from already-decoded fields. These projected hex and ASCII values are not raw captured bytes. Unsupported fields, payload, missing values and overlapping conflicts stay masked; this does not implement a selectively redacted raw-byte viewer.
