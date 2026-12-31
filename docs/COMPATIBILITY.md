# Axion parser compatibility

Measured on 29 December 2026 using an Axion 2.1.0 development build from the current
source tree based on `9cd50a5`. These offline tests used TShark **4.4.19**, Arkime **5.8.1**,
Zeek **7.0.8** and Suricata **7.0.10** as local reference processes. The
extended set includes the three fast fixtures and covers ten
repository-generated captures and eleven external
captures from Arkime, Zeek, Suricata Verify and Malcolm. The manifest records
the pinned revision, file hash, licensing status and limitations of each
fixture. [Corpus manifest](../tests/corpus/manifest.json)

## Measured field comparisons

| Outcome | Fast, 3 captures | Extended, 21 captures |
|---|---:|---:|
| Exact matches | 113 | 4,961 |
| Confirmed Axion discrepancies | 0 | 0 |
| Reference disagreements | 12 | 32 |
| Unsupported comparison rows | 115 | 781 |
| Expected semantic differences | 10 | 78 |
| Invalid or incomplete observations | 0 | 23 |
| Execution failures | 0 | 0 |
| Reviewed baseline regressions | 0 | 0 |

The unit of comparison is a field observation against an engine or a reviewed
fixture expectation. Multiple engines can evaluate the same packet or flow.
Unsupported fields are counted at the fixture and engine level, so the row
types have different denominators. The counts do not measure detection
precision, recall or false-positive rates.

| Protocol area | Matches | Confirmed discrepancies | Disagreements |
|---|---:|---:|---:|
| capture | 1,297 | 0 | 0 |
| dns | 36 | 0 | 0 |
| ethernet | 432 | 0 | 0 |
| flow | 234 | 0 | 1 |
| fragmentation | 18 | 0 | 0 |
| http | 12 | 0 | 12 |
| icmp | 18 | 0 | 0 |
| ip | 1,687 | 0 | 0 |
| proxy | 1 | 0 | 1 |
| quic | 5 | 0 | 1 |
| tcp | 1,085 | 0 | 0 |
| tls | 50 | 0 | 16 |
| udp | 52 | 0 | 0 |
| vlan | 32 | 0 | 0 |
| vpn | 2 | 0 | 1 |

The sanitized snapshots contain the per-field counts, baseline metadata,
reference versions and fixture provenance. The full runner output also
identifies the packet ordinal or flow, expected and actual values, and the
reference that observed them. Use the sanitized JSON for console import or
sharing. [Fast JSON](../tests/corpus/reports/fast-2026-12-29.json) ·
[Extended JSON](../tests/corpus/reports/extended-2026-12-29.json)

## Verified behavior and limits

- Salesforce's JA3 and JA3S implementations and TShark agreed on the corrected
  bundled TLS client/server pair. Its client JA3 is
  `d7720554cd77bf9e8de39b62315becf7`. Its server JA3S is
  `896415616b22361262d7a961b6325cfd`. TShark also reported the client JA4
  `t13d0506h2_e133e205ac38_fb71836bce29`.
- On the QUIC v2 fixture from Zeek, the run checks
  `q13d0311qe_55b375c5d22e_df5b9e597968` against a reviewed expectation and
  TShark. The fixture exposed an Initial key-label error and a parser frame
  budget exhausted by padding before CRYPTO.
- TShark 4.4.19 and Arkime 5.8.1 both include a GREASE signature scheme in
  the JA4 extension digest on the `tls-grease-sigalg.pcap` capture, producing
  `t13d1518h2_8daaf6152771_022b3fe36177` instead of the pinned upstream
  expectation `t13d1518h2_8daaf6152771_e2d80978ab2e`. Axion matches the pinned
  expectation and the FoxIO filtering rule; both rows are classified as
  reviewed reference-engine disagreements.
- On the pinned Arkime split-ClientHello capture, Axion matched the pinned
  upstream JA3, JA3S and JA4 expectations. The local Arkime 5.8.1 run emitted
  different JA3 and JA4 values and no SNI for that flow; those rows are
  classified as reference-engine disagreements.
- Other reference disagreements were missing HTTP or TLS fields in midstream,
  incomplete or synthetic fixtures where a reference did not emit application
  metadata, plus a fragment packet-count difference. Axion reported the
  observable HTTP method and host on an incomplete request and retained the
  capture-integrity flag. Missing reference fields are counted as unsupported
  or disagreements rather than as matches.
- Field availability depends on each engine and dataset. For example, Arkime
  aggregates DNS addresses across resource-record sections, while Axion's
  answer address field keeps only the Answer section. Flow byte accounting
  and fragment-to-flow accounting differ by engine. The malformed packet-only
  fixture has a recorded Arkime 5.8.1 reference exclusion.
- An entire ClientHello must be observable for fingerprinting. QUIC Initial
  metadata does not reveal encrypted application payloads. Encrypted
  application inspection requires the relevant session keys.

## Specification licensing

Axion implements Salesforce's JA3 and JA3S formats
(BSD-3-Clause) and FoxIO's JA4 TLS client fingerprinting format
(BSD-3-Clause, `LICENSE-JA4`). FoxIO's other JA4+ methods, such as JA4S,
JA4H, JA4X and JA4T, are not implemented; those are licensed separately under
the FoxIO License 1.1. The Rust implementation was written from the published
format descriptions and does not vendor reference-implementation code.

See [Offline parser compatibility](TESTING.md#offline-parser-compatibility)
to reproduce the run. These field comparisons are archived parser measurements,
not detection accuracy or release-verification results.
