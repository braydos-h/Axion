# Axion v2.4.3 - Research Tooling Snapshot and Gateway/Devices Removal

Axion v2.4.3 is a patch release that publishes the in-progress v2.5 research
tooling and removes the multi-device and managed-gateway features. It is a
development snapshot: the research features are partial and are expected to
contain bugs. The release test/check workflow was intentionally skipped for
this patch; signed manifest verification and staged-asset checks still gate
publication.

## Highlights

- **Browser workload lab (experimental)**: reproducible loopback browser
  workloads with independent server observations, bounded execution, resume
  and reports (`lab/browser_lab.py`, [docs/BROWSER-LAB.md](BROWSER-LAB.md)).
  Capture-to-Axion flow correlation and five scenario types are still missing.
- **Detection Accuracy view (experimental)**: local aggregate accuracy import,
  policy matrix, Wilson false-positive interval, browser/scenario filters and
  aggregate exports ([docs/DETECTION-ACCURACY.md](DETECTION-ACCURACY.md)).
  Flow-level scoring, full charts and real enforcement metrics are still
  missing.
- **Packet Explorer (experimental)**: bounded capture-time metadata, simulated
  decision labels and offline metadata-only playback
  ([docs/PACKET-EXPLORER.md](PACKET-EXPLORER.md)). Byte views, offset trees,
  reassembly visualization and scalable backend pagination are still missing.
- **Visibility view (experimental)**: sampled flow evidence, independent
  observed encryption category, registry matrix and flow drilldown
  ([docs/VISIBILITY.md](VISIBILITY.md)). Historical trends, full charts,
  device/zone breakdowns and complete accounting are still missing.
- **Optional OpenTunnel remote console access**: `install.sh --opentunnel`
  installs and runs the OpenTunnel CLI as the unprivileged `axion` user,
  updates `api.allowed_hosts`/`api.cookie_secure` and prints the HTTPS
  dashboard URL. Loopback-only remains the default.

## Removed

- **Devices inventory**: the Devices console page, API, CLI, configuration
  section and backend were removed. Axion is installed per device, so a
  multi-device inventory is not applicable.
- **Managed gateway**: the Gateway console page, API, CLI, privileged
  `axion-gateway-helper` service/unit, configuration section and backend were
  removed. Axion is installed per device and does not act as a router or
  gateway. The default `axion.service` remains passive with `CAP_NET_RAW` only.

## Known limitations

- This is an incomplete development snapshot; see
  [docs/V2.5-CHECKLIST.md](V2.5-CHECKLIST.md) for the work ledger and remaining
  gaps.
- The release `checks` job and non-essential smoke tests were skipped for this
  patch. Privileged capture/enforcement checks were not run.
- Browser workload results are not yet correlated with Axion capture evidence,
  and the research views do not yet constitute a complete accuracy or
  visibility evaluation.

## Install and verify

The v2.4.3 release publishes `install.sh`, both Linux archives
(`axion-v2.4.3-linux-x86_64.tar.gz`, `axion-v2.4.3-linux-aarch64.tar.gz`),
`SHA256SUMS`, `manifest.json` and `manifest.json.sig`. Verify the manifest
signature with the committed public key before extracting an archive:

```bash
VERSION=2.4.3
ARCH=x86_64   # or aarch64

curl -fLO "https://github.com/braydos-h/Axion/releases/download/v${VERSION}/axion-v${VERSION}-linux-${ARCH}.tar.gz"
curl -fLO "https://github.com/braydos-h/Axion/releases/download/v${VERSION}/manifest.json"
curl -fLO "https://github.com/braydos-h/Axion/releases/download/v${VERSION}/manifest.json.sig"
curl -fLO "https://github.com/braydos-h/Axion/releases/download/v${VERSION}/SHA256SUMS"

openssl pkeyutl -verify -pubin -inkey packaging/release-key.pub -rawin \
  -in manifest.json -sigfile manifest.json.sig
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf "axion-v${VERSION}-linux-${ARCH}.tar.gz"
sudo ./install.sh --offline --archive "./axion-v${VERSION}-linux-${ARCH}.tar.gz" \
  --manifest ./manifest.json --release-key ./packaging/release-key.pub --version "${VERSION}"
```

`SHA256SUMS` covers both archives and `install.sh` and provides
integrity/transport checking; the signed manifest establishes release identity
for the archives. The bootstrap `install.sh` is published in the same
co-hosted `SHA256SUMS` and should be fetched over a trusted channel or verified
independently. Quick Monitor remains the default first run on
`http://127.0.0.1:8787/` with blocking off and no host firewall changes.
