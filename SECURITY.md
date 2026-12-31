# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub Security Advisories for
this repository (`Security` -> `Advisories` -> `Report a vulnerability`) rather
than opening a public issue.

Include, where possible:

- affected version/commit, kernel and build flags;
- configuration (redact tokens and secrets);
- privileges/capabilities in use;
- a minimal reproducer, ideally a synthetic pcap generated with
  `scripts/make-fixtures.py` or a short packet description;
- expected vs observed impact.

Do not include production captures, real SNI/DNS history, personal data or
credentials. We aim to acknowledge reports promptly and coordinate disclosure.

## Supported versions

Security fixes are provided for the latest released minor/major line. This
working tree is the detection-only 2.5.0 trim (`Cargo.toml` currently 2.4.3);
no published release is claimed. Axion is a local single-operator tool: the
default management bind is loopback and the HTTP server is plaintext — put it
behind SSH tunneling or a TLS reverse proxy for remote access.

## Scope and threat model

Axion is a passive, detection-only DPI sensor. Capture never blocks, drops or
alters traffic, and this build contains no firewall, NFQUEUE, enforcement,
endpoint-policy or WireGuard-ingress functionality. It makes no outbound
network calls (no update checks, webhooks, integrations or telemetry).

See [docs/SECURITY.md](docs/SECURITY.md) for the full threat model and hardening
notes, including parser bounds, privilege model (`CAP_NET_RAW` only),
authentication/CSRF, config write safety, redaction, first-boot setup and known
gaps. Detection limits (encrypted payloads stay opaque; heuristics are not proof)
are security boundaries, not accuracy guarantees.
