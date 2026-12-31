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

Security fixes are provided for the latest released minor/major line.
Axion is a single-operator tool with a plaintext HTTP API bound to loopback by
default. For remote access, use SSH forwarding or an authenticated HTTPS route.
See [deployment](docs/DEPLOYMENT.md#dashboard-and-api).

## Scope and threat model

Axion is a passive, detection-only DPI sensor. Capture leaves traffic
unmodified. The readiness visibility check can send a bounded UDP probe.
Optional OpenTunnel access uses a separate service to expose the authenticated
loopback console over HTTPS.

See [docs/SECURITY.md](docs/SECURITY.md) for the full threat model and hardening
notes, including parser bounds, privilege model (`CAP_NET_RAW` only),
authentication/CSRF, config write safety, redaction and known gaps. Detection limits (encrypted payloads stay opaque; heuristics are not proof)
are security boundaries, not accuracy guarantees.
