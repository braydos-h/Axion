# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub Security Advisories for
this repository (`Security` → `Advisories` → `Report a vulnerability`) rather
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

Security fixes are provided for the latest released minor/major line. Axion is
a local single-operator tool: the default management bind is loopback and the
HTTP server is plaintext — put it behind SSH tunneling or a TLS reverse proxy
for remote access.

## Scope and threat model

See [docs/SECURITY.md](docs/SECURITY.md) for the full threat model and hardening
notes, including parser bounds, privilege model (CAP_NET_RAW/CAP_NET_ADMIN),
enforcement fail-open/fail-closed behavior, authentication/CSRF, config write
safety, alert webhooks and known gaps.
