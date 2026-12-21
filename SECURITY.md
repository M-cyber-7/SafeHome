# Security policy

SafeHome is a defensive local IPv4 network monitor, not a firewall or a
guarantee against compromise. Use it only on networks you own or are authorized
to monitor. Keep the daemon's HTTP listener on loopback; use an authenticated
SSH tunnel to reach a remote daemon. Do not expose credentials, databases or
exports in bug reports.

## Reporting vulnerabilities

Use the repository's private vulnerability reporting feature if enabled. If
unavailable, contact the maintainer privately and request a secure reporting
channel; do not publish exploitation details or credentials in a public issue.
Include the affected version/commit, platform, impact and minimal safe
reproduction using demo or mocked data where possible.

## Release status

Version 0.1.0 is pre-release software. Check the public release checklist in
[docs/release.md](docs/release.md) and the actual CI results. Do not interpret an
unsigned executable or an artifact upload as evidence of a security audit.
Dependency advisories and limitations are recorded in [PROGRESS.md](PROGRESS.md).
