# Security Policy — RedeemedAegis

## Transparency First
RedeemedAegis is an original open-source research and infrastructure codebase. While we actively audit and harden every layer — see [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md) for all 13 identified Data-in-Transit and Data-at-Rest findings and their automated proof tests — this software has **not** undergone an independent third-party cryptographic audit. Do not deploy it unmodified to protect regulated production secrets without adding TLS 1.3 ingress termination and conducting an external audit.

## Reporting a Vulnerability
If you discover a bypass, cryptographic flaw, memory-safety issue, parser smuggling vector, or cache-leak bug:
1. Open a private security advisory on GitHub (`netmaster296/RedeemedAegis` -> Security -> Advisories) or contact `netmaster296@gmail.com`.
2. Include a minimal reproduction or failing Rust unit test demonstrating the weakness.
3. All confirmed findings will be credited (if desired), remediated with an automated defensive proof test in `crates/aegis-edge/tests/security_audit_proofs.rs`, and documented openly in `docs/SECURITY_AUDIT.md`.
