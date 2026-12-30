# Contributing to RedeemedAegis

Welcome! **RedeemedAegis: future-proof infrastructure** is built as an open-source gift to the systems, networking, and security engineering community.

## How You Can Help
- **Security Auditing & Hardening:** Try to break our data-in-transit, data-at-rest, parser, or VM isolation boundaries. Open an issue or PR with a reproducible defensive regression test!
- **Bare-Metal & Protocol Roadmap:**
  - TLS 1.3 / HTTP/3 (`rustls` + ACME) ingress termination
  - Interactive NIST ML-KEM-768/1024 encapsulation inside `aegis-tunnel`
  - Linux `AF_XDP` / eBPF offloading for `aegis-ddos`
  - ARM64 NEON / CRC32 assembly parity in `aegis-asm`
- **Documentation & UX:** Improve the guided local onboarding, operator tooling (`aegis-ctl`), and educational walkthroughs.

## Pull Request Checklist
1. Every x86_64 inline-assembly change in `aegis-asm` MUST have a bit-identical safe Rust fallback and pass differential randomized tests.
2. All 8 workspace crates MUST build and pass with **zero warnings** under BOTH:
   ```bash
   cargo test --workspace
   cargo test --workspace --no-default-features
   cargo run --release --bin aegis-cluster -- --smoke-test
   ```
3. All non-assembly crates enforce `#![forbid(unsafe_code)]`.
4. All contributions are licensed under the **Project Redemption Strong-Copyleft License (`PR-SCL v1.0`, Network-Copyleft, Anti-Capture Edition)** (see [`LICENSE`](LICENSE), including Section 1).
