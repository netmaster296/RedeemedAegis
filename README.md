<p align="center">
  <img src="docs/assets/redeemed-aegis-livery.jpg" alt="RedeemedAegis Baroque Heraldic Coat of Arms" width="280"/>
</p>

<h1 align="center">RedeemedAegis: future-proof infrastructure</h1>

<p align="center">
  <strong>An open-source, assembler-accelerated, identity-first edge cloud you can run on your own machine in 60 seconds — at $0 spend.</strong>
</p>

<p align="center">
  <em>Livery: A minimalist geometric CPU charged upon an ornate Baroque shield, surmounted by a royal crown incorporating the blazing heart of the Holy Spirit.</em>
</p>

---

## A Gift to the Open-Source Community

Modern internet infrastructure shouldn't be a black box owned by three hyperscalers. **RedeemedAegis** is a transparent, hackable, real-world edge cloud built from first principles in Rust and hand-written x86_64 assembly — giving developers, researchers, and self-hosters a complete local Cloudflare-class network stack:

- **Identity Separated from Destination (`newnet` Core):** Powered directly by [`netmaster296/newnet`](https://github.com/netmaster296/newnet). Every Edge PoP and hidden origin is addressed by a permanent **Ed25519-certified cryptographic `NodeId`** (`NEWNET-CERT1` + zero-downtime `NEWNET-HAND1` rotation) instead of a mutable IP address. Hidden origins dial **outbound only** — zero listening public ports to scan or DDoS.
- **100% Reverse-Compatible with Existing Apps:** Standard browsers, `curl`, DNS resolvers, and legacy TCP/UDP services work out of the box with zero code changes. RedeemedAegis terminates standard HTTP/1.1, DNS, DoH, and legacy TCP (`NewnetLegacyBridge` over `newnet` Wire v2 BBRv1) while upgrading transport security behind the scenes.
- **Hand-Written x86_64 Assembly Speed (with Pure-Safe Fallback):** AVX2 WAF screening (**26.1 GB/s**), AVX2 HTTP CRLF scanning (**63.9 GB/s**), register-resident $\mathbb{F}_{2^{127}-1}$ Wegman–Carter MAC (**3.64 GB/s**), SSE4.2 CRC32C (**14.2 GB/s**), and AVX2 2x-ChaCha20 — PLUS a bit-identical `--no-default-features` build enforcing `#![forbid(unsafe_code)]` across every single crate.
- **Adversarially Audited & Hardened:** We audited our own data-in-transit and data-at-rest surfaces, documented **all 13 findings transparently** in [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md), remediated 12 immediately in code, and locked every single fix down with automated proof tests.

---

## Try It in 60 Seconds ($0 Spend, Zero Cloud Accounts)

```bash
git clone https://github.com/netmaster296/RedeemedAegis.git
cd RedeemedAegis
cargo run --release --bin aegis-cluster
```

Then open **`http://127.0.0.1:8888`** in your browser!
- Click **"Try It Live (3-Step Guided Demo)"** on the Welcome splash page to watch a live request traverse Maglev Anycast, the `newnet`-certified encrypted tunnel, an Aegis-Workers edge isolate, and the AVX2 WAF blocking live SQLi & HTTP smuggling payloads.
- Switch to the **Live NOC Deck** tab to drain/restore PoPs (`iad-01`, `lhr-01`, `nrt-01`), trigger encrypted `AGP2` global cache purges, or toggle Under Attack mode.
- Switch to the **Security & `newnet` Core** tab to inspect live cryptographic `NodeId` identities and data-in-transit/at-rest defense telemetry.

Or run the automated end-to-end smoke test & benchmark suite:
```bash
cargo run --release --bin aegis-cluster -- --smoke-test
cargo run --release --bin aegis-bench
```

## Deploy for a Real Domain (e.g. `guerrillacite.com`)

RedeemedAegis ships with standalone production binaries so you can serve a real public site with **native TLS 1.3 (`rustls`)**, **zero-downtime Let's Encrypt cert hot-reloading**, **HTTP/1.1 Keep-Alive**, **port `:80` ACME HTTP-01 + `301` HTTPS redirect**, and an **outbound-only `aegis-origin` connector** (a `cloudflared` replacement supporting both upstream HTTP reverse-proxying AND static site directories):

```bash
# 1. Generate persistent newnet keys, configs, DNS zone, and dev certs in one command:
cargo run --release --bin aegis-ctl -- init-site guerrillacite.com <EDGE_IP> http://127.0.0.1:3000 ./site-bundle

# 2. Run the production Edge PoP on your public VPS (:80, :443 TLS 1.3, :7443 UDP tunnel):
cargo run --release --bin aegis-pop -- --config ./site-bundle/aegis-pop.toml

# 3. Run the hidden outbound-only origin agent beside your real app (ZERO open inbound ports!):
cargo run --release --bin aegis-origin -- --config ./site-bundle/aegis-origin.toml
```

See the complete step-by-step production playbook (including free Let's Encrypt setup, Docker, and hardened systemd units): **[`docs/SELF_HOSTING_GUERRILLACITE.md`](docs/SELF_HOSTING_GUERRILLACITE.md)**.

---

## Architecture at a Glance

```mermaid
flowchart TD
    Client["Legacy &amp; Modern Clients<br/>(HTTP/1.1, DoH, UDP DNS, Legacy TCP)"]
    DNS["aegis-dns<br/>Authoritative UDP/TCP DNS<br/>Ed25519 DNSSEC RRSIG + Time Window<br/>RFC 8482 ANY Refusal + NXDOMAIN Policy"]
    Anycast["Maglev Anycast Front-Door<br/>Consistent Hash Ring (M = 65,537)<br/>Live Health Probes + Auto Failover"]

    subgraph Fleet["Multi-PoP Local Edge Fleet (127.0.0.1)"]
        PoP1["PoP: iad-01 (us-east)<br/>newnet NodeId"]
        PoP2["PoP: lhr-01 (eu-west)<br/>newnet NodeId"]
        PoP3["PoP: nrt-01 (ap-northeast)<br/>newnet NodeId"]
    end

    subgraph Pipeline["Per-PoP Defense &amp; Compute Pipeline"]
        P1["1. Strict RFC 9112 Parser — AVX2 find_crlf (63.9 GB/s) + Anti-Smuggling"]
        P2["2. Multi-Layer DDoS Shield — M127 Cookies + Atomic CMS + Token Buckets"]
        P3["3. AVX2 WAF — 11-Trigger Screen (26.1 GB/s) + 3-Pass Decoder + CIDR DSL"]
        P4["4. Aegis-Workers VM — Gas-Metered Isolate (2.16 us) + Live Edge KV"]
        P5["5. Edge Cache &amp; CAS KV — Singleflight (N-&gt;1) + Set-Cookie/Auth Guards + AKV2 AEAD"]
    end

    Gossip["Authenticated NOC Control Plane (POST + ct_eq_32 Token)<br/>AGP2 Encrypted Gossip: AVX2 ChaCha20 + M127 MAC"]

    subgraph Core["newnet Identity-First Core &amp; Hidden Origins (ZERO Public Ports)"]
        O1["origin-alpha (newnet NodeId)<br/>AGT2 Noise_IK + Forward PQ-PSK Ratchet + RFC 6479 Replay Window"]
        O2["origin-beta (newnet NodeId)<br/>Connection Migration + Circuit Breakers"]
        Legacy["NewnetLegacyBridge (newnet::gate BBRv1)<br/>Unmodified Legacy TCP/UDP Services"]
    end

    Client -->|UDP :5353 / DoH| DNS
    Client -->|HTTP :8080| Anycast
    Client -.->|Unmodified TCP| Legacy
    Anycast --> PoP1 & PoP2 & PoP3
    PoP1 --> P1 --> P2 --> P3 --> P4 --> P5
    P5 <-->|Encrypted Outbound Tunnel| O1 & O2
    Gossip -.->|AGP2 Ciphertext + M127| PoP1 & PoP2 & PoP3
```

---

## Workspace Crates

| Crate | Role | Highlights |
| :--- | :--- | :--- |
| **`aegis-asm`** | Hand-written x86_64 assembly hot paths | AVX2 WAF 11-trigger scan, AVX2 CRLF scan, AVX2 branchless `tolower`, register-resident $\mathbb{F}_{2^{127}-1}$ M127 MAC, SSE4.2 CRC32C, AVX2 2x-ChaCha20, BSF bitmap, `ct_eq_16/32`, `rep stosb` `secure_zero`, `lfence; rdtsc` + pure-safe fallback |
| **`aegis-ddos`** | L3/L4/L7 DDoS & bot mitigation | Stateless 16B M127 cookies (`40/147 = 0.27` amp bound), 4×4096 lock-free `AtomicU64` Count-Min Sketch, hierarchical per-IP/`/24`/global token buckets, L4 auto-ban, stateless `__aegis_chk` cookie challenge |
| **`aegis-waf`** | Strict HTTP parser & WAF | RFC 9112 anti-smuggling (`CL.TE`/`TE.CL`, duplicate `Content-Length`, bare CR/LF), AVX2 fast-path bypass, 3-pass URL/HTML/SQL-comment decoder, OWASP rules, IPv4 CIDR Firewall DSL |
| **`aegis-kv`** | Edge KV & Tiered Edge Cache | 64 cache-line-aligned CAS shards, **`AKV2` ChaCha20-Poly1305 encrypted-at-rest snapshots**, `rep stosb` heap scrubbing on delete/purge/drop, Singleflight coalescing, `Set-Cookie`/`Authorization` leak guards |
| **`aegis-dns`** | Authoritative DNS, DoH & DNSSEC | RFC 1035 UDP/TCP, **Ed25519 DNSSEC (Alg 15)** `DNSKEY`/`RRSIG` with strict `[inception, expiration]` window verification, DoH (RFC 8484), RFC 8482 `ANY` refusal, NXDOMAIN policy, health-aware Anycast |
| **`aegis-tunnel`** | `newnet` core, tunnels, Maglev & gossip | Direct [`newnet`](https://github.com/netmaster296/newnet) `Identity` (`NEWNET-CERT1`/`NEWNET-HAND1`) + `NewnetLegacyBridge` (BBRv1 `GateEngine`/`ExitEngine`), Maglev (`M=65537`), `AGT2` tunnel with RFC 6479 256-bit anti-replay & one-way forward-secret PQ-PSK ratchet, `AGP2` encrypted M127 gossip |
| **`aegis-workers`** | Sandboxed Serverless Edge VM | Zero-dependency AegisScript compiler + stack bytecode VM with strict instruction gas limit (halts infinite loops), 64 KiB memory budget, live KV bindings, constant-time HMAC |
| **`aegis-edge`** | Cluster, Anycast, Splash/NOC UI & CLIs | `aegis-cluster`, `aegis-bench`, `aegis-ctl`, CSRF/token-hardened Splash & NOC Dashboard, and full E2E + security-audit proof suites |

---

## Real Measured Benchmarks (AMD Ryzen 9 7900X, Local Loopback)

Measured with `cargo run --release --bin aegis-bench` (`opt-level = 3`, `lto = "thin"`):

| Kernel / Workload | RedeemedAegis Result | Scalar Reference | Speedup / Latency |
| :--- | :---: | :---: | :---: |
| **AVX2 HTTP CRLF Scan** (16 KiB) | **63.93 GB/s** (`256.3 ns`) | 4.86 GB/s | **13.17×** (`1,202 cyc`) |
| **AVX2 Branchless ASCII `tolower`** (16 KiB) | **54.13 GB/s** (`302.7 ns`) | 4.18 GB/s | **12.96×** (`1,420 cyc`) |
| **AVX2 WAF 11-Trigger Screen** (16 KiB) | **26.06 GB/s** (`628.7 ns`) | 2.45 GB/s | **10.62×** (`2,950 cyc`) |
| **SSE4.2 Hardware CRC32C** (16 KiB) | **14.24 GB/s** (`1,150.7 ns`) | 0.31 GB/s | **45.35×** (`5,398 cyc`) |
| **x86_64 M127 Wegman–Carter MAC** (4 KiB) | **3.64 GB/s** (`1,126.2 ns`) | 1.46 GB/s | **2.49×** (`5,283 cyc`) |
| **x86_64 BSF Bitmap Range Scan** (2048 bits) | **3.06 GB/s** (`83.6 ns`) | 0.87 GB/s | **3.52×** (`392 cyc`) |
| **AVX2 2x-ChaCha20 Stream Cipher** (16 KiB) | **1.46 GB/s** (`11.23 µs`) | 0.92 GB/s | **1.59×** |
| **Maglev Consistent Hash Ring** (`M = 65537`) | **352.92 M lookups/sec** | — | `2.8 ns/lookup` |
| **Aegis-Workers Bytecode VM** (+ live KV) | **463,819 execs/sec** | — | `2.16 µs/exec` |
| **Live 3-PoP Loopback Edge Cache HIT** | **1,530 req/s** | — | `p50 632 µs` / `p99 957 µs` |
| **Live 3-PoP Hidden Origin Tunnel** | **1,350 req/s** | — | `p50 721 µs` / `p99 1,055 µs` |

---

## Security Transparency & Verification

We believe community infrastructure earns trust by proving its own weaknesses first. Read our full self-audit of **13 Data-in-Transit and Data-at-Rest findings** (all 13 remediated & test-proven in v0.2, including native TLS 1.3!) in [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md), and run all verification suites locally:

```bash
# Default x86_64 inline-assembly build (all unit + E2E + security-audit proofs)
cargo test --workspace

# Pure-safe Rust build (#![forbid(unsafe_code)] across all 8 workspace crates)
cargo test --workspace --no-default-features

# Live 3-PoP smoke test (origin tunnel, cache, WAF, AGP2 purge, DoH/DNSSEC, failover, CSRF)
cargo run --release --bin aegis-cluster -- --smoke-test
```

## Contributing & Community

RedeemedAegis is licensed under the **Project Redemption Strong-Copyleft License (`PR-SCL v1.0`, Network-Copyleft, Anti-Capture Edition)** — see [`LICENSE`](LICENSE) — built for learning, hacking, auditing, and scaling toward sovereign edge infrastructure.
- Architecture & Bare-Metal BGP/XDP Blueprint: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- Data-in-Transit & Data-at-Rest Audit Report: [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md)
- How to Contribute: [`CONTRIBUTING.md`](CONTRIBUTING.md)
- Security Disclosure Policy: [`SECURITY.md`](SECURITY.md)
