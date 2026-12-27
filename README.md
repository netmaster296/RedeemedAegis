<p align="center">
  <img src="docs/assets/redeemed-aegis-livery.jpg" alt="RedeemedAegis Baroque Heraldic Coat of Arms" width="280"/>
</p>

<h1 align="center">RedeemedAegis: future-proof infrastructure</h1>

<p align="center">
  <strong>Assembler-Accelerated, Hypersecure Local Edge Cloud &amp; Cloudflare Competitor Architecture ($0 Spend)</strong>
</p>

<p align="center">
  <em>Livery: A minimalist geometric CPU charged upon an ornate Baroque shield, surmounted by a royal crown incorporating the blazing heart of the Holy Spirit.</em>
</p>

---

**RedeemedAegis** is a complete, multi-PoP, assembler-accelerated edge security and content-delivery infrastructure running **100% locally on `127.0.0.1` at $0 spend**. It unifies the low-level networking, inline x86_64 assembly, information-theoretic authentication, and zero-allocation systems patterns from the [`netmaster296`](https://github.com/netmaster296) engineering portfolio (`newnet`, `zos-hlasm-kvstore`, `Quantum-Connection-Protocol`, `Algorithmic-Trading`, `courtlistener-workbench`, `variant-workbench`) into a cohesive 8-crate Rust workspace.

## Architecture Overview

```mermaid
flowchart TD
    Client["Client (HTTP / DoH / UDP DNS)"]
    DNS["aegis-dns<br/>Authoritative UDP/TCP DNS<br/>Ed25519 DNSSEC RRSIG + ANY Refusal"]
    Anycast["Maglev Anycast Front-Door<br/>Consistent Hash Ring (M = 65537)<br/>Live Health Probes + Auto Failover"]

    subgraph Fleet["Multi-PoP Local Edge Fleet (127.0.0.1)"]
        PoP1["PoP: iad-01 (us-east)"]
        PoP2["PoP: lhr-01 (eu-west)"]
        PoP3["PoP: nrt-01 (ap-northeast)"]
    end

    subgraph Pipeline["Per-PoP Request Pipeline (x86_64 ASM Hot Path)"]
        P1["1. Strict RFC 9112 Parser<br/>AVX2 find_crlf (63.9 GB/s)<br/>Anti-Smuggling CL.TE / TE.CL"]
        P2["2. Multi-Layer DDoS Shield<br/>Stateless M127 Cookies + Atomic CMS<br/>Hierarchical Token Buckets + Bot Challenge"]
        P3["3. AVX2 WAF Engine<br/>11-Trigger SIMD Screen (26.1 GB/s)<br/>Multi-Pass Decoder + OWASP + CIDR DSL"]
        P4["4. Aegis-Workers VM<br/>Gas-Metered Bytecode Isolate (2.16 us)<br/>Live Edge KV + Constant-Time HMAC"]
        P5["5. Tiered Edge Cache + CAS KV<br/>Singleflight Coalescing (N -> 1)<br/>ETag 304 + Instant Tag/Prefix Purge"]
    end

    Gossip["Control Plane &amp; Local NOC Dashboard<br/>Wegman-Carter F_{2^127-1} M127 Gossip (3.64 GB/s)"]

    subgraph Origins["Hidden Zero-Trust Origins (ZERO Inbound Ports)"]
        O1["origin-alpha<br/>Outbound Noise_IK + Hybrid PQ-PSK UDP"]
        O2["origin-beta<br/>Key Ratchet + Connection Migration"]
    end

    Client -->|UDP :5353 / DoH| DNS
    Client -->|HTTP :8080| Anycast
    Anycast --> PoP1 & PoP2 & PoP3
    PoP1 --> P1 --> P2 --> P3 --> P4 --> P5
    P5 <-->|AGT2 Encrypted UDP Tunnel| O1 & O2
    Gossip -.->|AGP1 Signed Purges &amp; KV Sync| PoP1 & PoP2 & PoP3
```

## Workspace Crates

| Crate | Purpose | Key Technologies & Primitives |
| :--- | :--- | :--- |
| **`aegis-asm`** | Hand-written x86_64 inline-assembly hot-path kernels + bit-identical `#![forbid(unsafe_code)]` fallback | AVX2 11-trigger WAF scan, AVX2 CRLF scan, AVX2 branchless `tolower`, register-resident x86_64 `mul`/`add`/`adc`/`shld`/`btr` $\mathbb{F}_{2^{127}-1}$ Wegman–Carter MAC, SSE4.2 `crc32c`, AVX2 2x-ChaCha20, `bsf` bitmap scanner, `ct_eq_16/32`, `rep stosb` `secure_zero`, `lfence; rdtsc` |
| **`aegis-ddos`** | Multi-layer L3/L4/L7 DDoS & bot defense | Stateless 16B Wegman–Carter M127 cookies (`40/147 = 0.27` amp bound, 60s dual-epoch rotation), lock-free 4×4096 `AtomicU64` Count-Min Sketch, hierarchical per-IP / `/24` / global token buckets, L4 auto-ban, stateless `__aegis_chk` cryptographic cookie challenge |
| **`aegis-waf`** | Wire-speed HTTP anti-smuggling parser & WAF | Zero-copy RFC 9112 parser (`CL.TE`/`TE.CL`, duplicate `Content-Length`, bare CR/LF rejection), AVX2 benign fast-path bypass, 3-pass URL/HTML/SQL-comment canonicalizer, OWASP SQLi/XSS/LFI/CMDi/SSRF/Log4Shell/SSTI rules, declarative IPv4 CIDR Firewall DSL |
| **`aegis-kv`** | Edge KV & Tiered HTTP Edge Cache | 64 cache-line-aligned shards (`zos-hlasm-kvstore` inspired), optimistic versioned CAS (`put_if_version`), TTL & tombstone compaction, CRC32C binary snapshots (`AKV1`), HTTP `Cache-Control`/`ETag`/`Vary`, **Singleflight Request Coalescing**, instant URL/prefix/`Cache-Tag` purge |
| **`aegis-dns`** | Authoritative DNS, DoH & Ed25519 DNSSEC | Full RFC 1035 UDP/TCP server, **Ed25519 DNSSEC (Algorithm 15)** `DNSKEY` & `RRSIG` signing/verification, DNS-over-HTTPS (RFC 8484 `/dns-query`), RFC 8482 `ANY` anti-amplification refusal, RRL, NXDOMAIN blocklist, health-aware Anycast steering |
| **`aegis-tunnel`** | Zero-Trust Origin Tunnels, Maglev & Gossip | Maglev consistent hash ring (`M = 65537`), `CircuitBreaker`, outbound-only `AGT2` UDP origin tunnel (`Noise_IK_25519_ChaChaPoly_SHA256` + stateless 16B cookie + Hybrid PQ-PSK HKDF ratchet every 1,000 packets + `PATH_CHALLENGE` connection migration), Wegman–Carter M127 signed cluster gossip (`AGP1`) with replay protection |
| **`aegis-workers`** | Sandboxed Serverless Edge Compute VM | Zero-dependency AegisScript compiler + stack bytecode VM with deterministic **instruction gas limit** (halts infinite loops), memory cap, live `aegis-kv` bindings, route rewrites, and constant-time HMAC verification |
| **`aegis-edge`** | Multi-PoP Cluster, Anycast Router, NOC Dashboard & CLIs | `aegis-cluster` (3 PoPs + 2 Hidden Origins + Maglev + DNS + embedded Baroque-themed NOC Dashboard), `aegis-bench`, and `aegis-ctl` |

## Real Measured Benchmarks (Local Loopback, AMD Ryzen 9 7900X)

Measured via `cargo run --release --bin aegis-bench` (`x86_64-pc-windows-msvc`, `opt-level = 3`, `lto = "thin"`):

### 1. Hand-Written x86_64 Assembly vs. Optimized Scalar Rust

| Kernel | Buffer | x86_64 ASM Throughput | Scalar Throughput | Cycles / Op (`rdtsc`) | Speedup |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **AVX2 HTTP CRLF Scan** (`vpcmpeqb`/`vpmovmskb`) | 16 KiB | **63.93 GB/s** (`256.3 ns`) | 4.86 GB/s (`3,374.5 ns`) | 1,202 cyc | **13.17×** |
| **AVX2 Branchless ASCII `tolower`** (`vpaddb`/`vpcmpgtb`) | 16 KiB | **54.13 GB/s** (`302.7 ns`) | 4.18 GB/s (`3,922.4 ns`) | 1,420 cyc | **12.96×** |
| **AVX2 WAF 11-Trigger Screen** (11 SIMD trigger bytes) | 16 KiB | **26.06 GB/s** (`628.7 ns`) | 2.45 GB/s (`6,679.2 ns`) | 2,950 cyc | **10.62×** |
| **SSE4.2 Hardware CRC32C** (`crc32 r64, r64`) | 16 KiB | **14.24 GB/s** (`1,150.7 ns`) | 0.31 GB/s (`52,180.7 ns`) | 5,398 cyc | **45.35×** |
| **x86_64 M127 Wegman–Carter MAC** (`mul`/`adc`/`shld`/`btr`) | 4 KiB | **3.64 GB/s** (`1,126.2 ns`) | 1.46 GB/s (`2,806.9 ns`) | 5,283 cyc | **2.49×** |
| **x86_64 BSF Bitmap Range Scan** (`bsf r64, r64`) | 2048 bits | **3.06 GB/s** (`83.6 ns`) | 0.87 GB/s (`294.1 ns`) | 392 cyc | **3.52×** |
| **AVX2 2x-ChaCha20 Stream Cipher** (`vpshufb`) | 16 KiB | **1.46 GB/s** (`11,230 ns`) | 0.92 GB/s (`17,831 ns`) | 52,682 cyc | **1.59×** |

### 2. Edge Subsystems & Live 3-PoP Loopback Cluster (`127.0.0.1`)

| Workload | Throughput | Latency |
| :--- | :---: | :---: |
| **Maglev Consistent Hash Ring** (`M = 65537`, 10 PoPs) | **352.92 M lookups/sec** | `2.8 ns/lookup` (`991 µs` build) |
| **Aegis-Workers Bytecode VM** (gas-metered + live KV get) | **463,819 execs/sec** | `2.16 µs/exec` |
| **Live Edge Cache HIT** (fresh TCP + Maglev + AVX2 WAF + Cache) | **1,530 req/s** | `p50 632 µs` / `p99 957 µs` |
| **Live Aegis-Workers Isolate** (`/edge/hello`, zero origin) | **1,522 req/s** | `p50 643 µs` / `p99 899 µs` |
| **Live AVX2 WAF Attack Block** (SQLi 403 reject) | **1,469 req/s** | `p50 671 µs` / `p99 903 µs` |
| **Live Hidden Origin Tunnel** (TCP + Maglev + `Noise_IK` + PQ-PSK UDP) | **1,350 req/s** | `p50 721 µs` / `p99 1,055 µs` |

## Quickstart ($0 Local Execution)

### 1. Run the Complete Local Multi-PoP Edge Cloud & NOC Dashboard
```powershell
cargo run --release --bin aegis-cluster
```
- **Baroque NOC Control Dashboard**: open `http://127.0.0.1:8888` (fire live SQLi/XSS/LFI/Log4Shell/HTTP-Smuggling attacks, trigger Wegman–Carter M127 global cache purges, kill/restore PoPs to watch Maglev + DNS Anycast failover live!)
- **Anycast Edge Front-Door**: `http://127.0.0.1:8080` (try `/`, `/api/catalog`, `/edge/hello`, `/edge/canary`, `/dns-query`)
- **Authoritative + Ed25519 DNSSEC UDP DNS**: `127.0.0.1:5353`

### 2. Run the Automated Live Multi-PoP Smoke Test
```powershell
cargo run --release --bin aegis-cluster -- --smoke-test
```

### 3. Control a Running Cluster via `aegis-ctl`
```powershell
cargo run --release --bin aegis-ctl -- status
cargo run --release --bin aegis-ctl -- purge-tag catalog
cargo run --release --bin aegis-ctl -- kv-put canary:target v2
cargo run --release --bin aegis-ctl -- pop-toggle iad-01 false
cargo run --release --bin aegis-ctl -- dns-query app.aegis.local
```

### 4. Verify Both x86_64 ASM and Pure-Safe `#![forbid(unsafe_code)]` Builds
```powershell
cargo test --workspace
cargo test --workspace --no-default-features
cargo run --release --bin aegis-bench
```

## Honest Engineering Scope & Local-vs-Production Notes

RedeemedAegis is designed so the **entire control plane, data plane, cryptographic tunnel, DNSSEC authority, WAF, DDoS shield, cache, KV, and serverless VM run genuinely on `127.0.0.1` at $0 spend**. Compared against a global bare-metal Tier-1 CDN deployment:

1. **Anycast Routing**: Real BGP Anycast ECMP across physical colocation PoPs is simulated locally by `AnycastRouter` (`MaglevRing M=65537`) routing across 3 independent local PoP processes (`iad-01`, `lhr-01`, `nrt-01`) plus dynamic DNS Anycast record updates.
2. **Post-Quantum Layer**: The tunnel uses a **Hybrid PQ-PSK Ratchet** (`Noise_IK_25519_ChaChaPoly_SHA256` mixed with a 256-bit pre-shared post-quantum/QKD key via HKDF-SHA256 with automatic forward-secret key rotation and `rep stosb` erasure). Upgrading to interactive NIST ML-KEM-768/1024 requires swapping the static PSK seed for an ML-KEM encapsulation roundtrip.
3. **Packet Capture**: Production multi-Tbps L3/L4 SYN/UDP filtering moves the `aegis-ddos` stateless cookie & Count-Min Sketch logic into Linux XDP/eBPF NIC drivers; locally, it runs in portable userspace Rust + x86_64 inline assembly on both Windows and Linux.
4. **Audit Status**: This is an original research & portfolio systems infrastructure — not externally audited for holding production customer secrets or public TLS certificates (no paid CA/domain required locally).

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for wire format specifications (`AGT2`, `AGP1`, `AKV1`) and the bare-metal production deployment blueprint.

## License

Licensed under **GPL-3.0-only**. See [`LICENSE`](LICENSE).
