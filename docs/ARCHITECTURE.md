# RedeemedAegis: Architecture & Bare-Metal Production Blueprint

> **RedeemedAegis: future-proof infrastructure**
> *Livery: Minimalist geometric CPU charged upon an ornate Baroque shield, surmounted by an imperial crown incorporating the blazing heart of the Holy Spirit.*

This document details the internal design, assembly safety discipline, binary wire protocols, security invariants, and the 1:1 migration path from `$0` local loopback execution to a bare-metal global Anycast edge network.

---

## 1. Dual-Backend x86_64 Assembly Discipline (`aegis-asm`)

Every hand-written assembly kernel in `crates/aegis-asm/src/lib.rs` obeys strict cross-OS and safety guarantees:

1. **Zero-Unsafe Fallback Mode**: When built with `--no-default-features`, `#![cfg_attr(not(feature = "asm-accel"), forbid(unsafe_code))]` enforces zero `unsafe` across all 8 workspace crates while guaranteeing bit-identical outputs.
2. **Runtime CPUID Gating**: Every AVX2 and SSE4.2 kernel checks `std::arch::is_x86_feature_detected!(...)` before dispatch, preventing `SIGILL` on older CPUs.
3. **Cross-ABI Cleanliness (Win64 + Linux SysV)**:
   - AVX2 kernels restrict register usage to `ymm0..ymm4` (caller-saved / volatile on BOTH Windows x64 and Linux System V ABI) so zero callee-saved XMM registers spill to the stack.
   - Every AVX2 function executes `vzeroupper` before returning to eliminate AVX-to-SSE transition penalties.
   - Cycle timing uses baseline SSE2 `lfence; rdtsc` (present on every x86_64 CPU) rather than `rdtscp`.
   - Key zeroization uses `cld; rep stosb` (`secure_zero`) followed by a `SeqCst` compiler fence so LLVM cannot optimize away dead-store secret erasure.
4. **Register-Resident Mersenne Field $\mathbb{F}_{2^{127}-1}$ Multiplier (`wc_mac_m127_blocks_asm`)**:
   - Evaluates Wegman–Carter polynomial universal hashing modulo $p = 2^{127} - 1$ completely inside general-purpose x86_64 registers (`r8:r9` accumulator, `r0:r1` evaluation key, `rax`/`rdx`/`r10`/`r11` 256-bit multiply + Mersenne carry fold via `shld`/`btr`).
   - Loads 15-byte blocks + `0x01` domain-separation byte via two overlapping 64-bit loads (`[ptr]` and `[ptr + 7] >> 8 | (1 << 56)`) with zero per-block stack traffic, reaching **3.64 GB/s (2.49× faster than LLVM-optimized Rust scalar)**.

---

## 2. Binary Wire Protocols

### 2.1 Zero-Trust Origin Tunnel (`AGT2`, `crates/aegis-tunnel`)

Hidden origins never bind an inbound public port. Every origin initiates an outbound UDP session to each Edge PoP:

1. **Anti-Amplification Probe (`PT_INIT_NO_COOKIE = 0x01`)**:
   - Origin sends `>= 147` bytes (`MIN_INIT_PACKET_LEN`). Smaller packets are silently dropped.
   - Edge replies with a fixed `40`-byte `PT_COOKIE_REPLY (0x02)` containing a 16-byte stateless Wegman–Carter M127 + HMAC-SHA256 cookie (amplification factor `40 / 147 = 0.27`).
2. **Mutual Authentication (`PT_INIT_WITH_COOKIE = 0x03`, `PT_RESP = 0x04`)**:
   - Edge verifies the 16B stateless cookie in constant time (`ct_eq_16`) BEFORE allocating any Noise handshake state.
   - Origin and Edge complete `Noise_IK_25519_ChaChaPoly_SHA256`. Edge checks the origin's static X25519 public key against its zero-trust allowlist using `ct_eq_32`.
3. **Hybrid PQ-PSK Forward-Secret Ratchet (`PT_DATA = 0x05`)**:
   - Split transport keys `(k1, k2)` are mixed via HKDF-SHA256 with an out-of-band 256-bit post-quantum pre-shared key (`pq_psk`), and raw split keys are immediately wiped via `secure_zero`.
   - Every `1,000` packets (`KEY_ROTATION_PACKETS`), the cipher ratchets to a fresh epoch key and erases the retired epoch key via `secure_zero`.
   - Header (`17 bytes`: `AGT2 || ptype || sid:u32 || counter:u64`) is bound as AEAD Associated Data under `ChaCha20-Poly1305`.
4. **Live Connection Migration (`PT_PATH_CHALLENGE = 0x06`, `PT_PATH_RESPONSE = 0x07`)**:
   - If an authenticated packet arrives from a new origin UDP `SocketAddr`, the edge sends an encrypted 8-byte `PATH_CHALLENGE` to the new peer address and migrates `EdgeSession.peer` upon receiving the matching encrypted `PATH_RESPONSE`.

### 2.2 Authenticated Control-Plane Gossip (`AGP1`, `crates/aegis-tunnel`)

Cluster-wide cache purges (`PurgeUrl`, `PurgePrefix`, `PurgeTag`, `PurgeAll`), WAF mode updates (`SetWafMode`), and Edge KV writes (`KvPut`) are broadcast over UDP:

```text
"AGP1" || sender_len:u16 || sender_id || seq:u64 || timestamp_ms:u64 || op_code:u8 || op_payload || wc_m127_tag:16B
```

- Each message derives a unique 16-byte one-time pad via `HMAC-SHA256(secret[..16], "aegis-gossip-pad-v1" || sender_id || seq)` and computes the 128-bit polynomial universal-hash tag over $\mathbb{F}_{2^{127}-1}$ (`wc_mac_m127`).
- Receivers verify the tag in constant time (`ct_eq_16`) and enforce strict monotonic per-sender `seq` anti-replay rejection.

### 2.3 Sharded CAS Edge KV Snapshot (`AKV1`, `crates/aegis-kv`)

```text
"AKV1" || entry_count:u32 || [klen:u32 || key || version:u64 || expires_ms:u64 || vlen:u32 || value]* || crc32c:u32
```

Protected end-to-end by SSE4.2 hardware `crc32c`; any bit flip aborts restore before mutating live state.

---

## 3. Defense-in-Depth Request Lifecycle

1. **Strict RFC 9112 Framing (`aegis-waf`)**:
   - AVX2 `find_crlf` parses headers; simultaneous `Content-Length` + `Transfer-Encoding`, duplicate `Content-Length`, whitespace before header colons, and bare `\r`/`\n` bytes are immediately rejected (`400 Bad Request`).
2. **DDoS & Bot Shield (`aegis-ddos`)**:
   - Lock-free 4×4096 `AtomicU64` Count-Min Sketch detects volumetric floods and triggers automatic L4 IP bans.
   - Sharded hierarchical token buckets enforce global, `/24` subnet, and per-IP ceilings.
   - Behavioral bot scorer issues stateless Wegman–Carter signed `__aegis_chk` challenge cookies bound to `(client_ip, crc32c(User-Agent), expiry)`.
3. **AVX2 WAF (`aegis-waf`)**:
   - Evaluates custom IPv4 CIDR DSL rules first, then runs AVX2 `waf_first_trigger` across 11 high-signal injection bytes at `26.06 GB/s`.
   - Multi-pass canonicalizer decodes up to 3 layers of percent-encoding (`%252e%252e`), HTML entities, and BOTH elided (`UN/**/ION`) and whitespace-substituted (`1/**/UNION/**/SELECT`) SQL comment evasions.
4. **Sandboxed Workers VM (`aegis-workers`)**:
   - Executes AegisScript bytecode with strict instruction gas metering (`10,000` ops max) and memory cap (`64 KiB`), preventing CPU/RAM DoS from untrusted edge logic.
5. **Singleflight Cache & Circuit-Broken Origin Tunnel (`aegis-kv` + `aegis-tunnel`)**:
   - Concurrent cold misses coalesce onto 1 leader thread via `Condvar` (zero origin thundering herd).
   - Origin selection uses a per-PoP Maglev ring guarded by `CircuitBreaker` instances (`Closed -> Open -> HalfOpen`).

---

## 4. Mapping `$0` Local Stack -> Global Bare-Metal Production

| Layer | Local `$0` Implementation | Global Bare-Metal Production Equivalent |
| :--- | :--- | :--- |
| **Anycast Edge Ingress** | `AnycastRouter` (`MaglevRing M=65537` TCP proxy across 3 local PoPs) | BGP ECMP Anycast announcing `/24` IPv4 & `/48` IPv6 prefixes into Tier-1 transits + XDP/Maglev L4 load balancers (`AF_XDP` zero-copy) |
| **L3/L4 DDoS Filter** | Userspace `aegis-ddos` (M127 cookies + `AtomicCountMinSketch`) | Compile `aegis-ddos` stateless cookie & CMS drop maps into Linux eBPF/XDP programs running directly on 100GbE NIC RX rings |
| **TLS 1.3 & HTTP/3** | Local HTTP/1.1 + DoH + `Noise_IK` UDP | Terminate TLS 1.3 / QUIC at ingress using `rustls`/BoringSSL + ACME Let's Encrypt automated cert issuance |
| **Post-Quantum Tunnel** | `Noise_IK` + 256-bit Hybrid PQ-PSK HKDF Ratchet | Add ephemeral NIST **ML-KEM-768/1024** encapsulation alongside X25519 in `AGT2` handshake |
| **Authoritative DNSSEC** | `aegis-dns` UDP/TCP + DoH with Ed25519 `RRSIG` | Anycast UDP/TCP `:53` + HTTPS `:443/dns-query` backed by HSM-protected offline KSK and automated ZSK rollover |
| **Global Control Plane** | Local UDP `AGP1` Wegman–Carter M127 Gossip + NOC Dashboard | Geo-replicated Raft/NATS backbone with mTLS + hardware M127/HMAC frame authentication propagating purges globally in `< 150 ms` |
