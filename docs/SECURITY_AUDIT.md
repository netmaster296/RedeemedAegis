# RedeemedAegis Security Audit: Data in Transit & Data at Rest

This document records the transparent, first-principles source-code security audit performed against the initial build of **RedeemedAegis** to expose concrete weaknesses affecting **data in transit** and **data at rest**, along with every remediation implemented and verified by automated proof tests in [`crates/aegis-edge/tests/security_audit_proofs.rs`](../crates/aegis-edge/tests/security_audit_proofs.rs).

---

## Executive Summary

During internal adversarial review of v0.1, we identified **13 concrete weaknesses** (9 Data-in-Transit, 4 Data-at-Rest):
- **All 13 of 13 weaknesses have now been remediated in code** (v0.1 hardened 12/13; v0.2 added native **`rustls` TLS 1.3 ingress + HSTS + `:80` ACME HTTP-01 responder + zero-downtime cert hot-reloading** in `aegis-pop`, closing `[T-10]`!).
- Every remediation is locked down with automated proof tests in [`security_audit_proofs.rs`](../crates/aegis-edge/tests/security_audit_proofs.rs) and [`production_stack.rs`](../crates/aegis-edge/tests/production_stack.rs).

---

## Part A — Data-in-Transit Findings & Remediations

### [T-01] CRITICAL — Missing Anti-Replay Window on `AGT2` UDP Tunnel (`aegis-tunnel`)
- **Weakness Found:** `TunnelCipher::open()` decrypted UDP datagrams with `ChaCha20-Poly1305` using `(sid, ctr)` as the nonce, but did **not** track previously seen sequence numbers. A passive observer capturing a valid encrypted UDP packet could replay it indefinitely.
- **Remediation:** Implemented an **RFC 6479 256-bit sliding anti-replay window (`ReplayWindow256`)** inside `TunnelCipher::open()`. Sequence freshness is checked *before* decryption and only marked accepted *after* AEAD authentication succeeds (preventing unauthenticated packets from shifting the window).
- **Proof Test:** `transit_agt2_anti_replay_and_forward_secret_ratchet` verifies exact ciphertext replay is rejected (`replays_rejected == 1`) while legitimate out-of-order UDP delivery inside the 256-packet window succeeds once.

### [T-02] CRITICAL — Static `root_key` Retained in RAM Broke Epoch Forward Secrecy (`aegis-tunnel`)
- **Weakness Found:** `HybridRatchetKey` retained its initial `root_key` in memory for the full session lifetime and derived `HKDF(root_key, epoch)` on demand. A live RAM compromise at epoch `N` could deterministically re-derive and decrypt all previously captured epochs `0..N-1`.
- **Remediation:** Replaced static derivation with a **one-way symmetric HKDF chain ratchet** (`chain_key -> (next_chain_key, epoch_msg_key)`). Retired `chain_key` and older epoch keys are immediately scrubbed with `aegis_asm::secure_zero` (`rep stosb`), retaining at most 1 immediately preceding grace key for in-flight UDP reordering.
- **Proof Test:** `transit_agt2_anti_replay_and_forward_secret_ratchet` advances `2,010` packets across epochs `0 -> 2` and confirms an unreceived packet from epoch `0` is permanently unrecoverable.

### [T-03] HIGH — Cleartext Inter-PoP Gossip (`AGP1`) Exposed `KvPut` Secrets & Private URLs (`aegis-tunnel`)
- **Weakness Found:** `AGP1` authenticated control-plane broadcasts with Wegman–Carter M127 MACs, but transmitted `GossipOp::KvPut` values and purged URLs in cleartext UDP.
- **Remediation:** Upgraded to **`AGP2` Encrypt-then-MAC**: derives a unique per-`(sender_id, seq)` 256-bit ChaCha20 key + 96-bit nonce via HKDF-SHA256, encrypts the operation payload using hand-written **AVX2 `aegis_asm::chacha20_xor`**, then signs header + ciphertext via register-resident x86_64 ASM **Wegman–Carter M127 (`wc_mac_m127`)** verified before decryption.
- **Proof Test:** `transit_agp2_gossip_confidentiality_and_integrity` confirms zero plaintext bytes of `vault:prod_api_key` or its secret value exist anywhere in the wire frame, and rejects 1-bit tampering and replays.

### [T-04] HIGH — Tunnel Identity Bound Only to Raw Uncertified Static Keys (`aegis-tunnel` / `aegis-edge`)
- **Weakness Found:** Initial PoP and origin tunnels pinned raw X25519 keys without signed identity certificates, expiry timestamps, or rotation handovers.
- **Remediation:** Integrated **`netmaster296/newnet`** directly as the central identity & reverse-compatible transport core (`newnet_core.rs`):
  - Every PoP and hidden origin owns a real **`newnet::identity::Identity`** (`Ed25519` + `X25519`) bound by a signed **`NEWNET-CERT1`** certificate verified via `IdentityDirectory`.
  - Permanent cryptographic `NodeId` (`nn1-<sha256[..16]>`) is strictly separated from mutable network locators (`SocketAddr`), supporting zero-downtime **`NEWNET-HAND1`** key rotation and **`NewnetLegacyBridge`** (real `newnet` Wire v2 BBRv1 `GateEngine <-> ExitEngine` for unmodified legacy TCP services).
- **Proof Test:** `transit_newnet_identity_separation_handover_and_legacy_bbrv1_bridge` proves forged certs fail closed, locator migration preserves `NodeId`, forged handovers fail while signed handovers rotate keys cleanly, and live legacy TCP traffic flows over `newnet` BBRv1.

### [T-05] HIGH — Client IP Spoofing via Unauthenticated `X-Aegis-Client-IP` (`aegis-edge/src/pop.rs`)
- **Weakness Found:** `EdgePop` unconditionally trusted incoming `X-Aegis-Client-IP` headers. Any external attacker could send `X-Aegis-Client-IP: 10.0.0.1` to bypass CIDR ACLs (`/internal-admin`) and rotate spoofed IPs to evade per-IP rate limits, WAF strike bans, and IP-bound bot cookies.
- **Remediation:** Hardened `ClusterConfig::default().trust_client_ip_headers = false`. Untrusted forwarded IP headers are completely ignored in hardened mode (`peer.ip()` is authoritative).
- **Proof Test:** `at_rest_and_transit_hardened_cluster_blocks_cache_leaks_ip_spoofing_and_csrf` proves `GET /internal-admin/keys` with spoofed `X-Aegis-Client-IP: 10.0.0.1` returns **`403 Forbidden`**.

### [T-06] HIGH — Unauthenticated NOC Control-Plane CSRF via `GET` (`aegis-edge/src/dashboard.rs`)
- **Weakness Found:** State-mutating endpoints (`/api/purge`, `/api/toggle-pop`, `/api/waf-mode`, `/api/kv` writes) accepted unauthenticated `GET` requests, allowing any malicious website in the operator's browser to drain PoPs or disable the WAF via `<img src="http://127.0.0.1:8888/api/waf-mode?mode=monitor">`.
- **Remediation:** Generated a cryptographically random 32-byte ephemeral **Admin Token** at startup, verified in constant time via `aegis_asm::ct_eq_32`. All mutating routes strictly require **`POST`** (`405` on `GET`) + **`X-Aegis-Admin-Token`** (`401` if missing or invalid).
- **Proof Test:** `at_rest_and_transit_hardened_cluster_blocks_cache_leaks_ip_spoofing_and_csrf` proves `GET` mutations return `405`, missing/wrong tokens return `401`, and valid `POST` succeeds (`200`).

### [T-07] HIGH — Unbounded UDP Fragment Reassembler Memory DoS (`aegis-tunnel`)
- **Weakness Found:** `Reassembler::parts` grew without bound if an attacker sent incomplete multi-fragment headers.
- **Remediation:** Capped `Reassembler` to `64` concurrent inflight messages with a strict `5s` TTL eviction sweep.

### [T-08] MEDIUM — DNSSEC `RRSIG` Verifier Ignored Expiration Timestamps (`aegis-dns`)
- **Weakness Found:** `verify_response_rrsig()` validated the Ed25519 cryptographic signature but did not check whether `now` fell within `[inception, expiration]`, allowing indefinite replay of expired DNS answers.
- **Remediation:** Enforced `inception <= now <= expiration` inside `verify_response_rrsig` and `verify_response_rrsig_at`.
- **Proof Test:** `transit_dnssec_rrsig_rejects_expired_and_premature_replays`.

### [T-09] MEDIUM — L7 Bot Challenge Cookie Rotation Window Mismatch (`aegis-ddos`)
- **Weakness Found:** `DdosShield` issued 600-second `__aegis_chk` cookies using the 60-second L4 `CookieEngine`, causing legitimate solved cookies to expire after 120 seconds; `CookieEngine::from_seed` also set `current == previous`.
- **Remediation:** Separated `l7_cookies` (rotating on `challenge_ttl_secs`) from L4 UDP `cookies` (60s) and domain-separated `from_seed` previous keys via HMAC-SHA256.

---

## Part B — Data-at-Rest Findings & Remediations

### [R-01] CRITICAL — Plaintext Unencrypted `AKV1` Disk Snapshots (`aegis-kv`)
- **Weakness Found:** `EdgeKvStore::snapshot_bytes()` serialized all KV keys and values in raw cleartext protected only by non-cryptographic `CRC32C`. Anyone reading snapshot files could extract every secret and forge arbitrary entries.
- **Remediation:** Added **`AKV2` AEAD Encrypted-at-Rest Snapshots** (`snapshot_encrypted` / `restore_encrypted`): `ChaCha20-Poly1305` with fresh random 16B salt + random 12B nonce + HKDF-SHA256 (`aegis-kv-at-rest-v2`) + AAD header binding, immediately scrubbing intermediate plaintext & keys with `secure_zero`.
- **Proof Test:** `at_rest_akv2_encrypted_snapshots_hide_secrets_and_reject_tamper` confirms zero plaintext secret bytes appear in `AKV2` output, wrong keys fail, and single-bit tampering fails AEAD verification.

### [R-02] HIGH — Lingering Cleartext Secrets in Freed Heap RAM (`aegis-kv`)
- **Weakness Found:** Deleted/compacted KV entries and purged/evicted Edge Cache bodies were dropped via `Vec::clear()`, leaving sensitive payloads recoverable from process memory / core dumps.
- **Remediation:** Implemented `Drop` on both `KvSlot` and `CachedResponse` calling `aegis_asm::secure_zero` (`rep stosb` + `SeqCst` fence) plus explicit zeroization on `EdgeKvStore::delete()`.

### [R-03] HIGH — Shared Edge Cache Leakage of `Set-Cookie` & `Authorization` Responses (`aegis-kv` / `aegis-edge`)
- **Weakness Found:** If a misconfigured origin emitted `Set-Cookie` alongside `Cache-Control: max-age=...`, or if a client sent `Authorization: Bearer ...` on a `GET`, shared `EdgeCache` cached User A's private session/response in RAM and could serve it to User B (Web Cache Deception).
- **Remediation:** `EdgeCache::get_or_fetch` hard-refuses storing any response carrying a `Set-Cookie` header, and `EdgePop` bypasses shared cache completely whenever a request includes an `Authorization` header.
- **Proof Test:** `at_rest_and_transit_hardened_cluster_blocks_cache_leaks_ip_spoofing_and_csrf` proves both `/api/private-session` (`Set-Cookie`) and authenticated `Authorization` requests return `X-Aegis-Cache: BYPASS` with unique per-user payloads.

---

## Part C — Client-to-Edge TLS 1.3 Closure & Future Bare-Metal Roadmap

### [T-10] REMEDIATED IN v0.2 — Native TLS 1.3 (`rustls`) + ACME HTTP-01 + HSTS (`aegis-pop`, `tls.rs`)
- **Initial State (v0.1):** Local loopback demo (`aegis-cluster`) served plaintext HTTP/1.1 on `127.0.0.1:8080` so developers needed zero certs locally.
- **Remediation (v0.2):** Implemented native **`rustls` TLS 1.3** termination (`EdgePop::attach_tls_listener` + `TlsManager`) with automatic HSTS (`Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`), zero-downtime PEM certificate hot-reloading, `:80` **ACME HTTP-01** challenge responder + `301` HTTPS redirector, and `rcgen` dev cert generation.
- **Proof Test:** `production_tls13_keepalive_real_upstream_origin_and_acme_redirect` proves live TLS 1.3 negotiation, HSTS, 4 persistent HTTP/1.1 Keep-Alive requests on one TLS socket, and `:80` ACME/redirect behavior.

---

## Part D — v0.3 Multi-Domain, Streaming & Production Migration Audit (`[M-01]`–`[M-10]`)

During adversarial red-teaming of the v0.3 multi-domain SNI, per-host vhosts, zero-RAM streaming, `PT_NACK` recovery, and `guerrillacite.com` Cloudflare-exit stack, we identified **10 additional concrete security issues** across RedeemedAegis and the migration stack — **all 10 remediated immediately in code** and verified by automated proof tests.

| ID | Severity | Surface | Weakness Found (Observed) | Remediation Implemented | Proof Test |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **`[M-01]`** | **HIGH** | `aegis-edge/src/pop.rs` | `waf_bypass_paths` used raw `starts_with` prefix matching without checking query strings or traversal sequences (`/webhooks/stripe_evil`, `/webhooks/stripe/../admin`, `/webhooks/stripe?q=UNION SELECT` bypassed WAF). | Restricted `waf_bypass_paths` to **exact path match ONLY**, empty query string, and zero traversal/separator tokens (`..`, `%2e`, `%2f`, `%5c`, `%00`, `\`, `//`). | `audit_v03_blocks_waf_bypass_prefix_smuggling_unknown_hosts_open_redirects_and_hidden_file_leaks` |
| **`[M-02]`** | **HIGH** | `pop.rs`, `tls.rs`, `aegis-tunnel` | Unbounded `thread::spawn` on TCP accept (`:80`, `:443`) and tunnel `PT_DATA` dispatch enabled low-bandwidth connection/thread-exhaustion DoS and TLS handshake slowloris. | Added atomic RAII concurrency caps (`MAX_CONCURRENT_CONNS = 1024`, `MAX_ACME_CONNS = 256`, `MAX_ORIGIN_WORKERS = 128`) and a strict **5s TLS handshake timeout** (`complete_io`) before widening streaming timeouts. | `production_multidomain_sni_vhosts_streaming_range_redirects_and_headers` |
| **`[M-03]`** | **HIGH** | `tls.rs`, `pop.rs` | Empty/invalid sanitized `Host` header on `:80` (`Host: !!!`) with `GET //evil.com` could produce `Location: https:////evil.com`; `write_http` did not strip CR/LF from dynamic upstream headers. | Return `400 Bad Request` on empty/leading-dot/dash `Host`, strip all ASCII control chars + `\`, collapse leading `//` → `/`, and drop any header name/value containing CR/LF/NUL in `write_http`. | `audit_v03_blocks_waf_bypass_prefix_smuggling_unknown_hosts_open_redirects_and_hidden_file_leaks` |
| **`[M-04]`** | **HIGH** | `pop.rs`, `config.rs`, `aegis-pop.rs` | Requests with unknown/raw-IP `Host` headers fell through to the origin tunnel and polluted the shared `EdgeCache`. | Added `reject_unknown_hosts` (enabled automatically whenever `[vhost.*]` is configured) returning **`421 Misdirected Request`** before WAF/Cache/Tunnel. | `audit_v03_blocks_waf_bypass_prefix_smuggling_unknown_hosts_open_redirects_and_hidden_file_leaks` |
| **`[M-05]`** | **HIGH** | `origin_proxy.rs` | Case-sensitive `_headers` check leaked `/_HEADERS` on Windows/macOS; Windows NTFS ADS (`/_headers::$DATA`) and encoded traversal (`%2e%2e`) were not rejected; `//index.html` bypassed path-scoped `_headers`. | Case-insensitive hidden-file checks on both request segments and canonical `file_name()`, reject `:` / `%2e` / `%2f` / `%5c` / `%00` / `\`, and normalize `//` before `_headers` rule matching. | `audit_v03_blocks_waf_bypass_prefix_smuggling_unknown_hosts_open_redirects_and_hidden_file_leaks` |
| **`[M-06]`** | **HIGH** | `guerrillacite/billing` | Chunked POST requests without `Content-Length` buffered fully into Python RAM before size check (`OOM DoS`). | Replaced `request.body()` with streaming `_read_bounded_body(request, max_bytes)` aborting immediately with `413`. | `test_security_audit_bounded_body_ipv6_slash64_ratelimit_and_admin_validation` |
| **`[M-07]`** | **MEDIUM** | `guerrillacite/billing` | Default SQLite `DELETE` journal caused lock contention (`database is locked`) under multi-worker Uvicorn load. | Enabled `PRAGMA journal_mode=WAL`, `synchronous=FULL`, `busy_timeout=15000`, `timeout=30.0`, and `0600` file mode on POSIX. | `test_security_audit_bounded_body_ipv6_slash64_ratelimit_and_admin_validation` |
| **`[M-08]`** | **MEDIUM** | `aegis-tunnel/src/lib.rs` | `PT_NACK` allowed up to 64 indices (including duplicates) with no per-message resend cap, and `RecentTxCache` had no byte ceiling. | Deduplicated `PT_NACK` indices, capped to `16` per packet, enforced `NACK_MAX_RESENDS_PER_MSG = 4`, and capped `RecentTxCache` total memory to `8 MiB`. | `cargo test -p aegis-tunnel` |
| **`[M-09]`** | **MEDIUM** | `aegis-edge/src/config.rs` | `pop.key`, `origin.key`, and `privkey.pem` were created using default umask (`0644` on many Linux systems). | Created private key files atomically with `OpenOptionsExt::mode(0o600)` on Unix. | `production_static_dir_server_and_persistent_guerrillacite_bundle` |
| **`[M-10]`** | **MEDIUM** | `guerrillacite` billing & deploy | IPv6 `/64` host-ID rotation bypassed per-IP rate limits; unbounded `seats`/`days` caused `500 OverflowError`; Docker origin used `network_mode: host`; `publish_aegis.ps1` did not regex-validate manifest filenames. | Normalized IPv6 rate-limit keys by `/64`, bounded `seats` (`1..=500`) & `days` (`1..=3650`), isolated Docker origin to `network_mode: service:guerrillacite-billing` with `cap_drop: ALL`, added `shred -u origin.key` reminder on Edge VPS, and enforced strict `^[A-Za-z0-9._-]+\.exe$` + Ed25519 manifest check in `publish_aegis.ps1`. | `test_security_audit_bounded_body_ipv6_slash64_ratelimit_and_admin_validation` |

### Remaining Bare-Metal / Enterprise Milestones
- Interactive **NIST ML-KEM-768/1024** encapsulation replacing static PQ-PSK seed distribution
- Linux **XDP/eBPF** NIC-level execution of `aegis-ddos` stateless cookies & Count-Min Sketch
- HSM-backed offline DNSSEC KSK + automated ZSK rotation
- Independent third-party cryptographic audit prior to holding regulated customer production data

---

## Part E — v0.4 External Penetration Test Remediations (`[F5]`, `[F9]`–`[F14]`)

Following an owner-authorized external penetration test against a live `aegis-pop` edge deployment, **all edge-layer weaknesses identified in RedeemedAegis were remediated in code** and verified in `audit_v04_external_pentest_remediations_f5_f9_f10_f11_f12_f13_f14`:

| Finding | Severity | Surface | Weakness Found (Observed Live) | Remediation Implemented | Proof Test |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **`[F5]`** | **LOW** | `pop.rs`, `origin_proxy.rs`, `config.rs` | `X-Aegis-PoP`, `X-Aegis-NodeId`, `X-Aegis-Cache`, and upstream `Server` headers disclosed internal topology (`us-home-standby`, `uvicorn`) on every public response. | Added `expose_debug_headers` (hardened default **`false`**) stripping all `X-Aegis-*`, `Server`, and `X-Powered-By` headers on public responses (proxied and direct-stream). Authorized probes with HMAC `X-Aegis-Internal-Auth` retain visibility. | `audit_v04_external_pentest_remediations_*` |
| **`[F9]`** | **LOW** | `pop.rs` | Built-in `/_aegis/health` answered `200` with PoP ID and region publicly on every direct-PoP SNI. | Strictly gated `/_aegis/health` behind constant-time HMAC-SHA256 `X-Aegis-Internal-Auth` (±60s replay window). Unauthenticated probes fall through silently (`404`/`421`). | `audit_v04_external_pentest_remediations_*` |
| **`[F10]`** | **INFO** | `pop.rs`, `origin_proxy.rs` | WAF `403` body & headers leaked rule IDs, score, and PoP ID (signature oracle); L4/429/400/502 error bodies leaked ban timers, scopes, parser enums, and origin IDs. | Replaced all public block/error bodies with generic non-oracle JSON (`{"error":"forbidden"}`, `{"error":"bad_request"}`, `{"error":"rate_limited"}`, `{"error":"bad_gateway"}`); full rule IDs & scores logged server-side only (including sub-threshold `WAF_DETECT` events and `via=cf\|direct` ingress markers). | `audit_v04_external_pentest_remediations_*` |
| **`[F11]`** | **INFO** | `aegis-ddos/src/lib.rs`, `pop.rs` | Challenge HTML printed a ready-to-use `Cookie: __aegis_chk=<token>` replay string verbatim (`X-Aegis-Challenge` header too), had 600s TTL, and was not bound to `Host` or path class. | Replaced instant token handout with **client-side SHA-256 Proof-of-Work** (`16` leading zero bits default, `120s` TTL), bound tokens to `(client_ip, ua_crc32c, host_crc32c, path_class_crc32c, expiry)`, removed verbatim `Retry with header:` text & public `X-Aegis-Challenge` header, and added `Secure` flag on TLS. | `audit_v04_external_pentest_remediations_*`, `bot_challenge_issue_and_pass_roundtrip`, `e2e_gauntlet.rs` |
| **`[F12]`** | **INFO** | `aegis-waf/src/lib.rs` | Canonicalizer ran only 3 URL-decode passes followed by 7 static HTML entities (missing fixpoint interleaved URL/entity/numeric/backslash decoding); signatures missed low-score SQLi tautologies (`'='1`, `' OR 'a'='a`, `'or'1'='1`, `admin'--`) and non-Jinja SSTI (`${7*7}`, `#{7*7}`, `<%=`, `*{7*7}`, `__class__`). | Upgraded `canonicalize_for_waf_detailed` to a **10-round fixpoint canonicalizer** (URL + full named/decimal/hex HTML entities + `\xHH`/`\uHHHH` escapes + multi-layer obfuscation scoring `AEGIS-OBF-001/002`), plus structural SQLi tautology (`AEGIS-SQLI-TAUT`), EL/SSTI (`AEGIS-SSTI-EL`), and expanded OWASP signatures. | `waf_catches_all_owasp_vectors_*`, `audit_v04_external_pentest_remediations_*` |
| **`[F13]`** | **INFO** | `pop.rs`, `aegis-dns`, `config.rs`, `Dockerfile` | DoH `/dns-query` was unconditionally enabled even with zero loaded zones; `PopConfig` defaulted `dns_udp_bind` to `0.0.0.0:5353`; `Dockerfile` exposed `5353`. | Disabled `/dns-query` unless `enable_doh = true` **AND** `DnsEngine::has_loaded_zone()` is true; defaulted `dns_udp_bind`/`dns_tcp_bind` to `""`; removed `5353` from `Dockerfile` `EXPOSE`. | `audit_v04_external_pentest_remediations_*` |
| **`[F14]`** | **HARDENING** | `pop.rs`, `origin_proxy.rs` | Preserve anti-smuggling, TLS >=1.2, strict vhost binding, XSS-safe challenge redirect, and cache safety — plus prevent cross-vhost TLS SNI domain fronting & proxy `TRACE`/`CONNECT`. | Enforced **TLS SNI ↔ vhost binding** (`421 Misdirected Request` on cross-vhost SNI/Host mismatch), blocked `TRACE`/`CONNECT` (`405`), and served confined custom `404.html` with `_headers` in `serve_static_dir` (`[F6]`). | `audit_v04_external_pentest_remediations_*` |
