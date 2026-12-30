//! Zero-Trust Origin Tunnel, Maglev Consistent Hashing, Circuit Breaker &
//! Wegman-Carter M127 Authenticated Control-Plane Gossip.
//!
//! 1. **`MaglevRing`**: Google/Cloudflare O(1) permutation consistent hash table
//!    (`M = 65537` prime) using SSE4.2 `crc32c` + `fnv1a_64`.
//! 2. **`CircuitBreaker`**: Closed -> Open -> HalfOpen automatic failover guard.
//! 3. **Zero-Trust Outbound Origin Tunnel (`TunnelEdge` / `TunnelOrigin`)**:
//!    - `AGT2` UDP wire protocol inspired by `newnet`.
//!    - Enforces 16-byte stateless return-routability cookie (`40 / 147 = 0.27`
//!      anti-amplification) BEFORE allocating Noise state.
//!    - Mutual authentication via `Noise_IK_25519_ChaChaPoly_SHA256`.
//!    - **Hybrid PQ-PSK Ratchet**: mixes a 32-byte post-quantum pre-shared key
//!      via HKDF-SHA256 and ratchets transport keys forward every `ROTATE_EVERY`
//!      packets, wiping retired keys with `aegis_asm::secure_zero`.
//!    - Supports live **Connection Migration** (`PATH_CHALLENGE`/`PATH_RESPONSE`)
//!      when an origin shifts IP/port.
//! 4. **Authenticated Inter-PoP Gossip (`GossipAuth`)**:
//!    - Signs cluster-wide cache purges & WAF policy updates via x86_64 ASM
//!      Wegman-Carter $\mathbb{F}_{2^{127}-1}$ MAC (`wc_mac_m127`) + monotonic
//!      sequence anti-replay verified in constant time (`ct_eq_16`).

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub mod newnet_core;
pub use newnet_core::{compute_node_id, IdentityDirectory, IdentityRecord, NewnetIdentity, NewnetLegacyBridge};

use aegis_asm::{chacha20_xor, crc32c, ct_eq_16, fnv1a_64, secure_zero, wc_mac_m127};
use aegis_ddos::{CookieEngine, MIN_INIT_PACKET_LEN};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

// =========================================================================
// 1. Maglev Consistent Hash Ring (Prime M = 65537, O(1) lookup)
// =========================================================================

pub const MAGLEV_TABLE_SIZE: usize = 65_537;

#[derive(Clone, Debug)]
pub struct MaglevRing {
    backends: Vec<String>,
    lookup: Vec<u16>,
    table_size: usize,
}

impl MaglevRing {
    pub fn new(backends: Vec<String>) -> Self {
        Self::with_table_size(backends, MAGLEV_TABLE_SIZE)
    }

    pub fn with_table_size(mut backends: Vec<String>, table_size: usize) -> Self {
        backends.sort();
        backends.dedup();
        let mut ring = Self {
            backends,
            lookup: Vec::new(),
            table_size,
        };
        ring.rebuild();
        ring
    }

    pub fn set_backends(&mut self, mut backends: Vec<String>) {
        backends.sort();
        backends.dedup();
        if backends != self.backends {
            self.backends = backends;
            self.rebuild();
        }
    }

    pub fn backends(&self) -> &[String] {
        &self.backends
    }

    fn rebuild(&mut self) {
        let n = self.backends.len();
        let m = self.table_size;
        if n == 0 {
            self.lookup.clear();
            return;
        }
        let mut offsets = Vec::with_capacity(n);
        let mut skips = Vec::with_capacity(n);
        for b in &self.backends {
            let h1 = crc32c(b.as_bytes()) as usize;
            let h2 = fnv1a_64(b.as_bytes()) as usize;
            offsets.push(h1 % m);
            skips.push((h2 % (m - 1)) + 1);
        }
        let mut next = vec![0usize; n];
        let mut entry = vec![u16::MAX; m];
        let mut filled = 0usize;

        while filled < m {
            for i in 0..n {
                let mut c = (offsets[i] + next[i] * skips[i]) % m;
                while entry[c] != u16::MAX {
                    next[i] += 1;
                    c = (offsets[i] + next[i] * skips[i]) % m;
                }
                entry[c] = i as u16;
                next[i] += 1;
                filled += 1;
                if filled == m {
                    break;
                }
            }
        }
        self.lookup = entry;
    }

    /// O(1) consistent lookup for a flow tuple (e.g. client IP + Host).
    #[inline]
    pub fn lookup(&self, key: &[u8]) -> Option<&str> {
        if self.backends.is_empty() || self.lookup.is_empty() {
            return None;
        }
        let slot = (crc32c(key) as usize) % self.table_size;
        let idx = self.lookup[slot] as usize;
        self.backends.get(idx).map(|s| s.as_str())
    }
}

// =========================================================================
// 2. Circuit Breaker (Closed -> Open -> HalfOpen)
// =========================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

pub struct CircuitBreaker {
    failure_threshold: u32,
    cooldown: Duration,
    state: Mutex<CbInner>,
}

struct CbInner {
    state: CircuitState,
    consecutive_failures: u32,
    opened_at: Option<Instant>,
}

impl CircuitBreaker {
    pub fn new(failure_threshold: u32, cooldown: Duration) -> Self {
        Self {
            failure_threshold: failure_threshold.max(1),
            cooldown,
            state: Mutex::new(CbInner {
                state: CircuitState::Closed,
                consecutive_failures: 0,
                opened_at: None,
            }),
        }
    }

    pub fn allow_request(&self) -> bool {
        let mut g = self.state.lock().unwrap();
        match g.state {
            CircuitState::Closed | CircuitState::HalfOpen => true,
            CircuitState::Open => {
                if let Some(t) = g.opened_at {
                    if t.elapsed() >= self.cooldown {
                        g.state = CircuitState::HalfOpen;
                        return true;
                    }
                }
                false
            }
        }
    }

    pub fn record_success(&self) {
        let mut g = self.state.lock().unwrap();
        g.state = CircuitState::Closed;
        g.consecutive_failures = 0;
        g.opened_at = None;
    }

    pub fn record_failure(&self) {
        let mut g = self.state.lock().unwrap();
        g.consecutive_failures += 1;
        if g.consecutive_failures >= self.failure_threshold || g.state == CircuitState::HalfOpen {
            g.state = CircuitState::Open;
            g.opened_at = Some(Instant::now());
        }
    }

    pub fn state(&self) -> CircuitState {
        self.state.lock().unwrap().state
    }
}

// =========================================================================
// 3. Wegman-Carter M127 Authenticated Inter-PoP Control-Plane Gossip
// =========================================================================

const GOSSIP_MAGIC: &[u8; 4] = b"AGP2";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GossipOp {
    PurgeUrl(String),
    PurgePrefix(String),
    PurgeTag(String),
    PurgeAll,
    SetWafMode(String),
    KvPut { key: String, value: Vec<u8> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GossipMessage {
    pub sender_id: String,
    pub seq: u64,
    pub timestamp_ms: u64,
    pub op: GossipOp,
}

/// Encrypted & Authenticated Inter-PoP Control-Plane Gossip (`AGP2`, Encrypt-then-MAC).
///
/// - Confidentiality: Encrypts gossip op payloads (`KvPut` secrets, private URLs)
///   using hand-written **AVX2 `aegis_asm::chacha20_xor`** with a per-`(sender, seq)`
///   HKDF-SHA256 derived 256-bit key & 96-bit nonce.
/// - Integrity & Authenticity: Signs header + ciphertext with hand-written
///   register-resident x86_64 ASM **Wegman-Carter $\mathbb{F}_{2^{127}-1}$ MAC**
///   (`wc_mac_m127`), verified in constant time (`ct_eq_16`) with strict per-sender
///   monotonic sequence anti-replay.
pub struct GossipAuth {
    secret: [u8; 32],
    last_seq_by_sender: Mutex<HashMap<String, u64>>,
    verified_ok: AtomicU64,
    rejected: AtomicU64,
}

impl Drop for GossipAuth {
    fn drop(&mut self) {
        secure_zero(&mut self.secret);
    }
}

impl GossipAuth {
    pub fn new(cluster_secret: [u8; 32]) -> Self {
        Self {
            secret: cluster_secret,
            last_seq_by_sender: Mutex::new(HashMap::new()),
            verified_ok: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
        }
    }

    fn derive_stream_key_nonce(&self, sender: &str, seq: u64) -> ([u8; 32], [u8; 12]) {
        let mut salt = Vec::with_capacity(sender.len() + 8);
        salt.extend_from_slice(sender.as_bytes());
        salt.extend_from_slice(&seq.to_le_bytes());
        let hk = Hkdf::<Sha256>::new(Some(&salt), &self.secret);
        let mut okm = [0u8; 44];
        hk.expand(b"aegis-agp2-chacha20-enc", &mut okm)
            .expect("hkdf agp2");
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 12];
        key.copy_from_slice(&okm[..32]);
        nonce.copy_from_slice(&okm[32..44]);
        secure_zero(&mut okm);
        (key, nonce)
    }

    fn compute_mac(&self, sender: &str, seq: u64, auth_data: &[u8]) -> [u8; 16] {
        // Per-(sender, seq) one-time pad derived via HMAC-SHA256, combined with
        // register-resident x86_64 ASM Wegman-Carter M127 universal hash!
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.secret[..16]).expect("hmac");
        mac.update(b"aegis-gossip-pad-v2");
        mac.update(sender.as_bytes());
        mac.update(&seq.to_le_bytes());
        let digest = mac.finalize().into_bytes();
        let mut pad = [0u8; 16];
        pad.copy_from_slice(&digest[..16]);

        let mut key_r = [0u8; 16];
        key_r.copy_from_slice(&self.secret[16..32]);
        wc_mac_m127(&key_r, &pad, auth_data)
    }

    pub fn sign(&self, msg: &GossipMessage) -> Vec<u8> {
        let mut header = Vec::with_capacity(64);
        header.extend_from_slice(GOSSIP_MAGIC);
        header.extend_from_slice(&(msg.sender_id.len() as u16).to_le_bytes());
        header.extend_from_slice(msg.sender_id.as_bytes());
        header.extend_from_slice(&msg.seq.to_le_bytes());
        header.extend_from_slice(&msg.timestamp_ms.to_le_bytes());

        let mut op_plain = Vec::with_capacity(64);
        match &msg.op {
            GossipOp::PurgeUrl(u) => {
                op_plain.push(1);
                op_plain.extend_from_slice(&(u.len() as u32).to_le_bytes());
                op_plain.extend_from_slice(u.as_bytes());
            }
            GossipOp::PurgePrefix(p) => {
                op_plain.push(2);
                op_plain.extend_from_slice(&(p.len() as u32).to_le_bytes());
                op_plain.extend_from_slice(p.as_bytes());
            }
            GossipOp::PurgeTag(t) => {
                op_plain.push(3);
                op_plain.extend_from_slice(&(t.len() as u32).to_le_bytes());
                op_plain.extend_from_slice(t.as_bytes());
            }
            GossipOp::PurgeAll => {
                op_plain.push(4);
            }
            GossipOp::SetWafMode(m) => {
                op_plain.push(5);
                op_plain.extend_from_slice(&(m.len() as u32).to_le_bytes());
                op_plain.extend_from_slice(m.as_bytes());
            }
            GossipOp::KvPut { key, value } => {
                op_plain.push(6);
                op_plain.extend_from_slice(&(key.len() as u32).to_le_bytes());
                op_plain.extend_from_slice(key.as_bytes());
                op_plain.extend_from_slice(&(value.len() as u32).to_le_bytes());
                op_plain.extend_from_slice(value);
            }
        }

        // Encrypt op payload with AVX2 ChaCha20 before authenticating (Encrypt-then-MAC)
        let (mut enc_key, nonce) = self.derive_stream_key_nonce(&msg.sender_id, msg.seq);
        chacha20_xor(&enc_key, 1, &nonce, &mut op_plain);
        secure_zero(&mut enc_key);

        let mut frame = header;
        frame.extend_from_slice(&op_plain);
        let tag = self.compute_mac(&msg.sender_id, msg.seq, &frame);
        frame.extend_from_slice(&tag);
        frame
    }

    pub fn verify_and_decode(&self, packet: &[u8]) -> Result<GossipMessage, &'static str> {
        if packet.len() < 4 + 2 + 8 + 8 + 1 + 16 || &packet[..4] != GOSSIP_MAGIC {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            return Err("invalid AGP2 gossip header");
        }
        let body = &packet[..packet.len() - 16];
        let mut got_tag = [0u8; 16];
        got_tag.copy_from_slice(&packet[packet.len() - 16..]);

        let mut pos = 4usize;
        let slen = u16::from_le_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        if pos + slen + 17 > body.len() {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            return Err("truncated sender");
        }
        let sender_id = std::str::from_utf8(&body[pos..pos + slen])
            .map_err(|_| "bad utf8 sender")?
            .to_string();
        pos += slen;
        let seq = u64::from_le_bytes(body[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let timestamp_ms = u64::from_le_bytes(body[pos..pos + 8].try_into().unwrap());
        pos += 8;

        // 1) Verify Wegman-Carter M127 MAC BEFORE decrypting (Encrypt-then-MAC!)
        let expected = self.compute_mac(&sender_id, seq, body);
        if !ct_eq_16(&got_tag, &expected) {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            return Err("Wegman-Carter M127 MAC verification failed");
        }

        // 2) Strict monotonic sequence anti-replay per sender
        {
            let mut map = self.last_seq_by_sender.lock().unwrap();
            let last = map.entry(sender_id.clone()).or_insert(0);
            if seq <= *last {
                self.rejected.fetch_add(1, Ordering::Relaxed);
                return Err("replayed gossip sequence");
            }
            *last = seq;
        }

        // 3) Decrypt verified op ciphertext via AVX2 ChaCha20
        let mut plain = body[pos..].to_vec();
        let (mut enc_key, nonce) = self.derive_stream_key_nonce(&sender_id, seq);
        chacha20_xor(&enc_key, 1, &nonce, &mut plain);
        secure_zero(&mut enc_key);

        let mut ppos = 0usize;
        let op_code = plain[ppos];
        ppos += 1;
        let read_str = |p: &mut usize| -> Result<String, &'static str> {
            if *p + 4 > plain.len() {
                return Err("truncated op len");
            }
            let n = u32::from_le_bytes(plain[*p..*p + 4].try_into().unwrap()) as usize;
            *p += 4;
            if *p + n > plain.len() {
                return Err("truncated op bytes");
            }
            let s = std::str::from_utf8(&plain[*p..*p + n])
                .map_err(|_| "bad utf8 op")?
                .to_string();
            *p += n;
            Ok(s)
        };
        let op = match op_code {
            1 => GossipOp::PurgeUrl(read_str(&mut ppos)?),
            2 => GossipOp::PurgePrefix(read_str(&mut ppos)?),
            3 => GossipOp::PurgeTag(read_str(&mut ppos)?),
            4 => GossipOp::PurgeAll,
            5 => GossipOp::SetWafMode(read_str(&mut ppos)?),
            6 => {
                let key = read_str(&mut ppos)?;
                if ppos + 4 > plain.len() {
                    return Err("truncated kv val len");
                }
                let vlen = u32::from_le_bytes(plain[ppos..ppos + 4].try_into().unwrap()) as usize;
                ppos += 4;
                if ppos + vlen > plain.len() {
                    return Err("truncated kv val");
                }
                let value = plain[ppos..ppos + vlen].to_vec();
                GossipOp::KvPut { key, value }
            }
            _ => {
                secure_zero(&mut plain);
                return Err("unknown gossip op");
            }
        };
        secure_zero(&mut plain);

        self.verified_ok.fetch_add(1, Ordering::Relaxed);
        Ok(GossipMessage {
            sender_id,
            seq,
            timestamp_ms,
            op,
        })
    }

    pub fn stats(&self) -> (u64, u64) {
        (
            self.verified_ok.load(Ordering::Relaxed),
            self.rejected.load(Ordering::Relaxed),
        )
    }
}

// =========================================================================
// 4. Zero-Trust Noise_IK + Hybrid PQ-PSK Ratcheting Origin Tunnel (`AGT2`)
// =========================================================================

const TUNNEL_MAGIC: &[u8; 4] = b"AGT2";
const NOISE_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_SHA256";
const KEY_ROTATION_PACKETS: u64 = 1000;
const MAX_UDP_FRAG_PAYLOAD: usize = 1100;

const PT_INIT_NO_COOKIE: u8 = 0x01;
const PT_COOKIE_REPLY: u8 = 0x02;
const PT_INIT_WITH_COOKIE: u8 = 0x03;
const PT_RESP: u8 = 0x04;
const PT_DATA: u8 = 0x05;
const PT_PATH_CHALLENGE: u8 = 0x06;
const PT_PATH_RESPONSE: u8 = 0x07;
const PT_PING: u8 = 0x08;
const PT_PONG: u8 = 0x09;
const PT_NACK: u8 = 0x0A;

#[derive(Clone)]
pub struct TunnelKeypair {
    pub private: [u8; 32],
    pub public: [u8; 32],
}

impl Drop for TunnelKeypair {
    fn drop(&mut self) {
        secure_zero(&mut self.private);
    }
}

impl TunnelKeypair {
    pub fn generate() -> Self {
        let kp = snow::Builder::new(NOISE_PATTERN.parse().unwrap())
            .generate_keypair()
            .expect("x25519 keygen");
        let mut private = [0u8; 32];
        let mut public = [0u8; 32];
        private.copy_from_slice(&kp.private);
        public.copy_from_slice(&kp.public);
        Self { private, public }
    }

    /// Derive the Noise_IK X25519 keypair directly from a certified `newnet::identity::Identity`,
    /// binding tunnel sessions to the node's permanent Ed25519-certified `NodeId`!
    pub fn from_newnet_identity(id: &NewnetIdentity) -> Self {
        Self {
            private: id.x25519_priv(),
            public: id.x25519_pub(),
        }
    }
}

/// RFC 6479 256-bit sliding anti-replay window for UDP datagrams.
#[derive(Clone, Debug)]
pub struct ReplayWindow256 {
    initialized: bool,
    highest: u64,
    bitmap: [u64; 4], // 256-bit sliding window covering [highest - 255 .. highest]
}

impl Default for ReplayWindow256 {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow256 {
    pub fn new() -> Self {
        Self {
            initialized: false,
            highest: 0,
            bitmap: [0u64; 4],
        }
    }

    /// Check whether `seq` is fresh without mutating state (call before AEAD open
    /// so unauthenticated garbage cannot advance the window!).
    pub fn check_fresh(&self, seq: u64) -> bool {
        if !self.initialized {
            return true;
        }
        if seq > self.highest {
            return true;
        }
        let diff = self.highest - seq;
        if diff >= 256 {
            return false;
        }
        let word = (diff >> 6) as usize;
        let bit = diff & 63;
        ((self.bitmap[word] >> bit) & 1) == 0
    }

    /// Mark `seq` as accepted AFTER AEAD tag verification succeeds!
    pub fn mark_accepted(&mut self, seq: u64) {
        if !self.initialized {
            self.initialized = true;
            self.highest = seq;
            self.bitmap = [1, 0, 0, 0];
            return;
        }
        if seq > self.highest {
            let shift = (seq - self.highest) as usize;
            if shift >= 256 {
                self.bitmap = [1, 0, 0, 0];
            } else {
                let word_shift = shift >> 6;
                let bit_shift = shift & 63;
                let mut next = [0u64; 4];
                for i in 0..4 {
                    if i + word_shift < 4 {
                        next[i + word_shift] |= self.bitmap[i] << bit_shift;
                        if bit_shift > 0 && i + word_shift + 1 < 4 {
                            next[i + word_shift + 1] |= self.bitmap[i] >> (64 - bit_shift);
                        }
                    }
                }
                next[0] |= 1;
                self.bitmap = next;
            }
            self.highest = seq;
        } else {
            let diff = self.highest - seq;
            if diff < 256 {
                let word = (diff >> 6) as usize;
                let bit = diff & 63;
                self.bitmap[word] |= 1u64 << bit;
            }
        }
    }
}

/// True forward-secret one-way symmetric KDF chain ratchet (NO static `root_key`
/// retained in memory!).
///
/// Each epoch step derives `(next_chain_key, epoch_msg_key) = HKDF(chain_key, "step")`
/// and immediately scrubs the retired `chain_key` and prior epoch key with
/// `aegis_asm::secure_zero` (`rep stosb`). Even a full live RAM compromise at epoch N
/// cannot recover keys for epochs `< N - 1`!
struct HybridRatchetKey {
    chain_key: [u8; 32],
    cur_epoch: u64,
    epoch_key: [u8; 32],
    /// Single bounded grace key for immediately preceding epoch (handles in-flight
    /// UDP reordering across an epoch boundary; wiped on the next ratchet step).
    prev_epoch_key: Option<(u64, [u8; 32])>,
}

impl Drop for HybridRatchetKey {
    fn drop(&mut self) {
        secure_zero(&mut self.chain_key);
        secure_zero(&mut self.epoch_key);
        if let Some((_, ref mut k)) = self.prev_epoch_key {
            secure_zero(k);
        }
    }
}

impl HybridRatchetKey {
    fn new(noise_key: &[u8], pq_psk: &[u8; 32], label: &[u8]) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(pq_psk), noise_key);
        let mut init_chain = [0u8; 32];
        hk.expand(label, &mut init_chain).expect("hkdf chain init");
        let (next_chain, epoch0) = Self::kdf_step(&init_chain, 0);
        secure_zero(&mut init_chain);
        Self {
            chain_key: next_chain,
            cur_epoch: 0,
            epoch_key: epoch0,
            prev_epoch_key: None,
        }
    }

    fn kdf_step(chain: &[u8; 32], epoch: u64) -> ([u8; 32], [u8; 32]) {
        let hk = Hkdf::<Sha256>::new(Some(&epoch.to_le_bytes()), chain);
        let mut okm = [0u8; 64];
        hk.expand(b"aegis-pq-forward-ratchet-v2", &mut okm)
            .expect("hkdf ratchet step");
        let mut next_chain = [0u8; 32];
        let mut msg_key = [0u8; 32];
        next_chain.copy_from_slice(&okm[..32]);
        msg_key.copy_from_slice(&okm[32..64]);
        secure_zero(&mut okm);
        (next_chain, msg_key)
    }

    fn key_for_epoch(&mut self, epoch: u64) -> Result<([u8; 32], bool), &'static str> {
        if epoch == self.cur_epoch {
            return Ok((self.epoch_key, false));
        }
        if epoch > self.cur_epoch {
            let steps = epoch - self.cur_epoch;
            if steps > 64 {
                return Err("epoch jump exceeds forward-ratchet bound");
            }
            for _ in 0..steps {
                let next_ep = self.cur_epoch + 1;
                let (next_chain, next_msg) = Self::kdf_step(&self.chain_key, next_ep);
                // Scrub retired chain key & older-than-prev grace key immediately!
                secure_zero(&mut self.chain_key);
                if let Some((_, ref mut old_prev)) = self.prev_epoch_key {
                    secure_zero(old_prev);
                }
                self.prev_epoch_key = Some((self.cur_epoch, self.epoch_key));
                self.chain_key = next_chain;
                self.epoch_key = next_msg;
                self.cur_epoch = next_ep;
            }
            return Ok((self.epoch_key, true));
        }
        // Only the immediately preceding epoch grace key is kept; older epochs are
        // permanently unrecoverable (true forward secrecy!).
        if let Some((pe, pk)) = self.prev_epoch_key {
            if pe == epoch {
                return Ok((pk, false));
            }
        }
        Err("expired epoch key erased by forward-secret ratchet")
    }
}

pub struct TunnelCipher {
    tx: HybridRatchetKey,
    rx: HybridRatchetKey,
    tx_counter: u64,
    rx_replay: ReplayWindow256,
    key_rotations: u64,
    replays_rejected: u64,
}

impl TunnelCipher {
    pub fn new(tx_raw: &[u8], rx_raw: &[u8], pq_psk: &[u8; 32], is_initiator: bool) -> Self {
        let (tx_lbl, rx_lbl) = if is_initiator {
            (b"aegis-i2r".as_slice(), b"aegis-r2i".as_slice())
        } else {
            (b"aegis-r2i".as_slice(), b"aegis-i2r".as_slice())
        };
        Self {
            tx: HybridRatchetKey::new(tx_raw, pq_psk, tx_lbl),
            rx: HybridRatchetKey::new(rx_raw, pq_psk, rx_lbl),
            tx_counter: 0,
            rx_replay: ReplayWindow256::new(),
            key_rotations: 0,
            replays_rejected: 0,
        }
    }

    pub fn current_tx_epoch(&self) -> u64 {
        self.tx.cur_epoch
    }

    pub fn replays_rejected(&self) -> u64 {
        self.replays_rejected
    }

    pub fn seal(&mut self, sid: u32, ptype: u8, plaintext: &[u8]) -> Vec<u8> {
        let ctr = self.tx_counter;
        self.tx_counter += 1;
        let epoch = ctr / KEY_ROTATION_PACKETS;
        let (key, rotated) = self.tx.key_for_epoch(epoch).expect("tx epoch forward");
        if rotated {
            self.key_rotations += 1;
        }
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..4].copy_from_slice(&sid.to_le_bytes());
        nonce_bytes[4..12].copy_from_slice(&ctr.to_le_bytes());

        let mut hdr = Vec::with_capacity(17);
        hdr.extend_from_slice(TUNNEL_MAGIC);
        hdr.push(ptype);
        hdr.extend_from_slice(&sid.to_le_bytes());
        hdr.extend_from_slice(&ctr.to_le_bytes());

        let cipher = ChaCha20Poly1305::new((&key).into());
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &hdr,
                },
            )
            .expect("aead seal");
        let mut out = hdr;
        out.extend_from_slice(&ct);
        out
    }

    pub fn open(&mut self, packet: &[u8]) -> Result<(u8, u32, u64, Vec<u8>), &'static str> {
        if packet.len() < 17 + 16 || &packet[..4] != TUNNEL_MAGIC {
            return Err("short or bad magic");
        }
        let ptype = packet[4];
        let sid = u32::from_le_bytes(packet[5..9].try_into().unwrap());
        let ctr = u64::from_le_bytes(packet[9..17].try_into().unwrap());

        // 1) Check RFC 6479 256-bit anti-replay window BEFORE decryption!
        if !self.rx_replay.check_fresh(ctr) {
            self.replays_rejected += 1;
            return Err("replayed AGT2 packet rejected by 256-bit anti-replay window");
        }

        let epoch = ctr / KEY_ROTATION_PACKETS;
        let (key, rotated) = self.rx.key_for_epoch(epoch)?;
        if rotated {
            self.key_rotations += 1;
        }
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..4].copy_from_slice(&sid.to_le_bytes());
        nonce_bytes[4..12].copy_from_slice(&ctr.to_le_bytes());

        let cipher = ChaCha20Poly1305::new((&key).into());
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &packet[17..],
                    aad: &packet[..17],
                },
            )
            .map_err(|_| "AEAD tag verification failed")?;

        // 2) Only advance replay window AFTER AEAD authentication succeeds!
        self.rx_replay.mark_accepted(ctr);
        Ok((ptype, sid, ctr, pt))
    }
}

// Tunnel HTTP request / response wire serialization
#[derive(Clone, Debug)]
pub struct TunnelHttpRequest {
    pub req_id: u64,
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct TunnelHttpResponse {
    pub req_id: u64,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

fn encode_req(r: &TunnelHttpRequest) -> Vec<u8> {
    let mut b = Vec::with_capacity(128 + r.body.len());
    b.extend_from_slice(&r.req_id.to_le_bytes());
    b.extend_from_slice(&(r.method.len() as u16).to_le_bytes());
    b.extend_from_slice(r.method.as_bytes());
    b.extend_from_slice(&(r.target.len() as u32).to_le_bytes());
    b.extend_from_slice(r.target.as_bytes());
    b.extend_from_slice(&(r.headers.len() as u16).to_le_bytes());
    for (k, v) in &r.headers {
        b.extend_from_slice(&(k.len() as u16).to_le_bytes());
        b.extend_from_slice(k.as_bytes());
        b.extend_from_slice(&(v.len() as u16).to_le_bytes());
        b.extend_from_slice(v.as_bytes());
    }
    b.extend_from_slice(&(r.body.len() as u32).to_le_bytes());
    b.extend_from_slice(&r.body);
    b
}

fn decode_req(b: &[u8]) -> Result<TunnelHttpRequest, &'static str> {
    if b.len() < 16 {
        return Err("short req");
    }
    let mut pos = 0usize;
    let req_id = u64::from_le_bytes(b[pos..pos + 8].try_into().unwrap());
    pos += 8;
    let mlen = u16::from_le_bytes(b[pos..pos + 2].try_into().unwrap()) as usize;
    pos += 2;
    if pos + mlen + 4 > b.len() {
        return Err("trunc method");
    }
    let method = String::from_utf8_lossy(&b[pos..pos + mlen]).into_owned();
    pos += mlen;
    let tlen = u32::from_le_bytes(b[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    if pos + tlen + 2 > b.len() {
        return Err("trunc target");
    }
    let target = String::from_utf8_lossy(&b[pos..pos + tlen]).into_owned();
    pos += tlen;
    let hcnt = u16::from_le_bytes(b[pos..pos + 2].try_into().unwrap()) as usize;
    pos += 2;
    let mut headers = Vec::with_capacity(hcnt);
    for _ in 0..hcnt {
        if pos + 2 > b.len() {
            return Err("trunc hklen");
        }
        let kl = u16::from_le_bytes(b[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if pos + kl + 2 > b.len() {
            return Err("trunc hk");
        }
        let k = String::from_utf8_lossy(&b[pos..pos + kl]).into_owned();
        pos += kl;
        let vl = u16::from_le_bytes(b[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if pos + vl > b.len() {
            return Err("trunc hv");
        }
        let v = String::from_utf8_lossy(&b[pos..pos + vl]).into_owned();
        pos += vl;
        headers.push((k, v));
    }
    if pos + 4 > b.len() {
        return Err("trunc blen");
    }
    let blen = u32::from_le_bytes(b[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    if pos + blen > b.len() {
        return Err("trunc body");
    }
    let body = b[pos..pos + blen].to_vec();
    Ok(TunnelHttpRequest {
        req_id,
        method,
        target,
        headers,
        body,
    })
}

fn encode_resp(r: &TunnelHttpResponse) -> Vec<u8> {
    let mut b = Vec::with_capacity(64 + r.body.len());
    b.extend_from_slice(&r.req_id.to_le_bytes());
    b.extend_from_slice(&r.status.to_le_bytes());
    b.extend_from_slice(&(r.headers.len() as u16).to_le_bytes());
    for (k, v) in &r.headers {
        b.extend_from_slice(&(k.len() as u16).to_le_bytes());
        b.extend_from_slice(k.as_bytes());
        b.extend_from_slice(&(v.len() as u16).to_le_bytes());
        b.extend_from_slice(v.as_bytes());
    }
    b.extend_from_slice(&(r.body.len() as u32).to_le_bytes());
    b.extend_from_slice(&r.body);
    b
}

fn decode_resp(b: &[u8]) -> Result<TunnelHttpResponse, &'static str> {
    if b.len() < 16 {
        return Err("short resp");
    }
    let mut pos = 0usize;
    let req_id = u64::from_le_bytes(b[pos..pos + 8].try_into().unwrap());
    pos += 8;
    let status = u16::from_le_bytes(b[pos..pos + 2].try_into().unwrap());
    pos += 2;
    let hcnt = u16::from_le_bytes(b[pos..pos + 2].try_into().unwrap()) as usize;
    pos += 2;
    let mut headers = Vec::with_capacity(hcnt);
    for _ in 0..hcnt {
        if pos + 2 > b.len() {
            return Err("trunc hklen");
        }
        let kl = u16::from_le_bytes(b[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if pos + kl + 2 > b.len() {
            return Err("trunc hk");
        }
        let k = String::from_utf8_lossy(&b[pos..pos + kl]).into_owned();
        pos += kl;
        let vl = u16::from_le_bytes(b[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if pos + vl > b.len() {
            return Err("trunc hv");
        }
        let v = String::from_utf8_lossy(&b[pos..pos + vl]).into_owned();
        pos += vl;
        headers.push((k, v));
    }
    if pos + 4 > b.len() {
        return Err("trunc blen");
    }
    let blen = u32::from_le_bytes(b[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    if pos + blen > b.len() {
        return Err("trunc body");
    }
    let body = b[pos..pos + blen].to_vec();
    Ok(TunnelHttpResponse {
        req_id,
        status,
        headers,
        body,
    })
}

const MAX_INFLIGHT_REASM: usize = 64;
const MAX_REASM_FRAGS: usize = 4096; // ~4.5 MiB max single tunnel HTTP message
const REASM_TTL: Duration = Duration::from_secs(15);
const NACK_IDLE_MS: u64 = 120;
const NACK_MAX_INDICES: usize = 16; // bounded per-NACK resend count (anti-amplification)
const NACK_MAX_RESENDS_PER_MSG: u8 = 4;
const TX_CACHE_CAP: usize = 16;
const TX_CACHE_MAX_BYTES: usize = 8 * 1024 * 1024; // 8 MiB hard RAM cap per session
const TX_CACHE_TTL: Duration = Duration::from_secs(10);
const MAX_ORIGIN_WORKERS: usize = 128; // bounded concurrency guard against thread-exhaustion DoS

struct WorkerSlotGuard(Arc<std::sync::atomic::AtomicUsize>);
impl Drop for WorkerSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_worker_slot(active: &Arc<std::sync::atomic::AtomicUsize>) -> Option<WorkerSlotGuard> {
    let mut cur = active.load(Ordering::Relaxed);
    loop {
        if cur >= MAX_ORIGIN_WORKERS {
            return None;
        }
        match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return Some(WorkerSlotGuard(Arc::clone(active))),
            Err(actual) => cur = actual,
        }
    }
}

struct ReasmEntry {
    first_seen: Instant,
    last_rx: Instant,
    last_nack: Instant,
    received: u16,
    chunks: Vec<Option<Vec<u8>>>,
}

/// Bounded TTL fragmenter/reassembler preventing incomplete-datagram OOM DoS
/// while supporting selective `PT_NACK` recovery on lossy WAN UDP links.
struct Reassembler {
    parts: HashMap<u64, ReasmEntry>,
}

impl Reassembler {
    fn new() -> Self {
        Self {
            parts: HashMap::new(),
        }
    }

    fn feed(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() < 12 {
            return None;
        }
        let msg_id = u64::from_le_bytes(frame[0..8].try_into().unwrap());
        let idx = u16::from_le_bytes(frame[8..10].try_into().unwrap()) as usize;
        let total = u16::from_le_bytes(frame[10..12].try_into().unwrap()) as usize;
        if total == 0 || idx >= total || total > MAX_REASM_FRAGS {
            return None;
        }
        if total == 1 {
            return Some(frame[12..].to_vec());
        }
        let now = Instant::now();
        // Evict stale incomplete fragments and enforce hard cap
        if self.parts.len() >= MAX_INFLIGHT_REASM && !self.parts.contains_key(&msg_id) {
            self.parts
                .retain(|_, e| now.duration_since(e.first_seen) < REASM_TTL);
            if self.parts.len() >= MAX_INFLIGHT_REASM {
                return None;
            }
        }
        let entry = self.parts.entry(msg_id).or_insert_with(|| ReasmEntry {
            first_seen: now,
            last_rx: now,
            last_nack: now,
            received: 0,
            chunks: vec![None; total],
        });
        if entry.chunks.len() != total {
            return None;
        }
        entry.last_rx = now;
        if entry.chunks[idx].is_none() {
            entry.chunks[idx] = Some(frame[12..].to_vec());
            entry.received += 1;
        }
        if entry.received as usize == total {
            let done = self.parts.remove(&msg_id).unwrap();
            let mut full = Vec::new();
            for c in done.chunks {
                full.extend_from_slice(&c.unwrap());
            }
            return Some(full);
        }
        None
    }

    /// Return `(msg_id, missing_indices)` for stalled multi-fragment messages so
    /// the receiver can request selective `PT_NACK` retransmission over WAN links.
    fn collect_nacks(&mut self) -> Vec<(u64, Vec<u16>)> {
        let now = Instant::now();
        self.parts
            .retain(|_, e| now.duration_since(e.first_seen) < REASM_TTL);
        let idle = Duration::from_millis(NACK_IDLE_MS);
        let mut out = Vec::new();
        for (&msg_id, e) in self.parts.iter_mut() {
            if now.duration_since(e.last_rx) >= idle && now.duration_since(e.last_nack) >= idle {
                let mut missing = Vec::new();
                for (i, slot) in e.chunks.iter().enumerate() {
                    if slot.is_none() {
                        missing.push(i as u16);
                        if missing.len() >= NACK_MAX_INDICES {
                            break;
                        }
                    }
                }
                if !missing.is_empty() {
                    e.last_nack = now;
                    out.push((msg_id, missing));
                }
            }
        }
        out
    }
}

struct TxCacheEntry {
    ts: Instant,
    bytes: usize,
    nack_resends: u8,
    frags: Vec<Vec<u8>>,
}

struct RecentTxCache {
    entries: HashMap<u64, TxCacheEntry>,
    total_bytes: usize,
}

impl RecentTxCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            total_bytes: 0,
        }
    }

    fn evict_expired(&mut self, now: Instant) {
        let mut removed_bytes = 0usize;
        self.entries.retain(|_, e| {
            let keep = now.duration_since(e.ts) < TX_CACHE_TTL;
            if !keep {
                removed_bytes += e.bytes;
            }
            keep
        });
        self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
    }

    fn evict_oldest(&mut self) -> bool {
        if let Some(oldest_k) = self
            .entries
            .iter()
            .min_by_key(|(_, e)| e.ts)
            .map(|(&k, _)| k)
        {
            if let Some(old) = self.entries.remove(&oldest_k) {
                self.total_bytes = self.total_bytes.saturating_sub(old.bytes);
            }
            true
        } else {
            false
        }
    }

    fn insert(&mut self, msg_id: u64, frags: Vec<Vec<u8>>) {
        if frags.len() <= 1 {
            return;
        }
        let msg_bytes: usize = frags.iter().map(|f| f.len()).sum();
        if msg_bytes > TX_CACHE_MAX_BYTES {
            return;
        }
        let now = Instant::now();
        self.evict_expired(now);
        while self.entries.len() >= TX_CACHE_CAP
            || self.total_bytes.saturating_add(msg_bytes) > TX_CACHE_MAX_BYTES
        {
            if !self.evict_oldest() {
                break;
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(msg_bytes);
        self.entries.insert(
            msg_id,
            TxCacheEntry {
                ts: now,
                bytes: msg_bytes,
                nack_resends: 0,
                frags,
            },
        );
    }

    fn get_missing(&mut self, msg_id: u64, indices: &[u16]) -> Vec<Vec<u8>> {
        let now = Instant::now();
        self.evict_expired(now);
        let Some(entry) = self.entries.get_mut(&msg_id) else {
            return Vec::new();
        };
        if entry.nack_resends >= NACK_MAX_RESENDS_PER_MSG {
            return Vec::new();
        }
        entry.nack_resends += 1;
        indices
            .iter()
            .take(NACK_MAX_INDICES)
            .filter_map(|&idx| entry.frags.get(idx as usize).cloned())
            .collect()
    }
}

fn encode_nack(msg_id: u64, missing: &[u16]) -> Vec<u8> {
    let take = missing.len().min(NACK_MAX_INDICES);
    let mut b = Vec::with_capacity(10 + take * 2);
    b.extend_from_slice(&msg_id.to_le_bytes());
    b.extend_from_slice(&(take as u16).to_le_bytes());
    for &idx in &missing[..take] {
        b.extend_from_slice(&idx.to_le_bytes());
    }
    b
}

fn decode_nack(pt: &[u8]) -> Option<(u64, Vec<u16>)> {
    if pt.len() < 10 {
        return None;
    }
    let msg_id = u64::from_le_bytes(pt[0..8].try_into().ok()?);
    let cnt = u16::from_le_bytes(pt[8..10].try_into().ok()?) as usize;
    if cnt == 0 || cnt > NACK_MAX_INDICES || pt.len() < 10 + cnt * 2 {
        return None;
    }
    let mut out = Vec::with_capacity(cnt);
    for i in 0..cnt {
        let off = 10 + i * 2;
        let idx = u16::from_le_bytes(pt[off..off + 2].try_into().ok()?);
        if !out.contains(&idx) {
            out.push(idx);
        }
    }
    Some((msg_id, out))
}

fn send_fragments_paced(
    sock: &UdpSocket,
    peer: SocketAddr,
    sid: u32,
    cipher: &mut TunnelCipher,
    frags: &[Vec<u8>],
) {
    let pace = frags.len() > 32;
    for (i, f) in frags.iter().enumerate() {
        let pkt = cipher.seal(sid, PT_DATA, f);
        let _ = sock.send_to(&pkt, peer);
        if pace && (i & 15) == 15 {
            thread::sleep(Duration::from_micros(150));
        }
    }
}

fn split_fragments(msg_id: u64, payload: &[u8]) -> Vec<Vec<u8>> {
    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else {
        payload.chunks(MAX_UDP_FRAG_PAYLOAD).collect()
    };
    let total = chunks.len() as u16;
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, c)| {
            let mut f = Vec::with_capacity(12 + c.len());
            f.extend_from_slice(&msg_id.to_le_bytes());
            f.extend_from_slice(&(i as u16).to_le_bytes());
            f.extend_from_slice(&total.to_le_bytes());
            f.extend_from_slice(c);
            f
        })
        .collect()
}

struct EdgeSession {
    sid: u32,
    _origin_id: String,
    peer: SocketAddr,
    cipher: TunnelCipher,
    pending_migration: Option<(SocketAddr, [u8; 8])>,
    reassembler: Reassembler,
    tx_cache: RecentTxCache,
    last_seen: Instant,
}

struct PendingWaiter {
    resp: Mutex<Option<TunnelHttpResponse>>,
    cv: Condvar,
}

pub struct TunnelStatsSnapshot {
    pub connected_origins: Vec<String>,
    pub handshakes_completed: u64,
    pub cookies_issued: u64,
    pub requests_proxied: u64,
    pub migrations_verified: u64,
    pub key_rotations: u64,
    pub replays_rejected: u64,
}

/// Edge-side Zero-Trust UDP tunnel listener. Hidden origins dial OUTBOUND into
/// this listener — origins never expose any public listening port!
pub struct TunnelEdge {
    pub local_addr: SocketAddr,
    socket: Arc<UdpSocket>,
    sessions: Arc<RwLock<HashMap<u32, Arc<Mutex<EdgeSession>>>>>,
    origin_sids: Arc<RwLock<HashMap<String, u32>>>,
    waiters: Arc<Mutex<HashMap<u64, Arc<PendingWaiter>>>>,
    next_req_id: AtomicU64,
    handshakes_completed: Arc<AtomicU64>,
    cookies_issued: Arc<AtomicU64>,
    requests_proxied: AtomicU64,
    migrations_verified: Arc<AtomicU64>,
    shutdown: Arc<AtomicBool>,
    rx_thread: Option<thread::JoinHandle<()>>,
}

impl TunnelEdge {
    pub fn bind(
        bind_addr: SocketAddr,
        edge_keypair: TunnelKeypair,
        allowed_origins: HashMap<String, [u8; 32]>,
        pq_psk: [u8; 32],
    ) -> std::io::Result<Self> {
        let socket = Arc::new(UdpSocket::bind(bind_addr)?);
        socket.set_read_timeout(Some(Duration::from_millis(50)))?;
        let local_addr = socket.local_addr()?;

        let sessions: Arc<RwLock<HashMap<u32, Arc<Mutex<EdgeSession>>>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let origin_sids: Arc<RwLock<HashMap<String, u32>>> = Arc::new(RwLock::new(HashMap::new()));
        let waiters: Arc<Mutex<HashMap<u64, Arc<PendingWaiter>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let handshakes_completed = Arc::new(AtomicU64::new(0));
        let cookies_issued = Arc::new(AtomicU64::new(0));
        let migrations_verified = Arc::new(AtomicU64::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));

        let sock_rx = Arc::clone(&socket);
        let sess_rx = Arc::clone(&sessions);
        let osids_rx = Arc::clone(&origin_sids);
        let wait_rx = Arc::clone(&waiters);
        let hs_rx = Arc::clone(&handshakes_completed);
        let ck_rx = Arc::clone(&cookies_issued);
        let mig_rx = Arc::clone(&migrations_verified);
        let sd_rx = Arc::clone(&shutdown);
        let cookie_engine = CookieEngine::new(60);

        let rx_thread = thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let mut next_sid: u32 = 1;
            while !sd_rx.load(Ordering::Relaxed) {
                let (n, peer) = match sock_rx.recv_from(&mut buf) {
                    Ok(v) => v,
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        let sess_list: Vec<Arc<Mutex<EdgeSession>>> =
                            sess_rx.read().unwrap().values().cloned().collect();
                        for sess_arc in sess_list {
                            let mut s = sess_arc.lock().unwrap();
                            let nacks = s.reassembler.collect_nacks();
                            if !nacks.is_empty() {
                                let peer = s.peer;
                                let s_sid = s.sid;
                                for (msg_id, missing) in nacks {
                                    let payload = encode_nack(msg_id, &missing);
                                    let pkt = s.cipher.seal(s_sid, PT_NACK, &payload);
                                    let _ = sock_rx.send_to(&pkt, peer);
                                }
                            }
                        }
                        continue;
                    }
                    Err(_) => break,
                };
                if n < 5 || &buf[..4] != TUNNEL_MAGIC {
                    continue;
                }
                let ptype = buf[4];
                match ptype {
                    PT_INIT_NO_COOKIE => {
                        // Strict anti-amplification: drop < 147B initiations silently
                        if let Some(cookie) =
                            cookie_engine.issue_udp_challenge(n, peer.ip(), peer.port(), b"agt2")
                        {
                            let mut reply = [0u8; 40];
                            reply[..4].copy_from_slice(TUNNEL_MAGIC);
                            reply[4] = PT_COOKIE_REPLY;
                            reply[5..21].copy_from_slice(&cookie);
                            let _ = sock_rx.send_to(&reply, peer);
                            ck_rx.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    PT_INIT_WITH_COOKIE => {
                        if n < 21 + 32 {
                            continue;
                        }
                        let mut cookie = [0u8; 16];
                        cookie.copy_from_slice(&buf[5..21]);
                        let now_s = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        if !cookie_engine.verify(&cookie, peer.ip(), peer.port(), b"agt2", now_s) {
                            continue;
                        }
                        let noise_msg = &buf[21..n];
                        let Ok(builder) = snow::Builder::new(NOISE_PATTERN.parse().unwrap())
                            .local_private_key(&edge_keypair.private)
                        else {
                            continue;
                        };
                        let Ok(mut hs) = builder.build_responder() else {
                            continue;
                        };
                        let mut payload = [0u8; 256];
                        let Ok(plen) = hs.read_message(noise_msg, &mut payload) else {
                            continue;
                        };
                        // Verify origin's static X25519 pubkey against zero-trust allowlist!
                        let Some(remote_pub) = hs.get_remote_static() else {
                            continue;
                        };
                        let origin_id = String::from_utf8_lossy(&payload[..plen]).into_owned();
                        let authorized = allowed_origins
                            .get(&origin_id)
                            .is_some_and(|exp| remote_pub.len() == 32 && aegis_asm::ct_eq_32(exp, remote_pub.try_into().unwrap()));
                        if !authorized {
                            continue;
                        }

                        let sid = next_sid;
                        next_sid = next_sid.wrapping_add(1).max(1);
                        let mut resp_noise = [0u8; 256];
                        let Ok(rlen) = hs.write_message(&sid.to_le_bytes(), &mut resp_noise) else {
                            continue;
                        };
                        let (mut k1, mut k2) = hs.dangerously_get_raw_split();
                        // Responder sends on k2, receives on k1
                        let cipher = TunnelCipher::new(&k2, &k1, &pq_psk, false);
                        secure_zero(&mut k1);
                        secure_zero(&mut k2);
                        let sess = Arc::new(Mutex::new(EdgeSession {
                            sid,
                            _origin_id: origin_id.clone(),
                            peer,
                            cipher,
                            pending_migration: None,
                            reassembler: Reassembler::new(),
                            tx_cache: RecentTxCache::new(),
                            last_seen: Instant::now(),
                        }));
                        sess_rx.write().unwrap().insert(sid, sess);
                        osids_rx.write().unwrap().insert(origin_id, sid);

                        let mut out = Vec::with_capacity(5 + rlen);
                        out.extend_from_slice(TUNNEL_MAGIC);
                        out.push(PT_RESP);
                        out.extend_from_slice(&resp_noise[..rlen]);
                        let _ = sock_rx.send_to(&out, peer);
                        hs_rx.fetch_add(1, Ordering::Relaxed);
                    }
                    PT_DATA | PT_PATH_RESPONSE | PT_PING | PT_NACK => {
                        if n < 17 + 16 {
                            continue;
                        }
                        let sid = u32::from_le_bytes(buf[5..9].try_into().unwrap());
                        let sess_arc = { sess_rx.read().unwrap().get(&sid).cloned() };
                        let Some(sess_arc) = sess_arc else {
                            continue;
                        };
                        let mut s = sess_arc.lock().unwrap();
                        let Ok((pt_type, _, _, pt)) = s.cipher.open(&buf[..n]) else {
                            continue;
                        };
                        s.last_seen = Instant::now();

                        // Connection migration detection: authenticated packet from new SocketAddr!
                        if peer != s.peer {
                            if pt_type == PT_PATH_RESPONSE && pt.len() == 8 {
                                if let Some((cand, token)) = s.pending_migration {
                                    if cand == peer && pt.as_slice() == token {
                                        s.peer = peer;
                                        s.pending_migration = None;
                                        mig_rx.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                                continue;
                            } else {
                                let mut token = [0u8; 8];
                                rand::thread_rng().fill_bytes(&mut token);
                                s.pending_migration = Some((peer, token));
                                let s_sid = s.sid;
                                let ch = s.cipher.seal(s_sid, PT_PATH_CHALLENGE, &token);
                                let _ = sock_rx.send_to(&ch, peer);
                            }
                        }

                        if pt_type == PT_PING {
                            let s_sid = s.sid;
                            let pong = s.cipher.seal(s_sid, PT_PONG, &pt);
                            let _ = sock_rx.send_to(&pong, peer);
                        } else if pt_type == PT_NACK {
                            if let Some((msg_id, missing)) = decode_nack(&pt) {
                                let resend = s.tx_cache.get_missing(msg_id, &missing);
                                let s_sid = s.sid;
                                send_fragments_paced(&sock_rx, peer, s_sid, &mut s.cipher, &resend);
                            }
                        } else if pt_type == PT_DATA {
                            if let Some(full_msg) = s.reassembler.feed(&pt) {
                                if let Ok(resp) = decode_resp(&full_msg) {
                                    let waiter = { wait_rx.lock().unwrap().remove(&resp.req_id) };
                                    if let Some(w) = waiter {
                                        let mut g = w.resp.lock().unwrap();
                                        *g = Some(resp);
                                        w.cv.notify_all();
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        });

        Ok(Self {
            local_addr,
            socket,
            sessions,
            origin_sids,
            waiters,
            next_req_id: AtomicU64::new(1),
            handshakes_completed,
            cookies_issued,
            requests_proxied: AtomicU64::new(0),
            migrations_verified,
            shutdown,
            rx_thread: Some(rx_thread),
        })
    }

    pub fn connected_origins(&self) -> Vec<String> {
        let mut names: Vec<String> = self.origin_sids.read().unwrap().keys().cloned().collect();
        names.sort();
        names
    }

    /// Forward an HTTP request over the encrypted Zero-Trust tunnel to `origin_id`.
    pub fn forward_request(
        &self,
        origin_id: &str,
        method: &str,
        target: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<TunnelHttpResponse, String> {
        let sid = {
            let map = self.origin_sids.read().unwrap();
            *map.get(origin_id)
                .ok_or_else(|| format!("origin '{origin_id}' not connected"))?
        };
        let sess_arc = {
            self.sessions
                .read()
                .unwrap()
                .get(&sid)
                .cloned()
                .ok_or_else(|| "tunnel session vanished".to_string())?
        };

        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let waiter = Arc::new(PendingWaiter {
            resp: Mutex::new(None),
            cv: Condvar::new(),
        });
        self.waiters
            .lock()
            .unwrap()
            .insert(req_id, Arc::clone(&waiter));

        let wire = encode_req(&TunnelHttpRequest {
            req_id,
            method: method.to_string(),
            target: target.to_string(),
            headers,
            body,
        });
        let frags = split_fragments(req_id, &wire);
        {
            let mut s = sess_arc.lock().unwrap();
            let peer = s.peer;
            let s_sid = s.sid;
            send_fragments_paced(&self.socket, peer, s_sid, &mut s.cipher, &frags);
            s.tx_cache.insert(req_id, frags);
        }
        self.requests_proxied.fetch_add(1, Ordering::Relaxed);

        let mut g = waiter.resp.lock().unwrap();
        let deadline = Instant::now() + timeout;
        while g.is_none() {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                self.waiters.lock().unwrap().remove(&req_id);
                return Err("origin tunnel request timed out".into());
            }
            let (ng, _) = waiter.cv.wait_timeout(g, rem).unwrap();
            g = ng;
        }
        Ok(g.take().unwrap())
    }

    pub fn stats(&self) -> TunnelStatsSnapshot {
        let (key_rotations, replays_rejected) = self
            .sessions
            .read()
            .unwrap()
            .values()
            .fold((0u64, 0u64), |(kr, rr), s| {
                let g = s.lock().unwrap();
                (kr + g.cipher.key_rotations, rr + g.cipher.replays_rejected)
            });
        TunnelStatsSnapshot {
            connected_origins: self.connected_origins(),
            handshakes_completed: self.handshakes_completed.load(Ordering::Relaxed),
            cookies_issued: self.cookies_issued.load(Ordering::Relaxed),
            requests_proxied: self.requests_proxied.load(Ordering::Relaxed),
            migrations_verified: self.migrations_verified.load(Ordering::Relaxed),
            key_rotations,
            replays_rejected,
        }
    }

    pub fn signal_shutdown(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }

    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(t) = self.rx_thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for TunnelEdge {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(t) = self.rx_thread.take() {
            let _ = t.join();
        }
    }
}

fn outbound_udp_bind(target: SocketAddr) -> &'static str {
    match target {
        SocketAddr::V4(v4) if v4.ip().is_loopback() => "127.0.0.1:0",
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(v6) if v6.ip().is_loopback() => "[::1]:0",
        SocketAddr::V6(_) => "[::]:0",
    }
}

/// Outbound-only Hidden Origin Connector. Connects to an Edge PoP's `TunnelEdge`
/// UDP port, completes stateless cookie + Noise_IK + PQ-PSK handshake, and serves
/// requests without EVER exposing an inbound TCP/UDP port!
pub struct TunnelOriginHandle {
    socket: Arc<RwLock<Arc<UdpSocket>>>,
    edge_addr: SocketAddr,
    sid: u32,
    cipher: Arc<Mutex<TunnelCipher>>,
    shutdown: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl TunnelOriginHandle {
    pub fn connect<H>(
        origin_id: impl Into<String>,
        edge_addr: SocketAddr,
        origin_keypair: TunnelKeypair,
        edge_public_key: [u8; 32],
        pq_psk: [u8; 32],
        handler: H,
    ) -> Result<Self, String>
    where
        H: Fn(TunnelHttpRequest) -> TunnelHttpResponse + Send + Sync + 'static,
    {
        let origin_id = origin_id.into();
        let sock = UdpSocket::bind(outbound_udp_bind(edge_addr)).map_err(|e| e.to_string())?;
        sock.set_read_timeout(Some(Duration::from_millis(500)))
            .map_err(|e| e.to_string())?;

        // Step 1: Send >= 147B padded initiation to obtain stateless 16B cookie (retry up to 3x on UDP loss)
        let mut init_probe = vec![0u8; MIN_INIT_PACKET_LEN];
        init_probe[..4].copy_from_slice(TUNNEL_MAGIC);
        init_probe[4] = PT_INIT_NO_COOKIE;
        let mut buf = [0u8; 2048];
        let mut n = 0usize;
        for attempt in 0..3 {
            sock.send_to(&init_probe, edge_addr)
                .map_err(|e| e.to_string())?;
            match sock.recv_from(&mut buf) {
                Ok((got, _)) => {
                    n = got;
                    break;
                }
                Err(e) if attempt < 2 => {
                    let _ = e;
                    continue;
                }
                Err(e) => return Err(format!("cookie recv failed: {e}")),
            }
        }
        if n < 21 || &buf[..4] != TUNNEL_MAGIC || buf[4] != PT_COOKIE_REPLY {
            return Err("invalid cookie reply".into());
        }
        let mut cookie = [0u8; 16];
        cookie.copy_from_slice(&buf[5..21]);

        // Step 2: Noise_IK_25519_ChaChaPoly_SHA256 initiation carrying cookie + origin_id
        let mut hs = snow::Builder::new(NOISE_PATTERN.parse().unwrap())
            .local_private_key(&origin_keypair.private)
            .map_err(|e| format!("noise local key: {e}"))?
            .remote_public_key(&edge_public_key)
            .map_err(|e| format!("noise remote key: {e}"))?
            .build_initiator()
            .map_err(|e| format!("noise build: {e}"))?;
        let mut noise_msg = [0u8; 512];
        let mlen = hs
            .write_message(origin_id.as_bytes(), &mut noise_msg)
            .map_err(|e| format!("noise write: {e}"))?;
        let mut pkt2 = Vec::with_capacity(21 + mlen);
        pkt2.extend_from_slice(TUNNEL_MAGIC);
        pkt2.push(PT_INIT_WITH_COOKIE);
        pkt2.extend_from_slice(&cookie);
        pkt2.extend_from_slice(&noise_msg[..mlen]);
        sock.send_to(&pkt2, edge_addr).map_err(|e| e.to_string())?;

        // Step 3: Read Noise responder message + assigned session ID
        let (n2, _) = sock
            .recv_from(&mut buf)
            .map_err(|e| format!("resp recv failed: {e}"))?;
        if n2 < 6 || &buf[..4] != TUNNEL_MAGIC || buf[4] != PT_RESP {
            return Err("invalid handshake response".into());
        }
        let mut sid_payload = [0u8; 64];
        let plen = hs
            .read_message(&buf[5..n2], &mut sid_payload)
            .map_err(|e| format!("noise resp decrypt: {e}"))?;
        if plen != 4 {
            return Err("unexpected sid payload len".into());
        }
        let sid = u32::from_le_bytes(sid_payload[..4].try_into().unwrap());
        let (mut k1, mut k2) = hs.dangerously_get_raw_split();
        // Initiator sends on k1, receives on k2
        let cipher = Arc::new(Mutex::new(TunnelCipher::new(&k1, &k2, &pq_psk, true)));
        secure_zero(&mut k1);
        secure_zero(&mut k2);
        sock.set_read_timeout(Some(Duration::from_millis(40)))
            .map_err(|e| e.to_string())?;

        let socket = Arc::new(RwLock::new(Arc::new(sock)));
        let shutdown = Arc::new(AtomicBool::new(false));
        let sock_w = Arc::clone(&socket);
        let cipher_w = Arc::clone(&cipher);
        let sd_w = Arc::clone(&shutdown);
        let handler = Arc::new(handler);
        let tx_cache = Arc::new(Mutex::new(RecentTxCache::new()));
        let active_workers = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let worker = thread::spawn(move || {
            let mut rbuf = [0u8; 2048];
            let mut reasm = Reassembler::new();
            while !sd_w.load(Ordering::Relaxed) {
                // Clone the Arc<UdpSocket> and release lock BEFORE blocking in recv_from
                // (prevents Linux futex starvation during live socket migration!).
                let cur_sock = Arc::clone(&sock_w.read().unwrap());
                let (n, peer) = match cur_sock.recv_from(&mut rbuf) {
                    Ok(v) => v,
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        let nacks = reasm.collect_nacks();
                        if !nacks.is_empty() {
                            let mut c = cipher_w.lock().unwrap();
                            for (msg_id, missing) in nacks {
                                let pkt = c.seal(sid, PT_NACK, &encode_nack(msg_id, &missing));
                                let _ = cur_sock.send_to(&pkt, edge_addr);
                            }
                        }
                        continue;
                    }
                    Err(_) => break,
                };
                let opened = { cipher_w.lock().unwrap().open(&rbuf[..n]) };
                let Ok((ptype, rsid, _, pt)) = opened else {
                    continue;
                };
                if rsid != sid {
                    continue;
                }
                match ptype {
                    PT_PATH_CHALLENGE => {
                        let reply = cipher_w.lock().unwrap().seal(sid, PT_PATH_RESPONSE, &pt);
                        let _ = cur_sock.send_to(&reply, peer);
                    }
                    PT_NACK => {
                        if let Some((msg_id, missing)) = decode_nack(&pt) {
                            let resend = tx_cache.lock().unwrap().get_missing(msg_id, &missing);
                            let mut c = cipher_w.lock().unwrap();
                            send_fragments_paced(&cur_sock, peer, sid, &mut c, &resend);
                        }
                    }
                    PT_DATA => {
                        if let Some(full) = reasm.feed(&pt) {
                            if let Ok(req) = decode_req(&full) {
                                if let Some(slot_guard) = try_acquire_worker_slot(&active_workers) {
                                    let h_c = Arc::clone(&handler);
                                    let c_c = Arc::clone(&cipher_w);
                                    let s_c = Arc::clone(&sock_w);
                                    let tx_c = Arc::clone(&tx_cache);
                                    thread::spawn(move || {
                                        let _guard = slot_guard;
                                        let resp = h_c(req);
                                        let wire = encode_resp(&resp);
                                        let frags = split_fragments(resp.req_id, &wire);
                                        let send_sock = Arc::clone(&s_c.read().unwrap());
                                        {
                                            let mut c = c_c.lock().unwrap();
                                            send_fragments_paced(&send_sock, peer, sid, &mut c, &frags);
                                        }
                                        tx_c.lock().unwrap().insert(resp.req_id, frags);
                                    });
                                } else {
                                    let overload = TunnelHttpResponse {
                                        req_id: req.req_id,
                                        status: 503,
                                        headers: vec![("Content-Type".into(), "application/json".into())],
                                        body: b"{\"error\":\"origin_overloaded\"}".to_vec(),
                                    };
                                    let frags = split_fragments(overload.req_id, &encode_resp(&overload));
                                    let mut c = cipher_w.lock().unwrap();
                                    send_fragments_paced(&cur_sock, peer, sid, &mut c, &frags);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        });

        Ok(Self {
            socket,
            edge_addr,
            sid,
            cipher,
            shutdown,
            worker: Some(worker),
        })
    }

    /// Rebind to a fresh local UDP port and trigger live QUIC-style connection
    /// migration (`PATH_CHALLENGE` / `PATH_RESPONSE`) without dropping the session!
    pub fn migrate_local_socket(&self) -> Result<SocketAddr, String> {
        let new_sock = Arc::new(
            UdpSocket::bind(outbound_udp_bind(self.edge_addr)).map_err(|e| e.to_string())?,
        );
        new_sock
            .set_read_timeout(Some(Duration::from_millis(40)))
            .map_err(|e| e.to_string())?;
        let new_addr = new_sock.local_addr().map_err(|e| e.to_string())?;
        {
            let mut guard = self.socket.write().unwrap();
            *guard = Arc::clone(&new_sock);
        }
        // Send an encrypted empty probe from the new socket so edge issues PATH_CHALLENGE
        let probe = self.cipher.lock().unwrap().seal(self.sid, PT_DATA, &[]);
        let _ = new_sock.send_to(&probe, self.edge_addr);
        Ok(new_addr)
    }

    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

/// Self-healing, heartbeat-supervised outbound origin connector for production.
///
/// Sends periodic encrypted `PT_PING` heartbeats over the tunnel; if the Edge PoP
/// reboots or drops the session (`PT_PONG` times out), automatically performs a
/// fresh stateless cookie + `Noise_IK` + Forward PQ-PSK handshake without manual
/// intervention!
pub struct SupervisedOriginHandle {
    connected: Arc<AtomicBool>,
    reconnects: Arc<AtomicU64>,
    shutdown: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

fn perform_origin_handshake(
    origin_id: &str,
    edge_addr: SocketAddr,
    origin_keypair: &TunnelKeypair,
    edge_public_key: &[u8; 32],
    pq_psk: &[u8; 32],
) -> Result<(UdpSocket, u32, TunnelCipher), String> {
    let sock = UdpSocket::bind(outbound_udp_bind(edge_addr)).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(Duration::from_millis(400)))
        .map_err(|e| e.to_string())?;

    let mut init_probe = vec![0u8; MIN_INIT_PACKET_LEN];
    init_probe[..4].copy_from_slice(TUNNEL_MAGIC);
    init_probe[4] = PT_INIT_NO_COOKIE;
    sock.send_to(&init_probe, edge_addr).map_err(|e| e.to_string())?;

    let mut buf = [0u8; 2048];
    let (n, _) = sock
        .recv_from(&mut buf)
        .map_err(|e| format!("cookie recv failed: {e}"))?;
    if n < 21 || &buf[..4] != TUNNEL_MAGIC || buf[4] != PT_COOKIE_REPLY {
        return Err("invalid cookie reply".into());
    }
    let mut cookie = [0u8; 16];
    cookie.copy_from_slice(&buf[5..21]);

    let mut hs = snow::Builder::new(NOISE_PATTERN.parse().unwrap())
        .local_private_key(&origin_keypair.private)
        .map_err(|e| format!("noise local key: {e}"))?
        .remote_public_key(edge_public_key)
        .map_err(|e| format!("noise remote key: {e}"))?
        .build_initiator()
        .map_err(|e| format!("noise build: {e}"))?;
    let mut noise_msg = [0u8; 512];
    let mlen = hs
        .write_message(origin_id.as_bytes(), &mut noise_msg)
        .map_err(|e| format!("noise write: {e}"))?;
    let mut pkt2 = Vec::with_capacity(21 + mlen);
    pkt2.extend_from_slice(TUNNEL_MAGIC);
    pkt2.push(PT_INIT_WITH_COOKIE);
    pkt2.extend_from_slice(&cookie);
    pkt2.extend_from_slice(&noise_msg[..mlen]);
    sock.send_to(&pkt2, edge_addr).map_err(|e| e.to_string())?;

    let (n2, _) = sock
        .recv_from(&mut buf)
        .map_err(|e| format!("resp recv failed: {e}"))?;
    if n2 < 6 || &buf[..4] != TUNNEL_MAGIC || buf[4] != PT_RESP {
        return Err("invalid handshake response".into());
    }
    let mut sid_payload = [0u8; 64];
    let plen = hs
        .read_message(&buf[5..n2], &mut sid_payload)
        .map_err(|e| format!("noise resp decrypt: {e}"))?;
    if plen != 4 {
        return Err("unexpected sid payload len".into());
    }
    let sid = u32::from_le_bytes(sid_payload[..4].try_into().unwrap());
    let (mut k1, mut k2) = hs.dangerously_get_raw_split();
    let cipher = TunnelCipher::new(&k1, &k2, pq_psk, true);
    secure_zero(&mut k1);
    secure_zero(&mut k2);
    sock.set_read_timeout(Some(Duration::from_millis(25)))
        .map_err(|e| e.to_string())?;
    Ok((sock, sid, cipher))
}

impl SupervisedOriginHandle {
    #[allow(clippy::too_many_arguments)]
    pub fn spawn<H>(
        origin_id: impl Into<String>,
        edge_addr: SocketAddr,
        origin_keypair: TunnelKeypair,
        edge_public_key: [u8; 32],
        pq_psk: [u8; 32],
        heartbeat_interval: Duration,
        heartbeat_timeout: Duration,
        log_events: bool,
        handler: H,
    ) -> Self
    where
        H: Fn(TunnelHttpRequest) -> TunnelHttpResponse + Send + Sync + 'static,
    {
        let origin_id = origin_id.into();
        let connected = Arc::new(AtomicBool::new(false));
        let reconnects = Arc::new(AtomicU64::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));

        let conn_w = Arc::clone(&connected);
        let recon_w = Arc::clone(&reconnects);
        let sd_w = Arc::clone(&shutdown);
        let handler = Arc::new(handler);

        let worker = thread::spawn(move || {
            let mut has_connected_once = false;
            let mut rbuf = [0u8; 2048];

            while !sd_w.load(Ordering::Relaxed) {
                let (sock_raw, sid, cipher_raw) = match perform_origin_handshake(
                    &origin_id,
                    edge_addr,
                    &origin_keypair,
                    &edge_public_key,
                    &pq_psk,
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        conn_w.store(false, Ordering::Relaxed);
                        if log_events {
                            eprintln!("[ORIGIN] Handshake to {edge_addr} failed ({e}); retrying...");
                        }
                        thread::sleep(heartbeat_interval.min(Duration::from_secs(1)));
                        continue;
                    }
                };
                let sock = Arc::new(sock_raw);
                let cipher = Arc::new(Mutex::new(cipher_raw));
                let tx_cache = Arc::new(Mutex::new(RecentTxCache::new()));
                let active_workers = Arc::new(std::sync::atomic::AtomicUsize::new(0));

                if has_connected_once {
                    let rc = recon_w.fetch_add(1, Ordering::Relaxed) + 1;
                    if log_events {
                        println!("[ORIGIN] Self-healed tunnel to {edge_addr} (sid={sid}, reconnect #{rc})");
                    }
                } else {
                    has_connected_once = true;
                    if log_events {
                        println!("[ORIGIN] Connected encrypted tunnel to {edge_addr} (sid={sid})");
                    }
                }
                conn_w.store(true, Ordering::Relaxed);

                let mut reasm = Reassembler::new();
                let mut last_pong = Instant::now();
                let mut last_ping = Instant::now();
                let mut ping_seq: u64 = 1;

                while !sd_w.load(Ordering::Relaxed) {
                    if last_ping.elapsed() >= heartbeat_interval {
                        let ping = cipher.lock().unwrap().seal(sid, PT_PING, &ping_seq.to_le_bytes());
                        ping_seq += 1;
                        let _ = sock.send_to(&ping, edge_addr);
                        last_ping = Instant::now();
                    }
                    if last_pong.elapsed() >= heartbeat_timeout {
                        conn_w.store(false, Ordering::Relaxed);
                        if log_events {
                            eprintln!("[ORIGIN] Heartbeat timeout ({edge_addr}) — PoP rebooted or unreachable; re-handshaking...");
                        }
                        break;
                    }

                    match sock.recv_from(&mut rbuf) {
                        Ok((n, peer)) => {
                            let opened = { cipher.lock().unwrap().open(&rbuf[..n]) };
                            let Ok((ptype, rsid, _, pt)) = opened else {
                                continue;
                            };
                            if rsid != sid {
                                continue;
                            }
                            last_pong = Instant::now();
                            match ptype {
                                PT_PONG => {}
                                PT_PATH_CHALLENGE => {
                                    let reply = cipher.lock().unwrap().seal(sid, PT_PATH_RESPONSE, &pt);
                                    let _ = sock.send_to(&reply, peer);
                                }
                                PT_NACK => {
                                    if let Some((msg_id, missing)) = decode_nack(&pt) {
                                        let resend = tx_cache.lock().unwrap().get_missing(msg_id, &missing);
                                        let mut c = cipher.lock().unwrap();
                                        send_fragments_paced(&sock, peer, sid, &mut c, &resend);
                                    }
                                }
                                PT_DATA => {
                                    if let Some(full) = reasm.feed(&pt) {
                                        if let Ok(req) = decode_req(&full) {
                                            // Bounded worker dispatch so slow upstream calls
                                            // never block heartbeats AND floods cannot exhaust threads!
                                            if let Some(slot_guard) =
                                                try_acquire_worker_slot(&active_workers)
                                            {
                                                let h_c = Arc::clone(&handler);
                                                let c_c = Arc::clone(&cipher);
                                                let s_c = Arc::clone(&sock);
                                                let tx_c = Arc::clone(&tx_cache);
                                                thread::spawn(move || {
                                                    let _guard = slot_guard;
                                                    let resp = h_c(req);
                                                    let wire = encode_resp(&resp);
                                                    let frags = split_fragments(resp.req_id, &wire);
                                                    {
                                                        let mut c = c_c.lock().unwrap();
                                                        send_fragments_paced(&s_c, peer, sid, &mut c, &frags);
                                                    }
                                                    tx_c.lock().unwrap().insert(resp.req_id, frags);
                                                });
                                            } else {
                                                let overload = TunnelHttpResponse {
                                                    req_id: req.req_id,
                                                    status: 503,
                                                    headers: vec![(
                                                        "Content-Type".into(),
                                                        "application/json".into(),
                                                    )],
                                                    body: b"{\"error\":\"origin_overloaded\"}".to_vec(),
                                                };
                                                let frags = split_fragments(
                                                    overload.req_id,
                                                    &encode_resp(&overload),
                                                );
                                                let mut c = cipher.lock().unwrap();
                                                send_fragments_paced(&sock, peer, sid, &mut c, &frags);
                                            }
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                        Err(ref e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                || e.kind() == std::io::ErrorKind::TimedOut =>
                        {
                            let nacks = reasm.collect_nacks();
                            if !nacks.is_empty() {
                                let mut c = cipher.lock().unwrap();
                                for (msg_id, missing) in nacks {
                                    let pkt = c.seal(sid, PT_NACK, &encode_nack(msg_id, &missing));
                                    let _ = sock.send_to(&pkt, edge_addr);
                                }
                            }
                        }
                        Err(_) => {
                            conn_w.store(false, Ordering::Relaxed);
                            break;
                        }
                    }
                }
            }
        });

        Self {
            connected,
            reconnects,
            shutdown,
            worker: Some(worker),
        }
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    pub fn reconnect_count(&self) -> u64 {
        self.reconnects.load(Ordering::Relaxed)
    }

    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maglev_consistent_hashing_has_minimal_disruption_on_node_failure() {
        let initial = vec![
            "iad-01".into(),
            "lhr-01".into(),
            "nrt-01".into(),
            "fra-01".into(),
            "sjc-01".into(),
        ];
        let ring1 = MaglevRing::new(initial);
        let mut ring2 = ring1.clone();
        ring2.set_backends(vec![
            "iad-01".into(),
            "lhr-01".into(),
            "nrt-01".into(),
            "sjc-01".into(),
        ]); // fra-01 failed

        let mut same = 0usize;
        let total = 2000usize;
        for i in 0..total {
            let key = format!("flow-client-{i}");
            let b1 = ring1.lookup(key.as_bytes()).unwrap();
            let b2 = ring2.lookup(key.as_bytes()).unwrap();
            if b1 == b2 {
                same += 1;
            }
        }
        // Removing 1 of 5 backends should preserve ~80% of assignments (we check > 70%)
        assert!(
            same > 1400,
            "Maglev churn too high: only {same}/{total} flows stayed pinned"
        );
    }

    #[test]
    fn circuit_breaker_transitions_closed_open_halfopen_closed() {
        let cb = CircuitBreaker::new(2, Duration::from_millis(30));
        assert_eq!(cb.state(), CircuitState::Closed);
        cb.record_failure();
        assert_eq!(cb.state(), CircuitState::Closed);
        cb.record_failure();
        assert_eq!(cb.state(), CircuitState::Open);
        assert!(!cb.allow_request());
        thread::sleep(Duration::from_millis(40));
        assert!(cb.allow_request());
        assert_eq!(cb.state(), CircuitState::HalfOpen);
        cb.record_success();
        assert_eq!(cb.state(), CircuitState::Closed);
    }

    #[test]
    fn wegman_carter_gossip_rejects_tamper_and_replay() {
        let auth = GossipAuth::new([0x42u8; 32]);
        let msg = GossipMessage {
            sender_id: "iad-01".into(),
            seq: 1,
            timestamp_ms: 1_700_000_000_000,
            op: GossipOp::PurgeTag("homepage".into()),
        };
        let pkt = auth.sign(&msg);
        assert_eq!(auth.verify_and_decode(&pkt).unwrap(), msg);
        // Replay rejected!
        assert!(auth.verify_and_decode(&pkt).is_err());
        // Tampered payload rejected!
        let mut msg2 = msg.clone();
        msg2.seq = 2;
        let mut pkt2 = auth.sign(&msg2);
        pkt2[10] ^= 0x01;
        assert!(auth.verify_and_decode(&pkt2).is_err());
    }

    #[test]
    fn zero_trust_origin_tunnel_e2e_large_payload_and_live_migration() {
        let edge_kp = TunnelKeypair::generate();
        let origin_kp = TunnelKeypair::generate();
        let pq_psk = [0x99u8; 32];

        let mut allowed = HashMap::new();
        allowed.insert("origin-alpha".to_string(), origin_kp.public);

        let edge = TunnelEdge::bind(
            "127.0.0.1:0".parse().unwrap(),
            edge_kp.clone(),
            allowed,
            pq_psk,
        )
        .unwrap();

        let origin = TunnelOriginHandle::connect(
            "origin-alpha",
            edge.local_addr,
            origin_kp,
            edge_kp.public,
            pq_psk,
            |req| {
                let body = format!("echo:{}:{}:{}", req.method, req.target, "X".repeat(3000)).into_bytes();
                TunnelHttpResponse {
                    req_id: req.req_id,
                    status: 200,
                    headers: vec![("x-origin".into(), "hidden-alpha".into())],
                    body,
                }
            },
        )
        .unwrap();

        // Forward multi-fragment request (>3 KB response) over encrypted Noise_IK + PQ-PSK tunnel
        let resp = edge
            .forward_request(
                "origin-alpha",
                "GET",
                "/secret-app",
                vec![],
                vec![],
                Duration::from_secs(2),
            )
            .unwrap();
        assert_eq!(resp.status, 200);
        assert!(resp.body.starts_with(b"echo:GET:/secret-app:"));
        assert!(resp.body.len() > 3000);

        // Migrate origin to a brand-new local UDP port and verify traffic keeps flowing!
        let _new_addr = origin.migrate_local_socket().unwrap();
        thread::sleep(Duration::from_millis(120));
        let resp2 = edge
            .forward_request(
                "origin-alpha",
                "POST",
                "/after-migration",
                vec![],
                b"hello".to_vec(),
                Duration::from_secs(2),
            )
            .unwrap();
        assert_eq!(resp2.status, 200);
        assert!(edge.stats().migrations_verified >= 1);

        origin.stop();
        edge.stop();
    }
}
