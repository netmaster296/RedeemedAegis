//! Multi-layer DDoS & Bot Mitigation Engine for Aegis-Edge.
//!
//! Layers:
//! 1. **L3/L4 Stateless Return-Routability Cookies (`CookieEngine`)**:
//!    - 16-byte Wegman-Carter M127 + HMAC-SHA256 stateless cookie with 60s
//!      dual-key rotation, verified in constant time via `aegis_asm::ct_eq_16`.
//!    - Enforces strict anti-amplification bound (`COOKIE_REPLY_LEN / MIN_INIT_LEN = 40 / 147 = 0.27`).
//! 2. **Zero-Alloc Lock-Free Atomic Count-Min Sketch (`AtomicCountMinSketch`)**:
//!    - 4 x 4096 `AtomicU64` counters hashed via SSE4.2 `aegis_asm::crc32c`.
//!    - Tracks per-IP and per-`/24` traffic velocity with zero heap allocations.
//! 3. **Hierarchical Token Bucket & Auto-Ban Shield (`HierarchicalLimiter`)**:
//!    - Enforces per-IP, per-`/24` subnet, and global RPS ceilings with burst
//!      absorption and automatic temporary L4 ban escalation for severe floods.
//! 4. **L7 Behavioral Bot Scorer & Stateless Cookie Challenge (`DdosShield`)**:
//!    - Scores suspicious HTTP clients and issues a stateless cryptographic
//!      `__aegis_chk` challenge cookie bound to `(client_ip, ua_hash, expiry)`.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use aegis_asm::{crc32c, ct_eq_16, secure_zero, wc_mac_m127};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Minimum unauthenticated initiation size (bytes) before a stateless cookie
/// reply is emitted — guarantees amplification ratio <= 40 / 147 = 0.27.
pub const MIN_INIT_PACKET_LEN: usize = 147;
/// Wire length of a stateless cookie challenge reply packet.
pub const COOKIE_REPLY_LEN: usize = 40;
/// Maximum amplification factor (`40 / 147 = 0.2721`).
pub const MAX_AMPLIFICATION_RATIO: f64 = COOKIE_REPLY_LEN as f64 / MIN_INIT_PACKET_LEN as f64;

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

// =========================================================================
// 1. L3/L4 Stateless Cookie Engine (Wegman-Carter M127 + HMAC-SHA256)
// =========================================================================

struct CookieSecrets {
    epoch: u64,
    current: [u8; 32],
    previous: [u8; 32],
}

impl Drop for CookieSecrets {
    fn drop(&mut self) {
        secure_zero(&mut self.current);
        secure_zero(&mut self.previous);
    }
}

pub struct CookieEngine {
    rotation_secs: u64,
    secrets: Mutex<CookieSecrets>,
}

impl CookieEngine {
    pub fn new(rotation_secs: u64) -> Self {
        Self::new_at(rotation_secs, now_unix_secs())
    }

    pub fn new_at(rotation_secs: u64, start_secs: u64) -> Self {
        let mut cur = [0u8; 32];
        let mut prev = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut cur);
        rand::thread_rng().fill_bytes(&mut prev);
        let epoch = start_secs / rotation_secs.max(1);
        Self {
            rotation_secs: rotation_secs.max(1),
            secrets: Mutex::new(CookieSecrets {
                epoch,
                current: cur,
                previous: prev,
            }),
        }
    }

    pub fn from_seed(seed: [u8; 32], rotation_secs: u64) -> Self {
        let epoch = now_unix_secs() / rotation_secs.max(1);
        let mut prev = [0u8; 32];
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&seed).expect("hmac");
        mac.update(b"aegis-cookie-prev-seed-v1");
        prev.copy_from_slice(&mac.finalize().into_bytes());
        Self {
            rotation_secs: rotation_secs.max(1),
            secrets: Mutex::new(CookieSecrets {
                epoch,
                current: seed,
                previous: prev,
            }),
        }
    }

    fn maybe_rotate(&self, now_secs: u64) -> (u64, [u8; 32], [u8; 32]) {
        let cur_epoch = now_secs / self.rotation_secs;
        let mut guard = self.secrets.lock().unwrap();
        if cur_epoch > guard.epoch {
            let mut next_key = [0u8; 32];
            if cur_epoch == guard.epoch + 1 {
                guard.previous = guard.current;
            } else {
                rand::thread_rng().fill_bytes(&mut guard.previous);
            }
            rand::thread_rng().fill_bytes(&mut next_key);
            guard.current = next_key;
            guard.epoch = cur_epoch;
        }
        (guard.epoch, guard.current, guard.previous)
    }

    fn compute_tag(secret: &[u8; 32], epoch: u64, client: IpAddr, port: u16, context: &[u8]) -> [u8; 16] {
        // Derive a per-(client, port, epoch) one-time pad via HMAC-SHA256,
        // then compute the information-theoretic Wegman-Carter M127 MAC using
        // the upper 16 bytes of the rotating secret as the field evaluation key.
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&secret[..16]).expect("hmac key");
        mac.update(b"aegis-cookie-pad-v1");
        mac.update(&epoch.to_le_bytes());
        match client {
            IpAddr::V4(v4) => {
                mac.update(&[4]);
                mac.update(&v4.octets());
            }
            IpAddr::V6(v6) => {
                mac.update(&[6]);
                mac.update(&v6.octets());
            }
        }
        mac.update(&port.to_le_bytes());
        let digest = mac.finalize().into_bytes();
        let mut pad = [0u8; 16];
        pad.copy_from_slice(&digest[..16]);

        let mut key_r = [0u8; 16];
        key_r.copy_from_slice(&secret[16..32]);

        let mut msg = Vec::with_capacity(32 + context.len());
        msg.extend_from_slice(&epoch.to_le_bytes());
        msg.extend_from_slice(&port.to_le_bytes());
        match client {
            IpAddr::V4(v4) => msg.extend_from_slice(&v4.octets()),
            IpAddr::V6(v6) => msg.extend_from_slice(&v6.octets()),
        }
        msg.extend_from_slice(context);
        wc_mac_m127(&key_r, &pad, &msg)
    }

    /// Issue a 16-byte stateless cookie for `(client, port, context)`.
    pub fn issue(&self, client: IpAddr, port: u16, context: &[u8], now_secs: u64) -> [u8; 16] {
        let (epoch, cur, _) = self.maybe_rotate(now_secs);
        Self::compute_tag(&cur, epoch, client, port, context)
    }

    /// Verify a 16-byte stateless cookie in constant time across current and
    /// previous epochs (zero-drop boundary rotation).
    pub fn verify(
        &self,
        cookie: &[u8; 16],
        client: IpAddr,
        port: u16,
        context: &[u8],
        now_secs: u64,
    ) -> bool {
        let (epoch, cur, prev) = self.maybe_rotate(now_secs);
        let expected_cur = Self::compute_tag(&cur, epoch, client, port, context);
        let ok_cur = ct_eq_16(cookie, &expected_cur);
        let expected_prev = Self::compute_tag(&prev, epoch.saturating_sub(1), client, port, context);
        let ok_prev = ct_eq_16(cookie, &expected_prev);
        ok_cur | ok_prev
    }

    /// Enforce anti-amplification on unauthenticated UDP packets: returns
    /// `None` (silently drop) if `incoming_len < MIN_INIT_PACKET_LEN`.
    pub fn issue_udp_challenge(
        &self,
        incoming_len: usize,
        client: IpAddr,
        port: u16,
        context: &[u8],
    ) -> Option<[u8; 16]> {
        if incoming_len < MIN_INIT_PACKET_LEN {
            return None;
        }
        Some(self.issue(client, port, context, now_unix_secs()))
    }
}

// =========================================================================
// 2. Lock-Free Zero-Allocation Atomic Count-Min Sketch (SSE4.2 CRC32C)
// =========================================================================

const CMS_ROWS: usize = 4;
const CMS_COLS: usize = 4096;
const CMS_MASK: usize = CMS_COLS - 1;
const CMS_SEEDS: [u32; CMS_ROWS] = [0x9E37_79B9, 0x85EB_CA6B, 0xC2B2_AE35, 0x27D4_EB2F];

pub struct AtomicCountMinSketch {
    rows: Box<[[AtomicU64; CMS_COLS]; CMS_ROWS]>,
    window_start_ms: AtomicU64,
    window_ms: u64,
}

impl AtomicCountMinSketch {
    pub fn new(window_ms: u64) -> Self {
        let mut vec_rows = Vec::with_capacity(CMS_ROWS);
        for _ in 0..CMS_ROWS {
            let row: [AtomicU64; CMS_COLS] = std::array::from_fn(|_| AtomicU64::new(0));
            vec_rows.push(row);
        }
        let boxed: Box<[[AtomicU64; CMS_COLS]; CMS_ROWS]> =
            vec_rows.into_boxed_slice().try_into().ok().expect("cms rows");
        Self {
            rows: boxed,
            window_start_ms: AtomicU64::new(now_unix_ms()),
            window_ms: window_ms.max(100),
        }
    }

    #[inline]
    fn bucket(seed: u32, key: &[u8]) -> usize {
        let mut buf = [0u8; 24];
        buf[..4].copy_from_slice(&seed.to_le_bytes());
        let n = key.len().min(20);
        buf[4..4 + n].copy_from_slice(&key[..n]);
        (crc32c(&buf[..4 + n]) as usize) & CMS_MASK
    }

    fn maybe_decay(&self, now_ms: u64) {
        let start = self.window_start_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(start) >= self.window_ms {
            if self
                .window_start_ms
                .compare_exchange(start, now_ms, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                // Halve counters instead of hard-zeroing to preserve EWMA burst memory.
                for row in self.rows.iter() {
                    for cell in row.iter() {
                        let v = cell.load(Ordering::Relaxed);
                        if v > 0 {
                            cell.store(v >> 1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
    }

    /// Atomically increment count for `key` and return the conservative min estimate.
    pub fn observe(&self, key: &[u8], delta: u64) -> u64 {
        self.observe_at(key, delta, now_unix_ms())
    }

    pub fn observe_at(&self, key: &[u8], delta: u64, now_ms: u64) -> u64 {
        self.maybe_decay(now_ms);
        let mut min_val = u64::MAX;
        for r in 0..CMS_ROWS {
            let idx = Self::bucket(CMS_SEEDS[r], key);
            let next = self.rows[r][idx].fetch_add(delta, Ordering::Relaxed) + delta;
            if next < min_val {
                min_val = next;
            }
        }
        min_val
    }

    pub fn estimate(&self, key: &[u8]) -> u64 {
        let mut min_val = u64::MAX;
        for r in 0..CMS_ROWS {
            let idx = Self::bucket(CMS_SEEDS[r], key);
            let v = self.rows[r][idx].load(Ordering::Relaxed);
            if v < min_val {
                min_val = v;
            }
        }
        min_val
    }
}

// =========================================================================
// 3. Hierarchical Token Bucket + Auto-Ban + L7 Bot Challenge Shield
// =========================================================================

#[derive(Clone, Debug)]
pub struct ShieldConfig {
    pub per_ip_rps: u64,
    pub per_ip_burst: u64,
    pub per_subnet24_rps: u64,
    pub per_subnet24_burst: u64,
    pub global_rps: u64,
    pub global_burst: u64,
    /// If an IP exceeds this count within a 1s Count-Min window, issue a hard L4 ban.
    pub l4_ban_threshold_per_sec: u64,
    pub l4_ban_duration_secs: u64,
    /// Bot score >= this threshold triggers a stateless cryptographic cookie challenge.
    pub challenge_score_threshold: u32,
    pub challenge_ttl_secs: u64,
    /// Leading zero bits required for client-side SHA-256 Proof-of-Work on `__aegis_chk`.
    /// Default = `16` (~65,536 hashes, ~15ms in JS; stops raw curl challenge replay).
    pub challenge_pow_bits: u8,
    /// When true, even moderate-risk clients receive a challenge.
    pub under_attack_mode: bool,
}

impl Default for ShieldConfig {
    fn default() -> Self {
        Self {
            per_ip_rps: 200,
            per_ip_burst: 400,
            per_subnet24_rps: 1_500,
            per_subnet24_burst: 3_000,
            global_rps: 25_000,
            global_burst: 50_000,
            l4_ban_threshold_per_sec: 500,
            l4_ban_duration_secs: 30,
            challenge_score_threshold: 55,
            challenge_ttl_secs: 120,
            challenge_pow_bits: 16,
            under_attack_mode: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShieldDecision {
    Allow { bot_score: u32 },
    Challenge {
        bot_score: u32,
        reason: &'static str,
        token: String,
        pow_bits: u8,
    },
    RateLimited {
        retry_after_secs: u64,
        scope: &'static str,
    },
    DropL4 {
        reason: &'static str,
        ban_remaining_secs: u64,
    },
}

/// Normalize an HTTP `Host` header for challenge scope binding (lowercase, no `:port` or trailing `.`).
pub fn normalize_challenge_host(host: Option<&str>) -> String {
    let raw = host.unwrap_or("").trim();
    let without_port = if raw.starts_with('[') {
        raw
    } else {
        raw.split(':').next().unwrap_or(raw)
    };
    without_port.trim_end_matches('.').to_ascii_lowercase()
}

/// Map a request path to a coarse privilege/route class so solving a challenge on
/// a static page never unlocks sensitive API/contact/admin endpoints.
pub fn classify_path(path: &str) -> &'static str {
    let low = path.trim().to_ascii_lowercase();
    let clean = low.split('?').next().unwrap_or(&low);
    if clean == "/admin" || clean.starts_with("/admin/") || clean.starts_with("/internal") {
        "admin"
    } else if clean == "/webhooks" || clean.starts_with("/webhooks/") {
        "webhook"
    } else if clean == "/contact" || clean.starts_with("/contact/") {
        "contact"
    } else if clean == "/api" || clean.starts_with("/api/") {
        "api"
    } else if clean == "/edge" || clean.starts_with("/edge/") {
        "edge"
    } else if clean == "/"
        || clean.ends_with(".html")
        || clean.ends_with(".css")
        || clean.ends_with(".js")
        || clean.ends_with(".png")
        || clean.ends_with(".jpg")
        || clean.ends_with(".svg")
        || clean.ends_with(".ico")
        || clean.ends_with(".txt")
        || clean.ends_with(".xml")
        || clean.ends_with(".json")
    {
        "static"
    } else {
        "other"
    }
}

fn leading_zero_bits(hash: &[u8; 32]) -> u32 {
    let mut total = 0u32;
    for &b in hash {
        if b == 0 {
            total += 8;
        } else {
            total += b.leading_zeros();
            break;
        }
    }
    total
}

/// Verify that `SHA-256("aegis-pow-v1|" || challenge || "|" || nonce_hex)` has
/// at least `difficulty_bits` leading zero bits.
pub fn verify_pow_nonce(challenge: &str, nonce_hex: &str, difficulty_bits: u8) -> bool {
    if difficulty_bits == 0 {
        return true;
    }
    if nonce_hex.is_empty()
        || nonce_hex.len() > 32
        || !nonce_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return false;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"aegis-pow-v1|");
    hasher.update(challenge.as_bytes());
    hasher.update(b"|");
    hasher.update(nonce_hex.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    leading_zero_bits(&digest) >= difficulty_bits as u32
}

/// Solve the client-side Proof-of-Work for a challenge seed `<exp_hex>.<tag_hex>`,
/// returning the full cookie value `<exp_hex>.<tag_hex>.<nonce_hex>`.
pub fn solve_challenge_pow(challenge: &str, difficulty_bits: u8) -> String {
    if difficulty_bits == 0 {
        return challenge.to_string();
    }
    let mut nonce: u64 = 0;
    loop {
        let nonce_hex = format!("{nonce:x}");
        if verify_pow_nonce(challenge, &nonce_hex, difficulty_bits) {
            return format!("{challenge}.{nonce_hex}");
        }
        nonce = nonce.wrapping_add(1);
    }
}

#[derive(Clone, Copy)]
struct TokenBucket {
    tokens_milli: u64,
    last_ms: u64,
}

impl TokenBucket {
    fn new(burst: u64, now_ms: u64) -> Self {
        Self {
            tokens_milli: burst.saturating_mul(1000),
            last_ms: now_ms,
        }
    }

    fn take(&mut self, rps: u64, burst: u64, now_ms: u64) -> bool {
        let elapsed_ms = now_ms.saturating_sub(self.last_ms);
        if elapsed_ms > 0 {
            let add = rps.saturating_mul(elapsed_ms);
            let cap = burst.saturating_mul(1000);
            self.tokens_milli = self.tokens_milli.saturating_add(add).min(cap);
            self.last_ms = now_ms;
        }
        if self.tokens_milli >= 1000 {
            self.tokens_milli -= 1000;
            true
        } else {
            false
        }
    }
}

#[repr(align(64))]
struct LimiterShard {
    inner: Mutex<ShardState>,
}

struct ShardState {
    ip_buckets: HashMap<[u8; 16], TokenBucket>,
    subnet_buckets: HashMap<[u8; 4], TokenBucket>,
    bans: HashMap<[u8; 16], u64>, // ban_until_secs
    waf_strikes: HashMap<[u8; 16], u32>,
}

const NUM_SHARDS: usize = 32;

pub struct ShieldStatsSnapshot {
    pub total_checked: u64,
    pub allowed: u64,
    pub challenged: u64,
    pub challenge_passed: u64,
    pub rate_limited: u64,
    pub l4_dropped: u64,
    pub active_bans: usize,
    pub under_attack_mode: bool,
}

pub struct DdosShield {
    config: Mutex<ShieldConfig>,
    cookies: CookieEngine,
    l7_cookies: CookieEngine,
    cms_ip: AtomicCountMinSketch,
    cms_subnet: AtomicCountMinSketch,
    shards: [LimiterShard; NUM_SHARDS],
    global_bucket: Mutex<TokenBucket>,
    total_checked: AtomicU64,
    allowed: AtomicU64,
    challenged: AtomicU64,
    challenge_passed: AtomicU64,
    rate_limited: AtomicU64,
    l4_dropped: AtomicU64,
}

fn ip_key(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, o[0], o[1], o[2], o[3]]
        }
        IpAddr::V6(v6) => v6.octets(),
    }
}

fn subnet24_key(ip: IpAddr) -> [u8; 4] {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            [o[0], o[1], o[2], 0]
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            [o[0], o[1], o[2], o[3]]
        }
    }
}

impl DdosShield {
    pub fn new(config: ShieldConfig) -> Self {
        let now_ms = now_unix_ms();
        let global_burst = config.global_burst;
        let l7_rot = config.challenge_ttl_secs.max(60);
        Self {
            config: Mutex::new(config),
            cookies: CookieEngine::new(60),
            l7_cookies: CookieEngine::new(l7_rot),
            cms_ip: AtomicCountMinSketch::new(1000),
            cms_subnet: AtomicCountMinSketch::new(1000),
            shards: std::array::from_fn(|_| LimiterShard {
                inner: Mutex::new(ShardState {
                    ip_buckets: HashMap::new(),
                    subnet_buckets: HashMap::new(),
                    bans: HashMap::new(),
                    waf_strikes: HashMap::new(),
                }),
            }),
            global_bucket: Mutex::new(TokenBucket::new(global_burst, now_ms)),
            total_checked: AtomicU64::new(0),
            allowed: AtomicU64::new(0),
            challenged: AtomicU64::new(0),
            challenge_passed: AtomicU64::new(0),
            rate_limited: AtomicU64::new(0),
            l4_dropped: AtomicU64::new(0),
        }
    }

    pub fn cookie_engine(&self) -> &CookieEngine {
        &self.cookies
    }

    pub fn set_under_attack_mode(&self, enabled: bool) {
        self.config.lock().unwrap().under_attack_mode = enabled;
    }

    pub fn config_snapshot(&self) -> ShieldConfig {
        self.config.lock().unwrap().clone()
    }

    fn shard_for(key: &[u8]) -> usize {
        (crc32c(key) as usize) & (NUM_SHARDS - 1)
    }

    /// Record a WAF violation strike against `ip`; after 5 strikes auto-ban at L4.
    pub fn record_waf_strike(&self, ip: IpAddr) {
        let key = ip_key(ip);
        let shard = &self.shards[Self::shard_for(&key)];
        let ban_secs = self.config.lock().unwrap().l4_ban_duration_secs;
        let mut st = shard.inner.lock().unwrap();
        let mut should_ban = false;
        {
            let strikes = st.waf_strikes.entry(key).or_insert(0);
            *strikes = strikes.saturating_add(1);
            if *strikes >= 5 {
                *strikes = 0;
                should_ban = true;
            }
        }
        if should_ban {
            st.bans.insert(key, now_unix_secs() + ban_secs);
        }
    }

    pub fn ban_ip(&self, ip: IpAddr, duration_secs: u64) {
        let key = ip_key(ip);
        let shard = &self.shards[Self::shard_for(&key)];
        shard
            .inner
            .lock()
            .unwrap()
            .bans
            .insert(key, now_unix_secs() + duration_secs);
    }

    pub fn clear_bans(&self) {
        for s in &self.shards {
            let mut st = s.inner.lock().unwrap();
            st.bans.clear();
            st.waf_strikes.clear();
        }
    }

    fn build_challenge_ctx(exp: u64, user_agent: &str, host: &str, path: &str) -> [u8; 20] {
        let ua_crc = crc32c(user_agent.as_bytes());
        let host_norm = normalize_challenge_host(Some(host));
        let host_crc = crc32c(host_norm.as_bytes());
        let pclass = classify_path(path);
        let pclass_crc = crc32c(pclass.as_bytes());
        let mut ctx = [0u8; 20];
        ctx[..8].copy_from_slice(&exp.to_le_bytes());
        ctx[8..12].copy_from_slice(&ua_crc.to_le_bytes());
        ctx[12..16].copy_from_slice(&host_crc.to_le_bytes());
        ctx[16..20].copy_from_slice(&pclass_crc.to_le_bytes());
        ctx
    }

    /// Generate a signed, unsolved `__aegis_chk` challenge seed bound to
    /// `(ip, user_agent, host, path_class, expiry)`. Clients must also attach a
    /// valid SHA-256 Proof-of-Work nonce when `challenge_pow_bits > 0`.
    pub fn issue_challenge_token_scoped(
        &self,
        ip: IpAddr,
        user_agent: &str,
        host: &str,
        path: &str,
        now_secs: u64,
    ) -> String {
        let ttl = self.config.lock().unwrap().challenge_ttl_secs;
        let exp = now_secs + ttl;
        let ctx = Self::build_challenge_ctx(exp, user_agent, host, path);
        let tag = self.l7_cookies.issue(ip, 0, &ctx, now_secs);
        format!("{exp:x}.{}", hex::encode(tag))
    }

    /// Backwards-compatible wrapper bound to default host `""` and path `"/"`.
    pub fn issue_challenge_token(&self, ip: IpAddr, user_agent: &str, now_secs: u64) -> String {
        self.issue_challenge_token_scoped(ip, user_agent, "", "/", now_secs)
    }

    /// Verify a solved `__aegis_chk=<exp_hex>.<tag_hex>.<nonce_hex>` cookie bound
    /// to `(ip, user_agent, host, path_class, expiry)` AND Proof-of-Work difficulty.
    pub fn verify_challenge_cookie_scoped(
        &self,
        cookie_header: Option<&str>,
        ip: IpAddr,
        user_agent: &str,
        host: &str,
        path: &str,
        now_secs: u64,
    ) -> bool {
        let Some(hdr) = cookie_header else {
            return false;
        };
        let (pow_bits, max_ttl) = {
            let cfg = self.config.lock().unwrap();
            (cfg.challenge_pow_bits, cfg.challenge_ttl_secs)
        };
        for part in hdr.split(';') {
            let trimmed = part.trim();
            if let Some(val) = trimmed.strip_prefix("__aegis_chk=") {
                let mut split = val.split('.');
                let (Some(exp_hex), Some(tag_hex)) = (split.next(), split.next()) else {
                    continue;
                };
                let nonce_opt = split.next();
                if split.next().is_some() {
                    continue;
                }
                let Ok(exp) = u64::from_str_radix(exp_hex, 16) else {
                    continue;
                };
                if exp < now_secs || exp > now_secs.saturating_add(max_ttl).saturating_add(60) {
                    continue;
                }
                let Ok(tag_bytes) = hex::decode(tag_hex) else {
                    continue;
                };
                if tag_bytes.len() != 16 {
                    continue;
                }
                let mut tag = [0u8; 16];
                tag.copy_from_slice(&tag_bytes);
                let ctx = Self::build_challenge_ctx(exp, user_agent, host, path);
                if !self.l7_cookies.verify(&tag, ip, 0, &ctx, now_secs) {
                    continue;
                }
                if pow_bits > 0 {
                    let Some(nonce_hex) = nonce_opt else {
                        continue;
                    };
                    let seed = format!("{exp_hex}.{tag_hex}");
                    if !verify_pow_nonce(&seed, nonce_hex, pow_bits) {
                        continue;
                    }
                }
                return true;
            }
        }
        false
    }

    /// Backwards-compatible cookie verifier for default host `""` and path `"/"`.
    pub fn verify_challenge_cookie(
        &self,
        cookie_header: Option<&str>,
        ip: IpAddr,
        user_agent: &str,
        now_secs: u64,
    ) -> bool {
        self.verify_challenge_cookie_scoped(cookie_header, ip, user_agent, "", "/", now_secs)
    }

    /// Evaluate an incoming L4/L7 HTTP request through all DDoS & bot layers
    /// with full Host and path-class binding for cryptographic challenges.
    pub fn inspect_http_scoped(
        &self,
        ip: IpAddr,
        user_agent: Option<&str>,
        has_accept: bool,
        host: Option<&str>,
        path: &str,
        cookie_header: Option<&str>,
    ) -> ShieldDecision {
        self.inspect_http_scoped_at(
            ip,
            user_agent,
            has_accept,
            host,
            path,
            cookie_header,
            now_unix_ms(),
        )
    }

    /// Backwards-compatible entry point (prefer `inspect_http_scoped` in HTTP servers).
    pub fn inspect_http(
        &self,
        ip: IpAddr,
        user_agent: Option<&str>,
        has_accept: bool,
        has_host: bool,
        cookie_header: Option<&str>,
    ) -> ShieldDecision {
        self.inspect_http_scoped_at(
            ip,
            user_agent,
            has_accept,
            if has_host { Some("") } else { None },
            "/",
            cookie_header,
            now_unix_ms(),
        )
    }

    pub fn inspect_http_at(
        &self,
        ip: IpAddr,
        user_agent: Option<&str>,
        has_accept: bool,
        has_host: bool,
        cookie_header: Option<&str>,
        now_ms: u64,
    ) -> ShieldDecision {
        self.inspect_http_scoped_at(
            ip,
            user_agent,
            has_accept,
            if has_host { Some("") } else { None },
            "/",
            cookie_header,
            now_ms,
        )
    }

    pub fn inspect_http_scoped_at(
        &self,
        ip: IpAddr,
        user_agent: Option<&str>,
        has_accept: bool,
        host: Option<&str>,
        path: &str,
        cookie_header: Option<&str>,
        now_ms: u64,
    ) -> ShieldDecision {
        let has_host = host.is_some();
        let host_str = host.unwrap_or("");
        self.total_checked.fetch_add(1, Ordering::Relaxed);
        let now_secs = now_ms / 1000;
        let cfg = self.config_snapshot();
        let ipk = ip_key(ip);
        let subk = subnet24_key(ip);

        // 1) Fast L4 ban check + Count-Min Sketch flood detector
        let ip_shard = &self.shards[Self::shard_for(&ipk)];
        let prior_strikes = {
            let mut st = ip_shard.inner.lock().unwrap();
            if let Some(&until) = st.bans.get(&ipk) {
                if now_secs < until {
                    self.l4_dropped.fetch_add(1, Ordering::Relaxed);
                    return ShieldDecision::DropL4 {
                        reason: "active_l4_ban",
                        ban_remaining_secs: until - now_secs,
                    };
                } else {
                    st.bans.remove(&ipk);
                }
            }
            st.waf_strikes.get(&ipk).copied().unwrap_or(0)
        };

        let ip_vel = self.cms_ip.observe_at(&ipk, 1, now_ms);
        let _sub_vel = self.cms_subnet.observe_at(&subk, 1, now_ms);
        if ip_vel > cfg.l4_ban_threshold_per_sec {
            let mut st = ip_shard.inner.lock().unwrap();
            st.bans.insert(ipk, now_secs + cfg.l4_ban_duration_secs);
            self.l4_dropped.fetch_add(1, Ordering::Relaxed);
            return ShieldDecision::DropL4 {
                reason: "cms_volumetric_flood",
                ban_remaining_secs: cfg.l4_ban_duration_secs,
            };
        }

        // 2) Hierarchical Token Buckets: Global -> /24 -> Per-IP
        {
            let mut gb = self.global_bucket.lock().unwrap();
            if !gb.take(cfg.global_rps, cfg.global_burst, now_ms) {
                self.rate_limited.fetch_add(1, Ordering::Relaxed);
                return ShieldDecision::RateLimited {
                    retry_after_secs: 1,
                    scope: "global",
                };
            }
        }
        {
            let sub_shard = &self.shards[Self::shard_for(&subk)];
            let mut st = sub_shard.inner.lock().unwrap();
            if st.subnet_buckets.len() > 8192 {
                st.subnet_buckets.clear();
            }
            let b = st
                .subnet_buckets
                .entry(subk)
                .or_insert_with(|| TokenBucket::new(cfg.per_subnet24_burst, now_ms));
            if !b.take(cfg.per_subnet24_rps, cfg.per_subnet24_burst, now_ms) {
                self.rate_limited.fetch_add(1, Ordering::Relaxed);
                return ShieldDecision::RateLimited {
                    retry_after_secs: 1,
                    scope: "subnet_24",
                };
            }
        }
        {
            let mut st = ip_shard.inner.lock().unwrap();
            if st.ip_buckets.len() > 16384 {
                st.ip_buckets.clear();
            }
            let b = st
                .ip_buckets
                .entry(ipk)
                .or_insert_with(|| TokenBucket::new(cfg.per_ip_burst, now_ms));
            if !b.take(cfg.per_ip_rps, cfg.per_ip_burst, now_ms) {
                self.rate_limited.fetch_add(1, Ordering::Relaxed);
                return ShieldDecision::RateLimited {
                    retry_after_secs: 1,
                    scope: "per_ip",
                };
            }
        }

        // 3) L7 Behavioral Bot Scoring + Stateless Cryptographic Cookie Challenge
        let ua = user_agent.unwrap_or("");
        let mut score: u32 = 0;
        if ua.is_empty() {
            score += 45;
        } else {
            let low = ua.to_ascii_lowercase();
            if low.contains("sqlmap")
                || low.contains("nikto")
                || low.contains("masscan")
                || low.contains("zgrab")
                || low.contains("hydra")
                || low.contains("acunetix")
                || low.contains("python-requests/bot-flood")
            {
                score += 75;
            }
        }
        if !has_accept {
            score += 15;
        }
        if !has_host {
            score += 20;
        }
        if ip_vel > (cfg.per_ip_rps / 2).max(10) {
            score += 25;
        }
        score += prior_strikes.saturating_mul(20);
        if cfg.under_attack_mode {
            score += 40;
        }
        let score = score.min(100);

        if score >= cfg.challenge_score_threshold {
            if self.verify_challenge_cookie_scoped(
                cookie_header,
                ip,
                ua,
                host_str,
                path,
                now_secs,
            ) {
                self.challenge_passed.fetch_add(1, Ordering::Relaxed);
                self.allowed.fetch_add(1, Ordering::Relaxed);
                return ShieldDecision::Allow { bot_score: score };
            }
            let token = self.issue_challenge_token_scoped(ip, ua, host_str, path, now_secs);
            self.challenged.fetch_add(1, Ordering::Relaxed);
            return ShieldDecision::Challenge {
                bot_score: score,
                reason: if cfg.under_attack_mode {
                    "under_attack_mode"
                } else {
                    "high_bot_score"
                },
                token,
                pow_bits: cfg.challenge_pow_bits,
            };
        }

        self.allowed.fetch_add(1, Ordering::Relaxed);
        ShieldDecision::Allow { bot_score: score }
    }

    pub fn stats(&self) -> ShieldStatsSnapshot {
        let now = now_unix_secs();
        let active_bans = self
            .shards
            .iter()
            .map(|s| {
                s.inner
                    .lock()
                    .unwrap()
                    .bans
                    .values()
                    .filter(|&&u| u > now)
                    .count()
            })
            .sum();
        ShieldStatsSnapshot {
            total_checked: self.total_checked.load(Ordering::Relaxed),
            allowed: self.allowed.load(Ordering::Relaxed),
            challenged: self.challenged.load(Ordering::Relaxed),
            challenge_passed: self.challenge_passed.load(Ordering::Relaxed),
            rate_limited: self.rate_limited.load(Ordering::Relaxed),
            l4_dropped: self.l4_dropped.load(Ordering::Relaxed),
            active_bans,
            under_attack_mode: self.config.lock().unwrap().under_attack_mode,
        }
    }
}

/// Build an HTML Proof-of-Work verification page that requires the browser to
/// compute a SHA-256 nonce over the server-signed challenge seed before setting
/// `__aegis_chk=<seed>.<nonce>`. Never prints a pre-solved replay cookie.
pub fn challenge_html_page(
    challenge: &str,
    pow_bits: u8,
    request_path: &str,
    is_tls: bool,
) -> String {
    // Strictly sanitize & neutralize JS string / XSS / open-redirect characters
    let mut safe_path: String = request_path
        .chars()
        .filter(|&c| {
            (c as u32) >= 0x20
                && c != '\x7f'
                && !matches!(c, '"' | '\'' | '<' | '>' | '\\' | '`')
        })
        .collect();
    if !safe_path.starts_with('/') {
        safe_path.insert(0, '/');
    }
    while safe_path.starts_with("//") {
        safe_path.remove(0);
    }
    let secure_attr = if is_tls { "; Secure" } else { "" };
    // Compact zero-dependency SHA-256 PoW solver (WebCrypto + pure-JS fallback)
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Security Verification</title>\
        <script>(async function(){{\
        var c=\"{challenge}\",b={pow_bits},p=\"{safe_path}\",s=\"{secure_attr}\";\
        function ok(u){{var z=0;for(var i=0;i<u.length;i++){{var v=u[i];if(v===0){{z+=8;}}else{{z+=Math.clz32(v)-24;break;}}}}return z>=b;}}\
        function sha256fb(str){{\
          var d=[],i,j,k=[],h=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];\
          for(i=0;i<str.length;i++)d.push(str.charCodeAt(i)&255);\
          var l=d.length*8;d.push(128);while((d.length%64)!==56)d.push(0);\
          for(i=7;i>=0;i--)d.push((i<4?(l/Math.pow(2,i*8)):0)&255);\
          var pr=function(n){{for(var x=2;x*x<=n;x++)if(n%x===0)return 0;return 1;}};\
          for(i=2;k.length<64;i++)if(pr(i))k.push((Math.pow(i,1/3)%1)*4294967296|0);\
          var rr=function(v,n){{return(v>>>n)|(v<<(32-n));}};\
          for(i=0;i<d.length;i+=64){{\
            var w=[];for(j=0;j<16;j++)w[j]=(d[i+j*4]<<24)|(d[i+j*4+1]<<16)|(d[i+j*4+2]<<8)|d[i+j*4+3];\
            for(j=16;j<64;j++){{var s0=rr(w[j-15],7)^rr(w[j-15],18)^(w[j-15]>>>3),s1=rr(w[j-2],17)^rr(w[j-2],19)^(w[j-2]>>>10);w[j]=(w[j-16]+s0+w[j-7]+s1)|0;}}\
            var a=h[0],bb=h[1],cc=h[2],dd=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];\
            for(j=0;j<64;j++){{var S1=rr(e,6)^rr(e,11)^rr(e,25),ch=(e&f)^((~e)&g),t1=(hh+S1+ch+k[j]+w[j])|0,S0=rr(a,2)^rr(a,13)^rr(a,22),maj=(a&bb)^(a&cc)^(bb&cc),t2=(S0+maj)|0;hh=g;g=f;f=e;e=(dd+t1)|0;dd=cc;cc=bb;bb=a;a=(t1+t2)|0;}}\
            h[0]=(h[0]+a)|0;h[1]=(h[1]+bb)|0;h[2]=(h[2]+cc)|0;h[3]=(h[3]+dd)|0;h[4]=(h[4]+e)|0;h[5]=(h[5]+f)|0;h[6]=(h[6]+g)|0;h[7]=(h[7]+hh)|0;\
          }}\
          var o=new Uint8Array(32);for(i=0;i<8;i++){{o[i*4]=(h[i]>>>24)&255;o[i*4+1]=(h[i]>>>16)&255;o[i*4+2]=(h[i]>>>8)&255;o[i*4+3]=h[i]&255;}}return o;\
        }}\
        var enc=new TextEncoder(),sub=(window.crypto&&crypto.subtle)?crypto.subtle:null;\
        for(var n=0;;n++){{\
          var hx=n.toString(16),inp=\"aegis-pow-v1|\"+c+\"|\"+hx;\
          var dig=sub?new Uint8Array(await sub.digest(\"SHA-256\",enc.encode(inp))):sha256fb(inp);\
          if(b===0||ok(dig)){{document.cookie=\"__aegis_chk=\"+(b===0?c:(c+\".\"+hx))+\"; Path=/; SameSite=Lax\"+s;location.replace(p);return;}}\
        }}}})();</script>\
        </head><body style=\"background:#0b1020;color:#e2e8f0;font-family:monospace;padding:2rem\">\
        <h2>Checking your browser...</h2>\
        <p>JavaScript verification is required to continue.</p></body></html>"
    )
}

/// Helper for parsing IPv4 strings safely.
pub fn parse_client_ip(s: &str) -> IpAddr {
    s.parse::<IpAddr>()
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stateless_cookie_rotation_and_anti_amplification() {
        let t0 = 1_700_000_000u64;
        let eng = CookieEngine::new_at(60, t0);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));

        // Packet smaller than MIN_INIT_PACKET_LEN must be dropped (zero amp)
        assert!(eng.issue_udp_challenge(64, ip, 44321, b"init").is_none());
        assert!(MAX_AMPLIFICATION_RATIO < 0.28);

        let c = eng.issue(ip, 44321, b"hello", t0);
        assert!(eng.verify(&c, ip, 44321, b"hello", t0));
        // Wrong IP or tampered byte fails in constant time
        assert!(!eng.verify(&c, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 44321, b"hello", t0));
        let mut bad = c;
        bad[7] ^= 0x01;
        assert!(!eng.verify(&bad, ip, 44321, b"hello", t0));

        // Still valid one epoch later (graceful previous-epoch overlap)
        assert!(eng.verify(&c, ip, 44321, b"hello", t0 + 60));
        // Expired two epochs later
        assert!(!eng.verify(&c, ip, 44321, b"hello", t0 + 180));
    }

    #[test]
    fn count_min_sketch_and_l4_flood_ban_preserve_honest_clients() {
        let cfg = ShieldConfig {
            per_ip_rps: 20,
            per_ip_burst: 20,
            l4_ban_threshold_per_sec: 40,
            l4_ban_duration_secs: 30,
            ..Default::default()
        };
        let shield = DdosShield::new(cfg);
        let attacker = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        let honest = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5));
        let now = 1_700_000_000_000u64;

        let mut rate_limited = 0;
        let mut l4_dropped = 0;
        for _ in 0..60 {
            match shield.inspect_http_at(attacker, Some("Mozilla/5.0"), true, true, None, now) {
                ShieldDecision::RateLimited { .. } => rate_limited += 1,
                ShieldDecision::DropL4 { .. } => l4_dropped += 1,
                _ => {}
            }
        }
        assert!(rate_limited > 0, "expected per-IP rate limiting before hard ban");
        assert!(l4_dropped > 0, "expected automatic L4 ban on volumetric flood");

        // Honest client on a different IP is completely unaffected!
        assert!(matches!(
            shield.inspect_http_at(honest, Some("Mozilla/5.0"), true, true, None, now),
            ShieldDecision::Allow { .. }
        ));
    }

    #[test]
    fn bot_challenge_issue_and_pass_roundtrip() {
        let shield = DdosShield::new(ShieldConfig::default());
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12));
        let ua = "sqlmap/1.8";
        let now = 1_700_000_100_000u64;

        let dec = shield.inspect_http_scoped_at(ip, Some(ua), true, Some("example.com"), "/api/data", None, now);
        let (seed, pow_bits) = match dec {
            ShieldDecision::Challenge { token, bot_score, pow_bits, .. } => {
                assert!(bot_score >= 55);
                (token, pow_bits)
            }
            other => panic!("expected Challenge, got {other:?}"),
        };

        // Raw replay of unsolved challenge seed MUST be rejected!
        let raw_cookie = format!("foo=bar; __aegis_chk={seed}");
        let dec_raw = shield.inspect_http_scoped_at(ip, Some(ua), true, Some("example.com"), "/api/data", Some(&raw_cookie), now + 500);
        assert!(matches!(dec_raw, ShieldDecision::Challenge { .. }), "unsolved challenge seed MUST NOT pass!");

        // Solving the Proof-of-Work passes verification on matching (ip, ua, host, path_class)
        let solved = solve_challenge_pow(&seed, pow_bits);
        let cookie_hdr = format!("foo=bar; __aegis_chk={solved}");
        let dec2 = shield.inspect_http_scoped_at(ip, Some(ua), true, Some("example.com"), "/api/other", Some(&cookie_hdr), now + 500);
        assert!(matches!(dec2, ShieldDecision::Allow { .. }));

        // Replaying the solved cookie on a DIFFERENT Host MUST fail!
        let dec_host = shield.inspect_http_scoped_at(ip, Some(ua), true, Some("billing.example.com"), "/api/data", Some(&cookie_hdr), now + 500);
        assert!(matches!(dec_host, ShieldDecision::Challenge { .. }), "cross-host replay MUST fail");

        // Replaying the solved cookie on a DIFFERENT path class (api -> admin) MUST fail!
        let dec_path = shield.inspect_http_scoped_at(ip, Some(ua), true, Some("example.com"), "/admin/panel", Some(&cookie_hdr), now + 500);
        assert!(matches!(dec_path, ShieldDecision::Challenge { .. }), "cross-path-class replay MUST fail");

        // Replaying the same cookie from a DIFFERENT IP fails!
        let other_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 13));
        let dec3 = shield.inspect_http_scoped_at(other_ip, Some(ua), true, Some("example.com"), "/api/data", Some(&cookie_hdr), now + 500);
        assert!(matches!(dec3, ShieldDecision::Challenge { .. }));

        // Replaying after 120s TTL expiry MUST fail!
        let dec_exp = shield.inspect_http_scoped_at(ip, Some(ua), true, Some("example.com"), "/api/data", Some(&cookie_hdr), now + 130_000);
        assert!(matches!(dec_exp, ShieldDecision::Challenge { .. }), "expired token MUST fail");
    }
}
