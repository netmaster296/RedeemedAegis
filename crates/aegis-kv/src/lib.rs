//! Sharded CAS Edge KV Store & Tiered HTTP Edge Cache for Aegis-Edge.
//!
//! 1. **`EdgeKvStore`** (inspired by `zos-hlasm-kvstore`):
//!    - 64 cache-line-padded shards (`#[repr(align(64))]`) indexed via hardware
//!      SSE4.2 `crc32c`.
//!    - Monotonic per-key versioning with optimistic Compare-And-Swap (`put_if_version`),
//!      per-key TTL expiration, tombstone deletion, on-demand compaction, and
//!      CRC32C-verified binary snapshots (`AKV1` wire format).
//! 2. **`EdgeCache`**:
//!    - Full HTTP `Cache-Control` (`max-age`, `s-maxage`, `no-store`, `private`,
//!      `stale-while-revalidate`), `ETag`/`If-None-Match`, `Vary` header keying.
//!    - **Singleflight Request Coalescing**: collapses N concurrent cold-miss
//!      requests for the same cache key into 1 origin fetch (zero thundering herd).
//!    - **Instant Purge**: exact URL, path prefix, `Cache-Tag`, or wildcard `*`.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use aegis_asm::{crc32c, fnv1a_64, secure_zero};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;

const KV_SHARDS: usize = 64;
const SNAPSHOT_MAGIC: &[u8; 4] = b"AKV1";
const ENCRYPTED_SNAPSHOT_MAGIC: &[u8; 4] = b"AKV2";

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

// =========================================================================
// 1. Sharded Optimistic-CAS Edge KV Store
// =========================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvValue {
    pub value: Vec<u8>,
    pub version: u64,
    pub expires_at_ms: Option<u64>,
}

#[derive(Clone)]
struct KvSlot {
    value: Vec<u8>,
    version: u64,
    expires_at_ms: Option<u64>,
    tombstone: bool,
}

impl Drop for KvSlot {
    fn drop(&mut self) {
        secure_zero(&mut self.value);
    }
}

#[repr(align(64))]
struct KvShard {
    map: RwLock<HashMap<String, KvSlot>>,
}

#[derive(Clone, Debug)]
pub struct KvStatsSnapshot {
    pub live_keys: usize,
    pub tombstones: usize,
    pub hits: u64,
    pub misses: u64,
    pub puts: u64,
    pub cas_conflicts: u64,
    pub compactions: u64,
}

pub struct EdgeKvStore {
    shards: [KvShard; KV_SHARDS],
    hits: AtomicU64,
    misses: AtomicU64,
    puts: AtomicU64,
    cas_conflicts: AtomicU64,
    compactions: AtomicU64,
}

impl Default for EdgeKvStore {
    fn default() -> Self {
        Self::new()
    }
}

impl EdgeKvStore {
    pub fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| KvShard {
                map: RwLock::new(HashMap::new()),
            }),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            puts: AtomicU64::new(0),
            cas_conflicts: AtomicU64::new(0),
            compactions: AtomicU64::new(0),
        }
    }

    #[inline]
    fn shard_idx(key: &str) -> usize {
        (crc32c(key.as_bytes()) as usize) & (KV_SHARDS - 1)
    }

    pub fn get(&self, key: &str) -> Option<KvValue> {
        self.get_at(key, now_unix_ms())
    }

    pub fn get_at(&self, key: &str, now_ms: u64) -> Option<KvValue> {
        let shard = &self.shards[Self::shard_idx(key)];
        let map = shard.map.read().unwrap();
        if let Some(slot) = map.get(key) {
            let expired = slot.expires_at_ms.is_some_and(|exp| now_ms >= exp);
            if !slot.tombstone && !expired {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Some(KvValue {
                    value: slot.value.clone(),
                    version: slot.version,
                    expires_at_ms: slot.expires_at_ms,
                });
            }
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    pub fn put(&self, key: impl Into<String>, value: Vec<u8>, ttl_secs: Option<u64>) -> u64 {
        self.put_at(key, value, ttl_secs, now_unix_ms())
    }

    pub fn put_at(
        &self,
        key: impl Into<String>,
        value: Vec<u8>,
        ttl_secs: Option<u64>,
        now_ms: u64,
    ) -> u64 {
        let key = key.into();
        let shard = &self.shards[Self::shard_idx(&key)];
        let mut map = shard.map.write().unwrap();
        let next_ver = map.get(&key).map(|s| s.version + 1).unwrap_or(1);
        let expires_at_ms = ttl_secs.map(|s| now_ms.saturating_add(s.saturating_mul(1000)));
        map.insert(
            key,
            KvSlot {
                value,
                version: next_ver,
                expires_at_ms,
                tombstone: false,
            },
        );
        self.puts.fetch_add(1, Ordering::Relaxed);
        next_ver
    }

    /// Optimistic Compare-And-Swap write: succeeds only if current version matches
    /// `expected_version` (use `0` for insert-if-absent).
    pub fn put_if_version(
        &self,
        key: impl Into<String>,
        expected_version: u64,
        value: Vec<u8>,
        ttl_secs: Option<u64>,
    ) -> Result<u64, u64> {
        let key = key.into();
        let now_ms = now_unix_ms();
        let shard = &self.shards[Self::shard_idx(&key)];
        let mut map = shard.map.write().unwrap();
        let cur_ver = match map.get(&key) {
            Some(s) if !s.tombstone && !s.expires_at_ms.is_some_and(|e| now_ms >= e) => s.version,
            Some(s) => {
                if expected_version == 0 {
                    0
                } else {
                    s.version
                }
            }
            None => 0,
        };
        if cur_ver != expected_version {
            self.cas_conflicts.fetch_add(1, Ordering::Relaxed);
            return Err(cur_ver);
        }
        let next_ver = map.get(&key).map(|s| s.version + 1).unwrap_or(1);
        let expires_at_ms = ttl_secs.map(|s| now_ms.saturating_add(s.saturating_mul(1000)));
        map.insert(
            key,
            KvSlot {
                value,
                version: next_ver,
                expires_at_ms,
                tombstone: false,
            },
        );
        self.puts.fetch_add(1, Ordering::Relaxed);
        Ok(next_ver)
    }

    pub fn delete(&self, key: &str) -> bool {
        let shard = &self.shards[Self::shard_idx(key)];
        let mut map = shard.map.write().unwrap();
        if let Some(slot) = map.get_mut(key) {
            if !slot.tombstone {
                slot.tombstone = true;
                secure_zero(&mut slot.value);
                slot.value.clear();
                slot.version += 1;
                return true;
            }
        }
        false
    }

    /// Reclaim all tombstoned and expired slots across all 64 shards.
    pub fn compact(&self) -> usize {
        self.compact_at(now_unix_ms())
    }

    pub fn compact_at(&self, now_ms: u64) -> usize {
        let mut removed = 0usize;
        for shard in &self.shards {
            let mut map = shard.map.write().unwrap();
            let before = map.len();
            map.retain(|_, s| !s.tombstone && !s.expires_at_ms.is_some_and(|e| now_ms >= e));
            removed += before - map.len();
        }
        self.compactions.fetch_add(1, Ordering::Relaxed);
        removed
    }

    pub fn list_prefix(&self, prefix: &str, limit: usize) -> Vec<String> {
        let now_ms = now_unix_ms();
        let mut out = Vec::new();
        for shard in &self.shards {
            let map = shard.map.read().unwrap();
            for (k, v) in map.iter() {
                if !v.tombstone
                    && !v.expires_at_ms.is_some_and(|e| now_ms >= e)
                    && k.starts_with(prefix)
                {
                    out.push(k.clone());
                    if out.len() >= limit {
                        out.sort();
                        return out;
                    }
                }
            }
        }
        out.sort();
        out
    }

    /// Serialize all live keys into an `AKV1` binary snapshot protected by SSE4.2 CRC32C.
    pub fn snapshot_bytes(&self) -> Vec<u8> {
        let now_ms = now_unix_ms();
        let mut body = Vec::new();
        let mut count = 0u32;
        body.extend_from_slice(SNAPSHOT_MAGIC);
        body.extend_from_slice(&0u32.to_le_bytes()); // count placeholder
        for shard in &self.shards {
            let map = shard.map.read().unwrap();
            for (k, v) in map.iter() {
                if v.tombstone || v.expires_at_ms.is_some_and(|e| now_ms >= e) {
                    continue;
                }
                count += 1;
                body.extend_from_slice(&(k.len() as u32).to_le_bytes());
                body.extend_from_slice(k.as_bytes());
                body.extend_from_slice(&v.version.to_le_bytes());
                body.extend_from_slice(&v.expires_at_ms.unwrap_or(0).to_le_bytes());
                body.extend_from_slice(&(v.value.len() as u32).to_le_bytes());
                body.extend_from_slice(&v.value);
            }
        }
        body[4..8].copy_from_slice(&count.to_le_bytes());
        let csum = crc32c(&body);
        body.extend_from_slice(&csum.to_le_bytes());
        body
    }

    /// Restore keys from a CRC32C-verified `AKV1` snapshot.
    pub fn restore_bytes(&self, data: &[u8]) -> Result<usize, &'static str> {
        if data.len() < 12 || &data[..4] != SNAPSHOT_MAGIC {
            return Err("invalid snapshot header");
        }
        let payload = &data[..data.len() - 4];
        let expected_crc = u32::from_le_bytes(data[data.len() - 4..].try_into().unwrap());
        if crc32c(payload) != expected_crc {
            return Err("snapshot CRC32C mismatch");
        }
        let count = u32::from_le_bytes(payload[4..8].try_into().unwrap()) as usize;
        let mut pos = 8usize;
        for _ in 0..count {
            if pos + 4 > payload.len() {
                return Err("truncated key length");
            }
            let klen = u32::from_le_bytes(payload[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + klen + 20 > payload.len() {
                return Err("truncated entry");
            }
            let key = std::str::from_utf8(&payload[pos..pos + klen])
                .map_err(|_| "invalid utf8 key")?
                .to_string();
            pos += klen;
            let version = u64::from_le_bytes(payload[pos..pos + 8].try_into().unwrap());
            pos += 8;
            let exp_raw = u64::from_le_bytes(payload[pos..pos + 8].try_into().unwrap());
            pos += 8;
            let vlen = u32::from_le_bytes(payload[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + vlen > payload.len() {
                return Err("truncated value");
            }
            let value = payload[pos..pos + vlen].to_vec();
            pos += vlen;

            let shard = &self.shards[Self::shard_idx(&key)];
            shard.map.write().unwrap().insert(
                key,
                KvSlot {
                    value,
                    version,
                    expires_at_ms: if exp_raw == 0 { None } else { Some(exp_raw) },
                    tombstone: false,
                },
            );
        }
        Ok(count)
    }

    /// Serialize all live keys into an **AKV2 AEAD Encrypted-at-Rest Snapshot**
    /// (`ChaCha20-Poly1305` + random 16B salt + random 12B nonce + HKDF-SHA256).
    /// Zero plaintext secrets appear on disk; any tampering or wrong master key
    /// fails AEAD authentication before mutating live memory.
    pub fn snapshot_encrypted(&self, master_key: &[u8; 32]) -> Vec<u8> {
        let mut pt = self.snapshot_bytes();
        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut salt);
        rand::thread_rng().fill_bytes(&mut nonce_bytes);

        let hk = Hkdf::<Sha256>::new(Some(&salt), master_key);
        let mut enc_key = [0u8; 32];
        hk.expand(b"aegis-kv-at-rest-v2", &mut enc_key)
            .expect("hkdf kv");

        let mut hdr = Vec::with_capacity(32);
        hdr.extend_from_slice(ENCRYPTED_SNAPSHOT_MAGIC);
        hdr.extend_from_slice(&salt);
        hdr.extend_from_slice(&nonce_bytes);

        let cipher = ChaCha20Poly1305::new((&enc_key).into());
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &pt,
                    aad: &hdr,
                },
            )
            .expect("kv aead seal");
        secure_zero(&mut pt);
        secure_zero(&mut enc_key);

        let mut out = hdr;
        out.extend_from_slice(&ct);
        out
    }

    /// Decrypt and authenticate an **AKV2** encrypted-at-rest snapshot.
    pub fn restore_encrypted(
        &self,
        master_key: &[u8; 32],
        data: &[u8],
    ) -> Result<usize, &'static str> {
        if data.len() < 32 + 16 || &data[..4] != ENCRYPTED_SNAPSHOT_MAGIC {
            return Err("invalid AKV2 encrypted snapshot header");
        }
        let hdr = &data[..32];
        let salt = &data[4..20];
        let nonce_bytes = &data[20..32];

        let hk = Hkdf::<Sha256>::new(Some(salt), master_key);
        let mut enc_key = [0u8; 32];
        hk.expand(b"aegis-kv-at-rest-v2", &mut enc_key)
            .expect("hkdf kv");

        let cipher = ChaCha20Poly1305::new((&enc_key).into());
        let res = cipher.decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: &data[32..],
                aad: hdr,
            },
        );
        secure_zero(&mut enc_key);
        let mut pt = res.map_err(|_| "AKV2 AEAD authentication failed (tampered or wrong key)")?;
        let count = self.restore_bytes(&pt);
        secure_zero(&mut pt);
        count
    }

    pub fn stats(&self) -> KvStatsSnapshot {
        let now_ms = now_unix_ms();
        let mut live_keys = 0usize;
        let mut tombstones = 0usize;
        for shard in &self.shards {
            let map = shard.map.read().unwrap();
            for v in map.values() {
                if v.tombstone || v.expires_at_ms.is_some_and(|e| now_ms >= e) {
                    tombstones += 1;
                } else {
                    live_keys += 1;
                }
            }
        }
        KvStatsSnapshot {
            live_keys,
            tombstones,
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            puts: self.puts.load(Ordering::Relaxed),
            cas_conflicts: self.cas_conflicts.load(Ordering::Relaxed),
            compactions: self.compactions.load(Ordering::Relaxed),
        }
    }
}

// =========================================================================
// 2. Tiered HTTP Edge Cache + Singleflight Coalescing + Instant Purge
// =========================================================================

#[derive(Clone, Debug)]
pub struct CachedResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub etag: String,
    pub tags: Vec<String>,
    pub stored_at_ms: u64,
    pub fresh_until_ms: u64,
    pub stale_until_ms: u64,
    pub url_path: String,
}

impl Drop for CachedResponse {
    fn drop(&mut self) {
        secure_zero(&mut self.body);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheStatus {
    Hit,
    Stale,
    NotModified304,
    Miss,
    CoalescedHit,
    Bypass,
}

impl CacheStatus {
    pub fn as_header_value(self) -> &'static str {
        match self {
            CacheStatus::Hit => "HIT",
            CacheStatus::Stale => "STALE",
            CacheStatus::NotModified304 => "REVALIDATED",
            CacheStatus::Miss => "MISS",
            CacheStatus::CoalescedHit => "COALESCED-HIT",
            CacheStatus::Bypass => "BYPASS",
        }
    }
}

#[derive(Clone, Debug)]
pub struct CacheControlPolicy {
    pub cacheable: bool,
    pub max_age_secs: u64,
    pub stale_while_revalidate_secs: u64,
}

pub fn parse_cache_control(headers: &[(String, String)], default_ttl_secs: u64) -> CacheControlPolicy {
    let mut cacheable = true;
    let mut max_age = default_ttl_secs;
    let mut swr = 0u64;

    for (k, v) in headers {
        if k.eq_ignore_ascii_case("cache-control") {
            for raw_dir in v.split(',') {
                let d = raw_dir.trim().to_ascii_lowercase();
                if d == "no-store" || d == "private" || d == "no-cache" {
                    cacheable = false;
                } else if let Some(rest) = d.strip_prefix("s-maxage=") {
                    if let Ok(secs) = rest.parse::<u64>() {
                        max_age = secs;
                    }
                } else if let Some(rest) = d.strip_prefix("max-age=") {
                    if let Ok(secs) = rest.parse::<u64>() {
                        max_age = secs;
                    }
                } else if let Some(rest) = d.strip_prefix("stale-while-revalidate=") {
                    if let Ok(secs) = rest.parse::<u64>() {
                        swr = secs;
                    }
                }
            }
        }
    }
    if max_age == 0 {
        cacheable = false;
    }
    CacheControlPolicy {
        cacheable,
        max_age_secs: max_age,
        stale_while_revalidate_secs: swr,
    }
}

pub fn compute_etag(body: &[u8]) -> String {
    let c = crc32c(body);
    let f = fnv1a_64(body);
    format!("\"{c:08x}-{f:016x}\"")
}

pub fn cache_key(host: &str, method: &str, path_and_query: &str, vary_val: &str) -> String {
    let mut raw = Vec::with_capacity(host.len() + method.len() + path_and_query.len() + vary_val.len() + 4);
    raw.extend_from_slice(method.as_bytes());
    raw.push(b'|');
    raw.extend_from_slice(host.as_bytes());
    raw.push(b'|');
    raw.extend_from_slice(path_and_query.as_bytes());
    raw.push(b'|');
    raw.extend_from_slice(vary_val.as_bytes());
    let h1 = crc32c(&raw);
    let h2 = fnv1a_64(&raw);
    format!("{h1:08x}{h2:016x}:{path_and_query}")
}

struct InflightCall {
    done: Mutex<Option<Result<CachedResponse, String>>>,
    cv: Condvar,
}

#[derive(Clone, Debug)]
pub struct CacheStatsSnapshot {
    pub entries: usize,
    pub hits: u64,
    pub misses: u64,
    pub coalesced: u64,
    pub revalidated_304: u64,
    pub purges: u64,
}

pub struct EdgeCache {
    entries: RwLock<HashMap<String, CachedResponse>>,
    tag_index: RwLock<HashMap<String, HashSet<String>>>,
    inflight: Mutex<HashMap<String, Arc<InflightCall>>>,
    default_ttl_secs: u64,
    max_entries: usize,
    hits: AtomicU64,
    misses: AtomicU64,
    coalesced: AtomicU64,
    revalidated_304: AtomicU64,
    purges: AtomicU64,
}

impl EdgeCache {
    pub fn new(default_ttl_secs: u64, max_entries: usize) -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
            tag_index: RwLock::new(HashMap::new()),
            inflight: Mutex::new(HashMap::new()),
            default_ttl_secs,
            max_entries: max_entries.max(16),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            coalesced: AtomicU64::new(0),
            revalidated_304: AtomicU64::new(0),
            purges: AtomicU64::new(0),
        }
    }

    pub fn lookup(
        &self,
        key: &str,
        if_none_match: Option<&str>,
    ) -> Option<(CachedResponse, CacheStatus)> {
        let now_ms = now_unix_ms();
        let map = self.entries.read().unwrap();
        let entry = map.get(key)?;
        if now_ms <= entry.fresh_until_ms {
            if let Some(inm) = if_none_match {
                if inm.trim() == entry.etag {
                    self.revalidated_304.fetch_add(1, Ordering::Relaxed);
                    return Some((entry.clone(), CacheStatus::NotModified304));
                }
            }
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Some((entry.clone(), CacheStatus::Hit));
        }
        if now_ms <= entry.stale_until_ms {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Some((entry.clone(), CacheStatus::Stale));
        }
        None
    }

    pub fn store(&self, key: String, resp: CachedResponse) {
        let tags = resp.tags.clone();
        {
            let mut map = self.entries.write().unwrap();
            if map.len() >= self.max_entries && !map.contains_key(&key) {
                // Evict oldest stored entry
                if let Some(oldest_k) = map
                    .iter()
                    .min_by_key(|(_, v)| v.stored_at_ms)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_k);
                }
            }
            map.insert(key.clone(), resp);
        }
        if !tags.is_empty() {
            let mut idx = self.tag_index.write().unwrap();
            for t in tags {
                idx.entry(t).or_default().insert(key.clone());
            }
        }
    }

    /// Lookup or fetch via **Singleflight Request Coalescing**:
    /// N concurrent misses for `key` invoke `fetcher` strictly ONCE!
    pub fn get_or_fetch<F>(
        &self,
        key: &str,
        url_path: &str,
        if_none_match: Option<&str>,
        fetcher: F,
    ) -> Result<(CachedResponse, CacheStatus), String>
    where
        F: FnOnce() -> Result<(u16, Vec<(String, String)>, Vec<u8>), String>,
    {
        if let Some(hit) = self.lookup(key, if_none_match) {
            return Ok(hit);
        }

        // Singleflight coordination
        let (call, is_leader) = {
            let mut inflight = self.inflight.lock().unwrap();
            if let Some(existing) = inflight.get(key) {
                (Arc::clone(existing), false)
            } else {
                let c = Arc::new(InflightCall {
                    done: Mutex::new(None),
                    cv: Condvar::new(),
                });
                inflight.insert(key.to_string(), Arc::clone(&c));
                (c, true)
            }
        };

        if !is_leader {
            let mut guard = call.done.lock().unwrap();
            while guard.is_none() {
                guard = call.cv.wait(guard).unwrap();
            }
            let res = guard.as_ref().unwrap().clone()?;
            self.coalesced.fetch_add(1, Ordering::Relaxed);
            return Ok((res, CacheStatus::CoalescedHit));
        }

        // Leader executes origin fetch
        self.misses.fetch_add(1, Ordering::Relaxed);
        let fetch_res = fetcher().map(|(status, headers, body)| {
            let now_ms = now_unix_ms();
            let policy = parse_cache_control(&headers, self.default_ttl_secs);
            let etag = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("etag"))
                .map(|(_, v)| v.clone())
                .unwrap_or_else(|| compute_etag(&body));
            let tags: Vec<String> = headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("cache-tag"))
                .flat_map(|(_, v)| v.split(',').map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect();

            let resp = CachedResponse {
                status,
                headers,
                body,
                etag,
                tags,
                stored_at_ms: now_ms,
                fresh_until_ms: now_ms.saturating_add(policy.max_age_secs.saturating_mul(1000)),
                stale_until_ms: now_ms.saturating_add(
                    policy
                        .max_age_secs
                        .saturating_add(policy.stale_while_revalidate_secs)
                        .saturating_mul(1000),
                ),
                url_path: url_path.to_string(),
            };
            // Hard Web Cache Deception & credential-leak guard: NEVER store a
            // response carrying `Set-Cookie` in a shared edge cache!
            let has_set_cookie = resp
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("set-cookie"));
            let should_store = status == 200 && policy.cacheable && !has_set_cookie;
            (resp, should_store)
        });

        let result_for_waiters = match &fetch_res {
            Ok((resp, should_store)) => {
                if *should_store {
                    self.store(key.to_string(), resp.clone());
                }
                Ok(resp.clone())
            }
            Err(e) => Err(e.clone()),
        };

        // Wake all coalesced followers and remove inflight marker
        {
            let mut inflight = self.inflight.lock().unwrap();
            inflight.remove(key);
        }
        {
            let mut done = call.done.lock().unwrap();
            *done = Some(result_for_waiters);
            call.cv.notify_all();
        }

        match fetch_res {
            Ok((resp, should_store)) => Ok((
                resp,
                if should_store {
                    CacheStatus::Miss
                } else {
                    CacheStatus::Bypass
                },
            )),
            Err(e) => Err(e),
        }
    }

    pub fn purge_url(&self, url_path: &str) -> usize {
        let mut map = self.entries.write().unwrap();
        let before = map.len();
        map.retain(|_, v| v.url_path != url_path);
        let removed = before - map.len();
        if removed > 0 {
            self.purges.fetch_add(removed as u64, Ordering::Relaxed);
        }
        removed
    }

    pub fn purge_prefix(&self, prefix: &str) -> usize {
        let mut map = self.entries.write().unwrap();
        let before = map.len();
        map.retain(|_, v| !v.url_path.starts_with(prefix));
        let removed = before - map.len();
        if removed > 0 {
            self.purges.fetch_add(removed as u64, Ordering::Relaxed);
        }
        removed
    }

    pub fn purge_tag(&self, tag: &str) -> usize {
        let keys = {
            let mut idx = self.tag_index.write().unwrap();
            idx.remove(tag).unwrap_or_default()
        };
        let mut map = self.entries.write().unwrap();
        let mut removed = 0usize;
        for k in keys {
            if map.remove(&k).is_some() {
                removed += 1;
            }
        }
        if removed > 0 {
            self.purges.fetch_add(removed as u64, Ordering::Relaxed);
        }
        removed
    }

    pub fn purge_all(&self) -> usize {
        let mut map = self.entries.write().unwrap();
        let removed = map.len();
        map.clear();
        self.tag_index.write().unwrap().clear();
        self.purges.fetch_add(removed as u64, Ordering::Relaxed);
        removed
    }

    pub fn stats(&self) -> CacheStatsSnapshot {
        CacheStatsSnapshot {
            entries: self.entries.read().unwrap().len(),
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            coalesced: self.coalesced.load(Ordering::Relaxed),
            revalidated_304: self.revalidated_304.load(Ordering::Relaxed),
            purges: self.purges.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn kv_cas_ttl_compaction_and_crc_snapshot_roundtrip() {
        let kv = EdgeKvStore::new();
        let v1 = kv.put_if_version("config:rate", 0, b"100".to_vec(), None).unwrap();
        assert_eq!(v1, 1);
        // Stale CAS must fail with current version
        assert_eq!(kv.put_if_version("config:rate", 0, b"200".to_vec(), None), Err(1));
        let v2 = kv.put_if_version("config:rate", 1, b"250".to_vec(), None).unwrap();
        assert_eq!(v2, 2);
        assert_eq!(kv.get("config:rate").unwrap().value, b"250");

        // TTL expiry & compaction
        kv.put_at("ephemeral", b"gone".to_vec(), Some(1), 1000);
        assert!(kv.get_at("ephemeral", 1500).is_some());
        assert!(kv.get_at("ephemeral", 2500).is_none());
        kv.put("to_del", b"x".to_vec(), None);
        assert!(kv.delete("to_del"));
        assert_eq!(kv.compact_at(3000), 2);

        // Snapshot + corruption rejection
        let mut snap = kv.snapshot_bytes();
        let kv2 = EdgeKvStore::new();
        assert_eq!(kv2.restore_bytes(&snap).unwrap(), 1);
        assert_eq!(kv2.get("config:rate").unwrap().value, b"250");
        snap[10] ^= 0xFF;
        assert!(kv2.restore_bytes(&snap).is_err());
    }

    #[test]
    fn edge_cache_singleflight_coalesces_12_concurrent_misses_into_1_origin_fetch() {
        let cache = Arc::new(EdgeCache::new(60, 1024));
        let origin_calls = Arc::new(AtomicU64::new(0));
        let barrier = Arc::new(Barrier::new(12));
        let key = cache_key("edge.local", "GET", "/heavy-report", "");

        let mut handles = Vec::new();
        for _ in 0..12 {
            let c = Arc::clone(&cache);
            let oc = Arc::clone(&origin_calls);
            let b = Arc::clone(&barrier);
            let k = key.clone();
            handles.push(thread::spawn(move || {
                b.wait();
                c.get_or_fetch(&k, "/heavy-report", None, || {
                    oc.fetch_add(1, Ordering::SeqCst);
                    thread::sleep(Duration::from_millis(40));
                    Ok((
                        200,
                        vec![
                            ("cache-control".into(), "public, max-age=120".into()),
                            ("cache-tag".into(), "reports, homepage".into()),
                        ],
                        b"expensive-payload".to_vec(),
                    ))
                })
                .unwrap()
            }));
        }

        let mut coalesced_cnt = 0;
        for h in handles {
            let (resp, status) = h.join().unwrap();
            assert_eq!(resp.body, b"expensive-payload");
            if status == CacheStatus::CoalescedHit {
                coalesced_cnt += 1;
            }
        }
        assert_eq!(origin_calls.load(Ordering::SeqCst), 1, "Singleflight MUST collapse 12 concurrent misses into 1 origin call");
        assert_eq!(coalesced_cnt, 11);

        // ETag 304 check
        let etag = cache.lookup(&key, None).unwrap().0.etag.clone();
        let (_, st304) = cache.lookup(&key, Some(&etag)).unwrap();
        assert_eq!(st304, CacheStatus::NotModified304);

        // Instant purge by Cache-Tag
        assert_eq!(cache.purge_tag("reports"), 1);
        assert!(cache.lookup(&key, None).is_none());
    }
}
