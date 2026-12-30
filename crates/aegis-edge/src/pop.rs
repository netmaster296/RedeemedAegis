//! Complete Edge Point-of-Presence (PoP) Node.
//!
//! Each PoP runs completely independently on `127.0.0.1` with:
//! - HTTP/1.1 + DoH (RFC 8484) TCP server
//! - Multi-layer DDoS & Bot Shield (`aegis-ddos`)
//! - AVX2-Accelerated Anti-Smuggling WAF (`aegis-waf`)
//! - Sandboxed Gas-Metered Edge Workers VM (`aegis-workers`)
//! - Tiered Edge Cache with Singleflight Coalescing (`aegis-kv`)
//! - Sharded Optimistic-CAS Edge KV Store (`aegis-kv`)
//! - Zero-Trust Outbound-Only Origin Tunnel (`aegis-tunnel`) + Circuit Breakers
//! - Wegman-Carter M127 Authenticated Control-Plane Gossip Listener

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aegis_asm::{ct_eq_32, secure_zero};
use aegis_ddos::{challenge_html_page, DdosShield, ShieldConfig, ShieldDecision};
use aegis_dns::DnsEngine;
use aegis_kv::{cache_key, CacheStatus, EdgeCache, EdgeKvStore};
use aegis_tunnel::{
    CircuitBreaker, GossipAuth, GossipOp, MaglevRing, TunnelEdge, TunnelKeypair,
};
use aegis_waf::{
    find_header_end, parse_http_request, CustomRule, HttpRequest, ParseError, WafAction, WafEngine,
    WafMode,
};
use aegis_workers::{
    compile_script, CompiledWorker, WorkerOutcome, WorkerRequest, WorkerRuntime,
    DEFAULT_EDGE_WORKER_SCRIPT,
};
use hmac::{Hmac, Mac};
use rustls::{ServerConnection, StreamOwned};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

struct ZeroizedSecret([u8; 32]);
impl Drop for ZeroizedSecret {
    fn drop(&mut self) {
        secure_zero(&mut self.0);
    }
}

use crate::config::{parse_loopback_http_stream_url, VhostSpec};
use crate::origin_proxy::{normalize_host_header, stream_static_file_http};
use crate::tls::TlsManager;

const MAX_KEEPALIVE_REQS: usize = 256;
const MAX_CONCURRENT_CONNS: usize = 1024;
const UPSTREAM_STREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const UPSTREAM_STREAM_HEADER_DEADLINE: Duration = Duration::from_secs(10);
const UPSTREAM_STREAM_CHUNK_TIMEOUT: Duration = Duration::from_secs(30);
const UPSTREAM_STREAM_MAX_HEADER_BYTES: usize = 8 * 1024;
const UPSTREAM_STREAM_MAX_HEADER_COUNT: usize = 64;
const UPSTREAM_STREAM_BUF_SIZE: usize = 64 * 1024;
const UPSTREAM_STREAM_MAX_TARGET_LEN: usize = 4096;

struct ActiveConnGuard(Arc<AtomicUsize>);
impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_conn_slot(counter: &Arc<AtomicUsize>) -> Option<ActiveConnGuard> {
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
        if cur >= MAX_CONCURRENT_CONNS {
            return None;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return Some(ActiveConnGuard(Arc::clone(counter))),
            Err(actual) => cur = actual,
        }
    }
}

fn is_safe_header_token(s: &str) -> bool {
    !s.is_empty() && !s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn is_printable_ascii_header_val(s: &str) -> bool {
    !s.bytes().any(|b| !(0x20..=0x7E).contains(&b))
}

fn is_valid_http_header_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Strictly validate an inbound RFC 9110 `Host` header value for
/// `upstream_http_stream` vhosts, returning the canonical lowercase host
/// (without `:port`).
///
/// Rejects trailing dots (`example.com.`), userinfo (`@`), invalid/non-canonical
/// ports (`:notaport`, `:0`, `:080`, `:+80`), control/whitespace bytes, and
/// malformed DNS labels or bracketed IPv6 literals.
fn parse_strict_inbound_host(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.len() > 260
        || raw.bytes().any(|b| !(0x21..=0x7E).contains(&b))
        || raw.contains(['@', '/', '?', '#', '\\'])
    {
        return None;
    }
    let check_port = |p: &str| -> bool {
        if p.is_empty() || p.starts_with('0') || !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        p.parse::<u16>().is_ok_and(|port| port >= 1)
    };

    if let Some(rest) = raw.strip_prefix('[') {
        let (addr_str, after) = rest.split_once(']')?;
        addr_str.parse::<std::net::Ipv6Addr>().ok()?;
        if !after.is_empty() {
            let port_str = after.strip_prefix(':')?;
            if !check_port(port_str) {
                return None;
            }
        }
        return Some(format!("[{}]", addr_str.to_ascii_lowercase()));
    }

    let host_part = if let Some((h, port_str)) = raw.split_once(':') {
        if !check_port(port_str) {
            return None;
        }
        h
    } else {
        raw
    };

    if host_part.is_empty()
        || host_part.len() > 253
        || host_part.starts_with('.')
        || host_part.ends_with('.')
    {
        return None;
    }
    for label in host_part.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return None;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return None;
        }
    }
    Some(host_part.to_ascii_lowercase())
}

fn canonical_allowed_stream_header(name: &str) -> Option<&'static str> {
    if name.eq_ignore_ascii_case("content-type") {
        Some("Content-Type")
    } else if name.eq_ignore_ascii_case("content-range") {
        Some("Content-Range")
    } else if name.eq_ignore_ascii_case("accept-ranges") {
        Some("Accept-Ranges")
    } else if name.eq_ignore_ascii_case("etag") {
        Some("ETag")
    } else if name.eq_ignore_ascii_case("content-disposition") {
        Some("Content-Disposition")
    } else if name.eq_ignore_ascii_case("x-redeemednet-verified") {
        Some("X-RedeemedNet-Verified")
    } else if name.eq_ignore_ascii_case("cache-control") {
        Some("Cache-Control")
    } else if name.eq_ignore_ascii_case("x-content-type-options") {
        Some("X-Content-Type-Options")
    } else if name.eq_ignore_ascii_case("x-frame-options") {
        Some("X-Frame-Options")
    } else if name.eq_ignore_ascii_case("referrer-policy") {
        Some("Referrer-Policy")
    } else if name.eq_ignore_ascii_case("content-security-policy") {
        Some("Content-Security-Policy")
    } else if name.eq_ignore_ascii_case("permissions-policy") {
        Some("Permissions-Policy")
    } else if name.eq_ignore_ascii_case("allow") {
        Some("Allow")
    } else if name.eq_ignore_ascii_case("retry-after") {
        Some("Retry-After")
    } else {
        None
    }
}

fn allowed_stream_status_reason(status: u16) -> Option<&'static str> {
    match status {
        200 => Some("OK"),
        206 => Some("Partial Content"),
        304 => Some("Not Modified"),
        400 => Some("Bad Request"),
        404 => Some("Not Found"),
        405 => Some("Method Not Allowed"),
        416 => Some("Range Not Satisfiable"),
        421 => Some("Misdirected Request"),
        502 => Some("Bad Gateway"),
        503 => Some("Service Unavailable"),
        _ => None,
    }
}

#[derive(Clone, Debug)]
pub struct SecurityEvent {
    pub pop_id: String,
    pub client_ip: String,
    pub kind: String,
    pub detail: String,
    pub path: String,
}

#[derive(Clone, Debug)]
pub struct PopTelemetry {
    pub pop_id: String,
    pub node_id: String,
    pub region: String,
    pub healthy: bool,
    pub http_addr: SocketAddr,
    pub tunnel_addr: SocketAddr,
    pub gossip_addr: SocketAddr,
    pub total_requests: u64,
    pub origin_fetches: u64,
    pub worker_short_circuits: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub cache_coalesced: u64,
    pub cache_entries: usize,
    pub cache_purges: u64,
    pub waf_blocked: u64,
    pub waf_fast_path: u64,
    pub ddos_challenged: u64,
    pub ddos_rate_limited: u64,
    pub ddos_l4_dropped: u64,
    pub gossip_verified: u64,
    pub gossip_rejected: u64,
    pub tunnel_origins: Vec<String>,
    pub tunnel_rotations: u64,
    pub tunnel_migrations: u64,
    pub tunnel_replays_rejected: u64,
    pub p50_us: u64,
    pub p99_us: u64,
}

pub struct EdgePop {
    pub pop_id: String,
    pub node_id: String,
    pub region: String,
    pub http_addr: SocketAddr,
    pub gossip_addr: SocketAddr,
    pub healthy: Arc<AtomicBool>,
    pub trust_client_ip_headers: Arc<AtomicBool>,
    pub access_logging: Arc<AtomicBool>,
    pub worker_enabled: Arc<AtomicBool>,
    pub reject_unknown_hosts: Arc<AtomicBool>,
    pub expose_debug_headers: Arc<AtomicBool>,
    pub doh_enabled: Arc<AtomicBool>,
    pub origin_timeout_secs: Arc<AtomicU64>,
    pub vhosts: Arc<RwLock<HashMap<String, VhostSpec>>>,
    internal_auth_secret: ZeroizedSecret,
    active_conns: Arc<AtomicUsize>,
    pub ddos: Arc<DdosShield>,
    pub waf: Arc<WafEngine>,
    pub kv: Arc<EdgeKvStore>,
    pub cache: Arc<EdgeCache>,
    pub dns: Arc<DnsEngine>,
    pub tunnel: Arc<TunnelEdge>,
    pub gossip_auth: Arc<GossipAuth>,
    worker: Arc<RwLock<CompiledWorker>>,
    origin_breakers: Arc<RwLock<HashMap<String, Arc<CircuitBreaker>>>>,
    total_requests: Arc<AtomicU64>,
    origin_fetches: Arc<AtomicU64>,
    worker_short_circuits: Arc<AtomicU64>,
    latencies_us: Arc<Mutex<VecDeque<u64>>>,
    events: Arc<Mutex<VecDeque<SecurityEvent>>>,
    tls_addrs: Mutex<Vec<SocketAddr>>,
    shutdown: Arc<AtomicBool>,
    threads: Mutex<Vec<thread::JoinHandle<()>>>,
}

impl EdgePop {
    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        pop_id: impl Into<String>,
        node_id: impl Into<String>,
        region: impl Into<String>,
        http_bind: SocketAddr,
        tunnel_keypair: TunnelKeypair,
        allowed_origins: HashMap<String, [u8; 32]>,
        pq_psk: [u8; 32],
        gossip_secret: [u8; 32],
        dns: Arc<DnsEngine>,
        shield_cfg: ShieldConfig,
        trust_client_ip_headers: bool,
    ) -> std::io::Result<Arc<Self>> {
        Self::spawn_with_binds(
            pop_id,
            node_id,
            region,
            http_bind,
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            tunnel_keypair,
            allowed_origins,
            pq_psk,
            gossip_secret,
            dns,
            shield_cfg,
            trust_client_ip_headers,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn spawn_with_binds(
        pop_id: impl Into<String>,
        node_id: impl Into<String>,
        region: impl Into<String>,
        http_bind: SocketAddr,
        tunnel_bind: SocketAddr,
        gossip_bind: SocketAddr,
        tunnel_keypair: TunnelKeypair,
        allowed_origins: HashMap<String, [u8; 32]>,
        pq_psk: [u8; 32],
        gossip_secret: [u8; 32],
        dns: Arc<DnsEngine>,
        shield_cfg: ShieldConfig,
        trust_client_ip_headers: bool,
    ) -> std::io::Result<Arc<Self>> {
        let pop_id = pop_id.into();
        let node_id = node_id.into();
        let region = region.into();

        let http_listener = TcpListener::bind(http_bind)?;
        let http_addr = http_listener.local_addr()?;

        let gossip_sock = UdpSocket::bind(gossip_bind)?;
        gossip_sock.set_read_timeout(Some(Duration::from_millis(50)))?;
        let gossip_addr = gossip_sock.local_addr()?;

        let tunnel = Arc::new(TunnelEdge::bind(
            tunnel_bind,
            tunnel_keypair,
            allowed_origins.clone(),
            pq_psk,
        )?);

        let mut breakers = HashMap::new();
        for oid in allowed_origins.keys() {
            breakers.insert(
                oid.clone(),
                Arc::new(CircuitBreaker::new(3, Duration::from_secs(5))),
            );
        }

        let kv = Arc::new(EdgeKvStore::new());
        kv.put("edge:banner", b"RedeemedAegis: future-proof infrastructure".to_vec(), None);
        kv.put("canary:target", b"v1".to_vec(), None);

        let waf = Arc::new(WafEngine::new(WafMode::Enforce));
        if let Ok(rule) = CustomRule::parse(
            "AEGIS-DSL-ADMIN",
            "http.path starts_with \"/internal-admin\" and not ip.src in 10.0.0.0/8 -> block",
        ) {
            waf.add_custom_rule(rule);
        }

        let compiled = compile_script("default-edge-worker", DEFAULT_EDGE_WORKER_SCRIPT)
            .expect("built-in worker compiles");

        let pop = Arc::new(Self {
            pop_id,
            node_id,
            region,
            http_addr,
            gossip_addr,
            healthy: Arc::new(AtomicBool::new(true)),
            trust_client_ip_headers: Arc::new(AtomicBool::new(trust_client_ip_headers)),
            access_logging: Arc::new(AtomicBool::new(false)),
            worker_enabled: Arc::new(AtomicBool::new(true)),
            reject_unknown_hosts: Arc::new(AtomicBool::new(false)),
            expose_debug_headers: Arc::new(AtomicBool::new(false)),
            doh_enabled: Arc::new(AtomicBool::new(false)),
            origin_timeout_secs: Arc::new(AtomicU64::new(15)),
            vhosts: Arc::new(RwLock::new(HashMap::new())),
            internal_auth_secret: ZeroizedSecret(gossip_secret),
            active_conns: Arc::new(AtomicUsize::new(0)),
            ddos: Arc::new(DdosShield::new(shield_cfg)),
            waf,
            kv,
            cache: Arc::new(EdgeCache::new(60, 4096)),
            dns,
            tunnel,
            gossip_auth: Arc::new(GossipAuth::new(gossip_secret)),
            worker: Arc::new(RwLock::new(compiled)),
            origin_breakers: Arc::new(RwLock::new(breakers)),
            total_requests: Arc::new(AtomicU64::new(0)),
            origin_fetches: Arc::new(AtomicU64::new(0)),
            worker_short_circuits: Arc::new(AtomicU64::new(0)),
            latencies_us: Arc::new(Mutex::new(VecDeque::with_capacity(512))),
            events: Arc::new(Mutex::new(VecDeque::with_capacity(128))),
            tls_addrs: Mutex::new(Vec::new()),
            shutdown: Arc::new(AtomicBool::new(false)),
            threads: Mutex::new(Vec::new()),
        });

        // 1) Authenticated Wegman-Carter M127 Gossip UDP Receiver
        {
            let p = Arc::clone(&pop);
            let t = thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while !p.shutdown.load(Ordering::Relaxed) {
                    match gossip_sock.recv_from(&mut buf) {
                        Ok((n, _)) => {
                            if let Ok(msg) = p.gossip_auth.verify_and_decode(&buf[..n]) {
                                match msg.op {
                                    GossipOp::PurgeUrl(u) => { p.cache.purge_url(&u); }
                                    GossipOp::PurgePrefix(pfx) => { p.cache.purge_prefix(&pfx); }
                                    GossipOp::PurgeTag(tag) => { p.cache.purge_tag(&tag); }
                                    GossipOp::PurgeAll => { p.cache.purge_all(); }
                                    GossipOp::SetWafMode(m) => {
                                        let mode = match m.to_ascii_lowercase().as_str() {
                                            "monitor" => WafMode::Monitor,
                                            "paranoid" => WafMode::Paranoid,
                                            _ => WafMode::Enforce,
                                        };
                                        p.waf.set_mode(mode);
                                    }
                                    GossipOp::KvPut { key, value } => {
                                        p.kv.put(key, value, None);
                                    }
                                }
                            }
                        }
                        Err(ref e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                || e.kind() == std::io::ErrorKind::TimedOut => {}
                        Err(_) => break,
                    }
                }
            });
            pop.threads.lock().unwrap().push(t);
        }

        // 2) HTTP/1.1 + DoH Edge Accept Loop (blocking accept for <10us wakeup;
        //    shutdown() performs a wakeup connect to unblock cleanly)
        {
            let p = Arc::clone(&pop);
            let t = thread::spawn(move || {
                while !p.shutdown.load(Ordering::Relaxed) {
                    match http_listener.accept() {
                        Ok((mut stream, peer)) => {
                            if p.shutdown.load(Ordering::Relaxed) {
                                break;
                            }
                            let Some(slot) = try_acquire_conn_slot(&p.active_conns) else {
                                let _ = stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                                continue;
                            };
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_nodelay(true);
                            let pop_c = Arc::clone(&p);
                            thread::spawn(move || {
                                let _guard = slot;
                                pop_c.handle_tcp_connection(stream, peer);
                            });
                        }
                        Err(_) => {
                            if p.shutdown.load(Ordering::Relaxed) {
                                break;
                            }
                        }
                    }
                }
            });
            pop.threads.lock().unwrap().push(t);
        }

        Ok(pop)
    }

    pub fn set_healthy(&self, healthy: bool) {
        self.healthy.store(healthy, Ordering::Relaxed);
    }

    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Relaxed)
    }

    pub fn set_trust_client_ip_headers(&self, trust: bool) {
        self.trust_client_ip_headers.store(trust, Ordering::Relaxed);
    }

    /// Enable structured stdout/journald access & security event logging for production daemons.
    pub fn set_access_logging(&self, enabled: bool) {
        self.access_logging.store(enabled, Ordering::Relaxed);
    }

    /// Enable or disable the built-in edge worker isolate (disable for pure production proxies).
    pub fn set_worker_enabled(&self, enabled: bool) {
        self.worker_enabled.store(enabled, Ordering::Relaxed);
    }

    /// Configure the per-request hidden-origin tunnel timeout in seconds.
    pub fn set_origin_timeout_secs(&self, secs: u64) {
        self.origin_timeout_secs
            .store(secs.max(1), Ordering::Relaxed);
    }

    /// Enable or disable rejecting unrecognized `Host` headers with `421 Misdirected Request`.
    pub fn set_reject_unknown_hosts(&self, reject: bool) {
        self.reject_unknown_hosts.store(reject, Ordering::Relaxed);
    }

    /// Enable or disable emitting `X-Aegis-*` topology/cache/WAF debug headers on public responses.
    /// Hardened default = `false` (strips `X-Aegis-*`, `Server`, and `X-Powered-By`).
    pub fn set_expose_debug_headers(&self, expose: bool) {
        self.expose_debug_headers.store(expose, Ordering::Relaxed);
    }

    /// Enable or disable serving DNS-over-HTTPS at `/dns-query` (requires a loaded DNS zone).
    /// Hardened default = `false`.
    pub fn set_doh_enabled(&self, enabled: bool) {
        self.doh_enabled.store(enabled, Ordering::Relaxed);
    }

    /// Compute an authenticated `X-Aegis-Internal-Auth` header value (`<unix_ts>.<hmac_hex>`)
    /// for gated internal endpoints like `/_aegis/health`.
    pub fn sign_internal_auth(secret: &[u8; 32], now_secs: u64) -> String {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("hmac key");
        mac.update(b"aegis-internal-v1|");
        mac.update(now_secs.to_string().as_bytes());
        let tag = mac.finalize().into_bytes();
        format!("{now_secs}.{}", hex::encode(tag))
    }

    fn verify_internal_auth(&self, req: &HttpRequest) -> bool {
        let Some(hdr) = req.header("x-aegis-internal-auth") else {
            return false;
        };
        let Some((ts_str, sig_hex)) = hdr.trim().split_once('.') else {
            return false;
        };
        let Ok(ts) = ts_str.parse::<u64>() else {
            return false;
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if now.abs_diff(ts) > 60 {
            return false;
        }
        let Ok(provided_bytes) = hex::decode(sig_hex.trim()) else {
            return false;
        };
        if provided_bytes.len() != 32 {
            return false;
        }
        let provided: [u8; 32] = provided_bytes.try_into().unwrap();
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(&self.internal_auth_secret.0).expect("hmac key");
        mac.update(b"aegis-internal-v1|");
        mac.update(ts_str.as_bytes());
        let expected_bytes = mac.finalize().into_bytes();
        let expected: [u8; 32] = expected_bytes.into();
        ct_eq_32(&provided, &expected)
    }

    /// Register a per-Host virtual routing rule (plus all configured aliases).
    pub fn add_vhost(&self, spec: VhostSpec) {
        let mut map = self.vhosts.write().unwrap();
        let primary = normalize_host_header(&spec.host);
        if !primary.is_empty() {
            map.insert(primary, spec.clone());
        }
        for alias in &spec.aliases {
            let norm = normalize_host_header(alias);
            if !norm.is_empty() {
                map.insert(norm, spec.clone());
            }
        }
    }

    /// Validate and register a per-Host virtual routing rule fail-closed.
    pub fn try_add_vhost(&self, spec: VhostSpec) -> Result<(), String> {
        spec.validate()?;
        self.add_vhost(spec);
        Ok(())
    }

    /// Attach a native **TLS 1.3 (`rustls`) HTTPS** listener (e.g. `:443`) to this
    /// Edge PoP, serving the full WAF + DDoS + Workers + Cache + Zero-Trust Tunnel
    /// pipeline with HTTP/1.1 Keep-Alive and automatic HSTS headers!
    pub fn attach_tls_listener(
        self: &Arc<Self>,
        bind_addr: SocketAddr,
        tls: Arc<TlsManager>,
    ) -> std::io::Result<SocketAddr> {
        let listener = TcpListener::bind(bind_addr)?;
        let addr = listener.local_addr()?;
        self.tls_addrs.lock().unwrap().push(addr);

        let p = Arc::clone(self);
        let t = thread::spawn(move || {
            while !p.shutdown.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, peer)) => {
                        if p.shutdown.load(Ordering::Relaxed) {
                            break;
                        }
                        let Some(slot) = try_acquire_conn_slot(&p.active_conns) else {
                            drop(stream);
                            continue;
                        };
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_nodelay(true);
                        // Tight 5s handshake timeout stops TLS slowloris before widening for HTTP/streaming
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        let pop_c = Arc::clone(&p);
                        let tls_cfg = tls.current_config();
                        thread::spawn(move || {
                            let _guard = slot;
                            if let Ok(mut conn) = ServerConnection::new(tls_cfg) {
                                let mut stream = stream;
                                if conn.complete_io(&mut stream).is_err() {
                                    return;
                                }
                                let tls_sni = conn.server_name().map(normalize_host_header);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
                                let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
                                let mut tls_stream = StreamOwned::new(conn, stream);
                                pop_c.handle_stream(&mut tls_stream, peer, true, tls_sni.as_deref());
                            }
                        });
                    }
                    Err(_) => {
                        if p.shutdown.load(Ordering::Relaxed) {
                            break;
                        }
                    }
                }
            }
        });
        self.threads.lock().unwrap().push(t);
        Ok(addr)
    }

    pub fn recent_events(&self) -> Vec<SecurityEvent> {
        self.events.lock().unwrap().iter().cloned().collect()
    }

    fn record_event(&self, client_ip: IpAddr, kind: &str, detail: String, path: &str) {
        if self.access_logging.load(Ordering::Relaxed) {
            println!(
                "[SECURITY] pop={} kind={} ip={} path={} detail=\"{}\"",
                self.pop_id, kind, client_ip, path, detail
            );
        }
        let mut q = self.events.lock().unwrap();
        if q.len() >= 100 {
            q.pop_front();
        }
        q.push_back(SecurityEvent {
            pop_id: self.pop_id.clone(),
            client_ip: client_ip.to_string(),
            kind: kind.to_string(),
            detail,
            path: path.to_string(),
        });
    }

    fn record_latency(&self, us: u64) {
        let mut q = self.latencies_us.lock().unwrap();
        if q.len() >= 512 {
            q.pop_front();
        }
        q.push_back(us);
    }

    fn handle_tcp_connection(&self, mut stream: TcpStream, peer: SocketAddr) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
        self.handle_stream(&mut stream, peer, false, None);
    }

    /// Generic HTTP/1.1 Keep-Alive request loop supporting BOTH plaintext TCP
    /// and native TLS 1.3 (`rustls::StreamOwned`) streams!
    fn handle_stream<S: Read + Write>(
        &self,
        stream: &mut S,
        peer: SocketAddr,
        is_tls: bool,
        tls_sni: Option<&str>,
    ) {
        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 4096];

        for _ in 0..MAX_KEEPALIVE_REQS {
            let req = loop {
                match parse_http_request(&buf) {
                    Ok((req, consumed)) => {
                        buf.drain(..consumed);
                        break req;
                    }
                    Err(ParseError::Incomplete) => match stream.read(&mut tmp) {
                        Ok(0) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if buf.len() > 2 * 1024 * 1024 + 16384 {
                                self.write_http(
                                    stream,
                                    413,
                                    &[("Content-Type", "application/json")],
                                    b"{\"error\":\"payload_too_large\"}",
                                    CacheStatus::Bypass,
                                    is_tls,
                                    false,
                                    false,
                                );
                                return;
                            }
                        }
                        Err(_) => return,
                    },
                    Err(err) => {
                        self.record_event(
                            peer.ip(),
                            "SMUGGLING_REJECT",
                            format!("strict HTTP parser rejected: {err}"),
                            "<raw>",
                        );
                        self.write_http(
                            stream,
                            400,
                            &[("Content-Type", "application/json")],
                            b"{\"error\":\"bad_request\"}",
                            CacheStatus::Bypass,
                            is_tls,
                            false,
                            false,
                        );
                        return;
                    }
                }
            };

            let keep_alive = req.version == "HTTP/1.1"
                && !req
                    .header("connection")
                    .is_some_and(|v| v.to_ascii_lowercase().contains("close"));

            let allow_keep_alive =
                self.handle_single_request(stream, peer, &req, is_tls, tls_sni, keep_alive);
            if !keep_alive || !allow_keep_alive {
                break;
            }
        }
    }

    /// Process a single parsed HTTP request. Returns `true` if the connection may
    /// remain open for HTTP/1.1 keep-alive, or `false` if the response sent
    /// `Connection: close` or aborted mid-stream and the socket must be closed.
    fn handle_single_request<S: Write>(
        &self,
        stream: &mut S,
        peer: SocketAddr,
        req: &HttpRequest,
        is_tls: bool,
        tls_sni: Option<&str>,
        keep_alive: bool,
    ) -> bool {
        let start = Instant::now();
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        let is_internal_authed = self.verify_internal_auth(req);
        let expose_debug = is_internal_authed || self.expose_debug_headers.load(Ordering::Relaxed);
        let ingress_via = if req.header("cf-ray").is_some() {
            "cf"
        } else {
            "direct"
        };

        // Security Hardening: NEVER trust client-supplied `X-Aegis-Client-IP`
        // headers unless explicitly enabled for controlled loopback simulations
        // (prevents CIDR firewall & rate-limit bypass by untrusted clients!).
        let client_ip = if self.trust_client_ip_headers.load(Ordering::Relaxed) {
            req.header("x-aegis-client-ip")
                .and_then(|s| s.parse::<IpAddr>().ok())
                .unwrap_or_else(|| peer.ip())
        } else {
            peer.ip()
        };

        // 1) Internal PoP Health Check — STRICTLY gated by HMAC `X-Aegis-Internal-Auth`.
        //    Unauthenticated probes fall through to normal routing (404/421) so scanners
        //    cannot confirm or fingerprint PoP topology.
        if req.path == "/_aegis/health" && is_internal_authed {
            if self.is_healthy() {
                let body = format!("{{\"pop\":\"{}\",\"region\":\"{}\",\"status\":\"ok\"}}", self.pop_id, self.region);
                self.write_http(stream, 200, &[("Content-Type", "application/json")], body.as_bytes(), CacheStatus::Bypass, is_tls, keep_alive, expose_debug);
            } else {
                self.write_http(stream, 503, &[("Content-Type", "application/json")], b"{\"status\":\"drained\"}", CacheStatus::Bypass, is_tls, keep_alive, expose_debug);
            }
            return keep_alive;
        }

        if !self.is_healthy() {
            self.write_http(stream, 503, &[("Content-Type", "application/json")], b"{\"error\":\"service_unavailable\"}", CacheStatus::Bypass, is_tls, keep_alive, expose_debug);
            return keep_alive;
        }

        // Reject proxy-unsafe HTTP methods (`TRACE`, `CONNECT`) outright.
        if req.method == "TRACE" || req.method == "CONNECT" {
            self.write_http(
                stream,
                405,
                &[("Content-Type", "application/json")],
                b"{\"error\":\"method_not_allowed\"}",
                CacheStatus::Bypass,
                is_tls,
                false,
                expose_debug,
            );
            self.record_latency(start.elapsed().as_micros() as u64);
            return false;
        }

        // 2) DNS-over-HTTPS (RFC 8484) — ONLY active when explicitly enabled AND a real DNS zone is loaded.
        if req.path == "/dns-query"
            && self.doh_enabled.load(Ordering::Relaxed)
            && self.dns.has_loaded_zone()
        {
            match self.dns.handle_doh(&req.method, &req.query, &req.body, client_ip) {
                Ok(wire) => {
                    self.write_http(
                        stream,
                        200,
                        &[
                            ("Content-Type", "application/dns-message"),
                            ("Cache-Control", "no-store"),
                        ],
                        &wire,
                        CacheStatus::Bypass,
                        is_tls,
                        keep_alive,
                        expose_debug,
                    );
                }
                Err(_) => {
                    self.write_http(stream, 400, &[("Content-Type", "application/json")], b"{\"error\":\"bad_request\"}", CacheStatus::Bypass, is_tls, keep_alive, expose_debug);
                }
            }
            self.record_latency(start.elapsed().as_micros() as u64);
            return keep_alive;
        }

        // 3) Multi-Layer DDoS & Bot Mitigation Shield (Host + Path-Class + PoW Bound)
        match self.ddos.inspect_http_scoped(
            client_ip,
            req.user_agent(),
            req.header("accept").is_some(),
            req.host(),
            &req.path,
            req.cookie(),
        ) {
            ShieldDecision::Allow { .. } => {}
            ShieldDecision::Challenge { bot_score, reason, token, pow_bits } => {
                self.record_event(
                    client_ip,
                    "BOT_CHALLENGE",
                    format!("{reason} (score={bot_score}, pow_bits={pow_bits})"),
                    &req.path,
                );
                let html = challenge_html_page(&token, pow_bits, &req.raw_target, is_tls);
                let mut hdrs: Vec<(&str, &str)> = vec![
                    ("Content-Type", "text/html; charset=utf-8"),
                    ("Cache-Control", "no-store"),
                ];
                if expose_debug {
                    hdrs.push(("X-Aegis-Challenge", &token));
                }
                self.write_http(
                    stream,
                    403,
                    &hdrs,
                    html.as_bytes(),
                    CacheStatus::Bypass,
                    is_tls,
                    keep_alive,
                    expose_debug,
                );
                self.record_latency(start.elapsed().as_micros() as u64);
                return keep_alive;
            }
            ShieldDecision::RateLimited { retry_after_secs, scope } => {
                self.record_event(client_ip, "RATE_LIMIT", format!("scope={scope}"), &req.path);
                let retry = retry_after_secs.to_string();
                self.write_http(
                    stream,
                    429,
                    &[
                        ("Content-Type", "application/json"),
                        ("Retry-After", &retry),
                    ],
                    b"{\"error\":\"rate_limited\"}",
                    CacheStatus::Bypass,
                    is_tls,
                    keep_alive,
                    expose_debug,
                );
                self.record_latency(start.elapsed().as_micros() as u64);
                return keep_alive;
            }
            ShieldDecision::DropL4 { reason, ban_remaining_secs } => {
                self.record_event(
                    client_ip,
                    "L4_DROP",
                    format!("{reason} (ban={ban_remaining_secs}s)"),
                    &req.path,
                );
                self.write_http(stream, 403, &[("Content-Type", "application/json")], b"{\"error\":\"forbidden\"}", CacheStatus::Bypass, is_tls, false, expose_debug);
                self.record_latency(start.elapsed().as_micros() as u64);
                return false;
            }
        }

        let vhost = req.host().and_then(|h| {
            let norm = normalize_host_header(h);
            self.vhosts.read().unwrap().get(&norm).cloned()
        });

        // 3.25) Reject unknown Host headers AND cross-vhost TLS SNI/Host fronting with 421!
        if self.reject_unknown_hosts.load(Ordering::Relaxed) {
            let sni_mismatch = if is_tls {
                match (tls_sni, &vhost) {
                    (Some(sni), Some(req_vh)) => {
                        let map = self.vhosts.read().unwrap();
                        map.get(sni).map(|sv| sv.host != req_vh.host).unwrap_or(true)
                    }
                    _ => false,
                }
            } else {
                false
            };
            if vhost.is_none() || sni_mismatch {
                self.write_http(
                    stream,
                    421,
                    &[("Content-Type", "application/json")],
                    b"{\"error\":\"misdirected_request\"}",
                    CacheStatus::Bypass,
                    is_tls,
                    false,
                    expose_debug,
                );
                self.record_latency(start.elapsed().as_micros() as u64);
                return false;
            }
        }

        // 3.3) Fail closed on invalid or ambiguous programmatic vhost configuration
        //      (e.g. non-loopback `upstream_http_stream`, or combining `upstream_http_stream`
        //      with `static_dir`, `redirect`, or `origin`) before any vhost dispatch.
        if let Some(ref vh) = vhost {
            if let Err(reason) = vh.validate() {
                self.record_event(client_ip, "BAD_GATEWAY", reason, &req.raw_target);
                self.write_http(
                    stream,
                    502,
                    &[("Content-Type", "application/json")],
                    b"{\"error\":\"bad_gateway\"}",
                    CacheStatus::Bypass,
                    is_tls,
                    false,
                    expose_debug,
                );
                self.record_latency(start.elapsed().as_micros() as u64);
                return false;
            }
        }

        // 3.5) Per-Host Permanent Redirect (e.g. 1-R typo domains -> canonical domain)
        if let Some(ref vh) = vhost {
            if let Some(ref redir_base) = vh.redirect {
                let clean_base = redir_base.trim_end_matches('/');
                let mut clean_target: String = if vh.preserve_path && req.raw_target.starts_with('/') {
                    req.raw_target
                        .chars()
                        .filter(|&c| (c as u32) >= 0x20 && c != '\x7f' && c != '\\')
                        .collect()
                } else {
                    "/".to_string()
                };
                while clean_target.starts_with("//") {
                    clean_target.remove(0);
                }
                if clean_target.is_empty() {
                    clean_target.push('/');
                }
                let location = format!("{clean_base}{clean_target}");
                let mut hdrs: Vec<(String, String)> = vec![
                    ("Location".into(), location),
                    ("Cache-Control".into(), "public, max-age=3600".into()),
                ];
                for (k, v) in &vh.headers {
                    hdrs.push((k.clone(), v.clone()));
                }
                let refs: Vec<(&str, &str)> =
                    hdrs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                self.write_http(
                    stream,
                    vh.redirect_status,
                    &refs,
                    &[],
                    CacheStatus::Bypass,
                    is_tls,
                    keep_alive,
                    expose_debug,
                );
                let lat_us = start.elapsed().as_micros() as u64;
                self.record_latency(lat_us);
                if self.access_logging.load(Ordering::Relaxed) {
                    println!(
                        "[ACCESS] pop={} proto={} via={} ip={} host={} method={} path={} status={} lat={}us",
                        self.pop_id,
                        if is_tls { "HTTPS" } else { "HTTP" },
                        ingress_via,
                        client_ip,
                        req.host().unwrap_or("-"),
                        req.method,
                        req.raw_target,
                        vh.redirect_status,
                        lat_us
                    );
                }
                return keep_alive;
            }
        }

        // 4) AVX2-Accelerated WAF Inspection
        //    Security Hardening [M-01]: `waf_bypass_paths` requires STRICT exact path match,
        //    empty query string, and ZERO path-traversal/separator smuggling sequences!
        let low_target = req.raw_target.to_ascii_lowercase();
        let target_has_traversal = req.raw_target.contains("..")
            || req.raw_target.contains('\\')
            || req.raw_target.contains("//")
            || low_target.contains("%2e")
            || low_target.contains("%2f")
            || low_target.contains("%5c")
            || low_target.contains("%00");
        let bypass_waf = !target_has_traversal
            && req.query.is_empty()
            && vhost.as_ref().is_some_and(|vh| {
                vh.waf_bypass_paths.iter().any(|p| req.path == *p)
            });
        if !bypass_waf {
            let verdict = self.waf.inspect(req, client_ip);
            if verdict.action == WafAction::Block {
                self.ddos.record_waf_strike(client_ip);
                let rules: Vec<String> = verdict.matches.iter().map(|m| m.rule_id.clone()).collect();
                let rules_csv = rules.join(",");
                self.record_event(
                    client_ip,
                    "WAF_BLOCK",
                    format!("score={} rules=[{}]", verdict.total_score, rules_csv),
                    &req.raw_target,
                );
                // Non-oracle 403 response: NEVER leak rule IDs, score, or PoP topology to clients!
                let mut hdrs: Vec<(&str, &str)> = vec![("Content-Type", "application/json")];
                if expose_debug {
                    hdrs.push(("X-Aegis-WAF", "BLOCKED"));
                    hdrs.push(("X-Aegis-WAF-Rules", &rules_csv));
                }
                self.write_http(
                    stream,
                    403,
                    &hdrs,
                    b"{\"error\":\"forbidden\"}",
                    CacheStatus::Bypass,
                    is_tls,
                    keep_alive,
                    expose_debug,
                );
                self.record_latency(start.elapsed().as_micros() as u64);
                return keep_alive;
            } else if verdict.total_score > 0 {
                // Purple-team telemetry: surface sub-threshold and Monitor-mode WAF hits server-side
                let rules: Vec<String> = verdict.matches.iter().map(|m| m.rule_id.clone()).collect();
                self.record_event(
                    client_ip,
                    "WAF_DETECT",
                    format!("action={:?} score={} rules=[{}]", verdict.action, verdict.total_score, rules.join(",")),
                    &req.raw_target,
                );
            }
        }

        // 5) Sandboxed Aegis-Workers Edge Compute Isolate
        let mut effective_target = req.raw_target.clone();
        let mut worker_headers: Vec<(String, String)> = Vec::new();
        if self.worker_enabled.load(Ordering::Relaxed) {
            let rt = WorkerRuntime::new(Arc::clone(&self.kv));
            let compiled = self.worker.read().unwrap().clone();
            let wreq = WorkerRequest {
                method: req.method.clone(),
                path: req.path.clone(),
                query: req.query.clone(),
                client_ip: client_ip.to_string(),
                headers: req.headers.clone(),
            };
            match rt.execute(&compiled, &wreq) {
                Ok(WorkerOutcome::Respond { status, headers, body, gas_used }) => {
                    self.worker_short_circuits.fetch_add(1, Ordering::Relaxed);
                    let mut hdr_refs: Vec<(&str, &str)> = headers
                        .iter()
                        .map(|(k, v)| (k.as_str(), v.as_str()))
                        .collect();
                    let gas_s = gas_used.to_string();
                    hdr_refs.push(("Content-Type", "application/json"));
                    if expose_debug {
                        hdr_refs.push(("X-Aegis-Worker-Gas", &gas_s));
                    }
                    self.write_http(stream, status, &hdr_refs, &body, CacheStatus::Bypass, is_tls, keep_alive, expose_debug);
                    self.record_latency(start.elapsed().as_micros() as u64);
                    return keep_alive;
                }
                Ok(WorkerOutcome::PassThrough { rewritten_path, add_response_headers, .. }) => {
                    if let Some(p) = rewritten_path {
                        effective_target = p;
                    }
                    worker_headers = add_response_headers;
                }
                Err(e) => {
                    self.record_event(client_ip, "WORKER_TRAP", format!("{e}"), &req.path);
                }
            }
        }

        // 5.5) Direct Zero-RAM Streaming Static / Large-File OR Loopback HTTP Stream Vhost
        if let Some(ref vh) = vhost {
            // Fail closed on ambiguous programmatic vhost configuration
            if vh.static_dir.is_some() && vh.upstream_http_stream.is_some() {
                self.record_event(
                    client_ip,
                    "BAD_GATEWAY",
                    "ambiguous vhost config: static_dir and upstream_http_stream both set".into(),
                    &req.raw_target,
                );
                self.write_http(
                    stream,
                    502,
                    &[("Content-Type", "application/json")],
                    b"{\"error\":\"bad_gateway\"}",
                    CacheStatus::Bypass,
                    is_tls,
                    false,
                    expose_debug,
                );
                self.record_latency(start.elapsed().as_micros() as u64);
                return false;
            }
            if let Some(ref static_dir) = vh.static_dir {
                let status = stream_static_file_http(
                    stream,
                    Path::new(static_dir),
                    req,
                    &self.pop_id,
                    &self.region,
                    &self.node_id,
                    is_tls,
                    keep_alive,
                    vh.download_attachments,
                    &vh.headers,
                    expose_debug,
                );
                let lat_us = start.elapsed().as_micros() as u64;
                self.record_latency(lat_us);
                if self.access_logging.load(Ordering::Relaxed) {
                    println!(
                        "[ACCESS] pop={} proto={} via={} ip={} host={} method={} path={} status={} mode=direct-stream lat={}us",
                        self.pop_id,
                        if is_tls { "HTTPS" } else { "HTTP" },
                        ingress_via,
                        client_ip,
                        req.host().unwrap_or("-"),
                        req.method,
                        req.raw_target,
                        status,
                        lat_us
                    );
                }
                return keep_alive;
            }
            if let Some(ref upstream_url) = vh.upstream_http_stream {
                let status = self.stream_upstream_http(
                    stream,
                    client_ip,
                    vh,
                    upstream_url,
                    req,
                    &effective_target,
                    is_tls,
                );
                let lat_us = start.elapsed().as_micros() as u64;
                self.record_latency(lat_us);
                if self.access_logging.load(Ordering::Relaxed) {
                    println!(
                        "[ACCESS] pop={} proto={} via={} ip={} host={} method={} path={} status={} mode=upstream-stream lat={}us",
                        self.pop_id,
                        if is_tls { "HTTPS" } else { "HTTP" },
                        ingress_via,
                        client_ip,
                        req.host().unwrap_or("-"),
                        req.method,
                        req.raw_target,
                        status,
                        lat_us
                    );
                }
                return false;
            }
        }

        // 6) Tiered Edge Cache (with Singleflight Coalescing) + Zero-Trust Origin Tunnel
        // Hardened RFC 9111 shared-cache guard: bypass shared cache whenever the
        // client sends `Authorization` or `X-Admin-Token`, or when the vhost disables caching.
        let vhost_allows_cache = vhost.as_ref().map(|v| v.cache).unwrap_or(true);
        let has_auth_hdr = req.header("authorization").is_some()
            || req.header("x-admin-token").is_some();
        let is_cacheable_method =
            vhost_allows_cache && (req.method == "GET" || req.method == "HEAD") && !has_auth_hdr;
        let host = req.host().unwrap_or("edge.aegis.local");
        let vary_key = req.header("accept-encoding").unwrap_or("");
        let ckey = cache_key(host, &req.method, &effective_target, vary_key);
        let inm = req.header("if-none-match");

        // Strip untrusted client IP headers and inject verified edge client IP headers
        let trust_hdrs = self.trust_client_ip_headers.load(Ordering::Relaxed);
        let mut fwd_headers: Vec<(String, String)> = Vec::with_capacity(req.headers.len() + 4);
        for (k, v) in &req.headers {
            if !trust_hdrs
                && matches!(
                    k.as_str(),
                    "x-forwarded-for"
                        | "x-real-ip"
                        | "x-aegis-client-ip"
                        | "cf-connecting-ip"
                        | "x-forwarded-proto"
                )
            {
                continue;
            }
            fwd_headers.push((k.clone(), v.clone()));
        }
        let client_ip_s = client_ip.to_string();
        fwd_headers.push(("x-real-ip".into(), client_ip_s.clone()));
        fwd_headers.push(("x-aegis-client-ip".into(), client_ip_s.clone()));
        fwd_headers.push(("x-forwarded-for".into(), client_ip_s));
        fwd_headers.push((
            "x-forwarded-proto".into(),
            if is_tls { "https".into() } else { "http".into() },
        ));

        let preferred_origin = vhost.as_ref().and_then(|v| v.origin.as_deref());
        let vhost_extra_headers = vhost
            .as_ref()
            .map(|v| v.headers.clone())
            .unwrap_or_default();

        let resp_status: u16 = if is_cacheable_method {
            let fetch_res = self.cache.get_or_fetch(&ckey, &effective_target, inm, || {
                self.fetch_from_hidden_origin(
                    preferred_origin,
                    &req.method,
                    &effective_target,
                    &fwd_headers,
                    &req.body,
                )
            });
            match fetch_res {
                Ok((cached, status_kind)) => {
                    if status_kind == CacheStatus::NotModified304 {
                        self.write_http(
                            stream,
                            304,
                            &[("ETag", &cached.etag)],
                            &[],
                            status_kind,
                            is_tls,
                            keep_alive,
                            expose_debug,
                        );
                        304
                    } else {
                        let mut combined: Vec<(String, String)> = cached.headers.clone();
                        combined.extend(worker_headers);
                        for (hk, hv) in &vhost_extra_headers {
                            if !combined.iter().any(|(k, _)| k.eq_ignore_ascii_case(hk)) {
                                combined.push((hk.clone(), hv.clone()));
                            }
                        }
                        if !combined.iter().any(|(k, _)| k.eq_ignore_ascii_case("etag")) {
                            combined.push(("ETag".into(), cached.etag.clone()));
                        }
                        let refs: Vec<(&str, &str)> = combined
                            .iter()
                            .map(|(k, v)| (k.as_str(), v.as_str()))
                            .collect();
                        let body_slice = if req.method == "HEAD" { &[][..] } else { &cached.body[..] };
                        self.write_http(stream, cached.status, &refs, body_slice, status_kind, is_tls, keep_alive, expose_debug);
                        cached.status
                    }
                }
                Err(err) => {
                    self.record_event(client_ip, "BAD_GATEWAY", err, &req.raw_target);
                    self.write_http(stream, 502, &[("Content-Type", "application/json")], b"{\"error\":\"bad_gateway\"}", CacheStatus::Bypass, is_tls, keep_alive, expose_debug);
                    502
                }
            }
        } else {
            match self.fetch_from_hidden_origin(
                preferred_origin,
                &req.method,
                &effective_target,
                &fwd_headers,
                &req.body,
            ) {
                Ok((status, mut hdrs, body)) => {
                    hdrs.extend(worker_headers);
                    for (hk, hv) in &vhost_extra_headers {
                        if !hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case(hk)) {
                            hdrs.push((hk.clone(), hv.clone()));
                        }
                    }
                    let refs: Vec<(&str, &str)> = hdrs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                    let body_slice = if req.method == "HEAD" || status == 204 || status == 304 {
                        &[][..]
                    } else {
                        &body[..]
                    };
                    self.write_http(stream, status, &refs, body_slice, CacheStatus::Bypass, is_tls, keep_alive, expose_debug);
                    status
                }
                Err(err) => {
                    self.record_event(client_ip, "BAD_GATEWAY", err, &req.raw_target);
                    self.write_http(stream, 502, &[("Content-Type", "application/json")], b"{\"error\":\"bad_gateway\"}", CacheStatus::Bypass, is_tls, keep_alive, expose_debug);
                    502
                }
            }
        };

        let lat_us = start.elapsed().as_micros() as u64;
        self.record_latency(lat_us);
        if self.access_logging.load(Ordering::Relaxed) {
            println!(
                "[ACCESS] pop={} proto={} via={} ip={} host={} method={} path={} status={} lat={}us",
                self.pop_id,
                if is_tls { "HTTPS" } else { "HTTP" },
                ingress_via,
                client_ip,
                req.host().unwrap_or("-"),
                req.method,
                req.raw_target,
                resp_status,
                lat_us
            );
        }
        keep_alive
    }

    /// Zero-RAM 64 KiB streaming reverse-proxy handler for loopback-only
    /// `upstream_http_stream` vhosts.
    ///
    /// Security invariants:
    /// - Re-validates loopback-only URL (`127.0.0.1:<port>` or `[::1]:<port>`) before connect.
    /// - Permits ONLY `GET` and `HEAD` (returns `405` + `Allow: GET, HEAD` otherwise).
    /// - Sends canonical `HTTP/1.1` request forwarding ONLY validated target, matched `Host`,
    ///   optional `Range`, and optional `If-None-Match` (`Connection: close`).
    /// - Bounds upstream response headers strictly to `<= 8 KiB` under a `10s` wall-clock
    ///   deadline, rejecting chunked/missing-`Content-Length` (non-`304`/`HEAD`) and
    ///   non-allowlisted status codes fail-closed with `502`.
    /// - Allowlists ONLY safe response headers, strips `Server`/`X-Aegis-*`/hop-by-hop headers,
    ///   adds HSTS on TLS, enforces `Connection: close`, and streams exact `Content-Length`
    ///   bytes using a fixed 64 KiB buffer (`30s` per-chunk stall timeout).
    #[allow(clippy::too_many_arguments)]
    fn stream_upstream_http<S: Write>(
        &self,
        stream: &mut S,
        client_ip: IpAddr,
        vh: &VhostSpec,
        upstream_url: &str,
        req: &HttpRequest,
        effective_target: &str,
        is_tls: bool,
    ) -> u16 {
        let write_err = |stream: &mut S, status: u16, extra: &[(&str, &str)], body: &[u8]| -> u16 {
            self.write_http(
                stream,
                status,
                extra,
                body,
                CacheStatus::Bypass,
                is_tls,
                false,
                false,
            );
            status
        };

        // 1) Method allowlist: ONLY GET and HEAD
        if req.method != "GET" && req.method != "HEAD" {
            return write_err(
                stream,
                405,
                &[
                    ("Allow", "GET, HEAD"),
                    ("Content-Type", "application/json"),
                ],
                b"{\"error\":\"method_not_allowed\"}",
            );
        }

        // Reject body-bearing GET/HEAD requests fail-closed
        if !req.body.is_empty() {
            return write_err(
                stream,
                400,
                &[("Content-Type", "application/json")],
                b"{\"error\":\"bad_request\"}",
            );
        }

        // 2) Defense-in-depth loopback SSRF check right before dialing
        let upstream_addr = match parse_loopback_http_stream_url(upstream_url) {
            Ok(addr) => addr,
            Err(reason) => {
                self.record_event(client_ip, "BAD_GATEWAY", reason, &req.raw_target);
                return write_err(
                    stream,
                    502,
                    &[("Content-Type", "application/json")],
                    b"{\"error\":\"bad_gateway\"}",
                );
            }
        };

        // 3) Validate canonical target (reject fragment `#`, control chars, whitespace)
        if !effective_target.starts_with('/')
            || effective_target.len() > UPSTREAM_STREAM_MAX_TARGET_LEN
            || effective_target.contains('#')
            || effective_target
                .bytes()
                .any(|b| !(0x21..=0x7E).contains(&b))
        {
            return write_err(
                stream,
                400,
                &[("Content-Type", "application/json")],
                b"{\"error\":\"bad_request\"}",
            );
        }

        // Strict inbound header & Host validation:
        // - Require exactly 1 syntactically valid `Host` header (reject duplicate,
        //   trailing-dot, userinfo, or malformed `:port`).
        // - Reject smuggling/hop-by-hop framing headers (`Transfer-Encoding`, `TE`,
        //   `Trailer`, `Expect`, `Upgrade`) even on zero-body GET/HEAD.
        // - Allow at most 1 printable-ASCII `Range` and `If-None-Match`.
        let mut host_raw: Option<&str> = None;
        let mut range_val: Option<&str> = None;
        let mut inm_val: Option<&str> = None;
        for (k, v) in &req.headers {
            if k.eq_ignore_ascii_case("host") {
                if host_raw.is_some() {
                    return write_err(
                        stream,
                        400,
                        &[("Content-Type", "application/json")],
                        b"{\"error\":\"bad_request\"}",
                    );
                }
                host_raw = Some(v.as_str());
            } else if k.eq_ignore_ascii_case("transfer-encoding")
                || k.eq_ignore_ascii_case("te")
                || k.eq_ignore_ascii_case("trailer")
                || k.eq_ignore_ascii_case("expect")
                || k.eq_ignore_ascii_case("upgrade")
            {
                return write_err(
                    stream,
                    400,
                    &[("Content-Type", "application/json")],
                    b"{\"error\":\"bad_request\"}",
                );
            } else if k.eq_ignore_ascii_case("range") {
                if range_val.is_some()
                    || v.is_empty()
                    || v.len() > 128
                    || !is_printable_ascii_header_val(v)
                {
                    return write_err(
                        stream,
                        400,
                        &[("Content-Type", "application/json")],
                        b"{\"error\":\"bad_request\"}",
                    );
                }
                range_val = Some(v.as_str());
            } else if k.eq_ignore_ascii_case("if-none-match") {
                if inm_val.is_some()
                    || v.is_empty()
                    || v.len() > 256
                    || !is_printable_ascii_header_val(v)
                {
                    return write_err(
                        stream,
                        400,
                        &[("Content-Type", "application/json")],
                        b"{\"error\":\"bad_request\"}",
                    );
                }
                inm_val = Some(v.as_str());
            }
        }

        let Some(raw_host) = host_raw else {
            return write_err(
                stream,
                400,
                &[("Content-Type", "application/json")],
                b"{\"error\":\"bad_request\"}",
            );
        };
        let Some(fwd_host) = parse_strict_inbound_host(raw_host) else {
            return write_err(
                stream,
                400,
                &[("Content-Type", "application/json")],
                b"{\"error\":\"bad_request\"}",
            );
        };
        let host_matches_vhost = fwd_host == normalize_host_header(&vh.host)
            || vh
                .aliases
                .iter()
                .any(|al| fwd_host == normalize_host_header(al));
        if !host_matches_vhost {
            return write_err(
                stream,
                400,
                &[("Content-Type", "application/json")],
                b"{\"error\":\"bad_request\"}",
            );
        }

        // 4) Connect to loopback upstream with 5s connect timeout
        let mut upstream =
            match TcpStream::connect_timeout(&upstream_addr, UPSTREAM_STREAM_CONNECT_TIMEOUT) {
                Ok(s) => s,
                Err(_) => {
                    self.record_event(
                        client_ip,
                        "BAD_GATEWAY",
                        "upstream_http_stream connect failed".into(),
                        &req.raw_target,
                    );
                    return write_err(
                        stream,
                        502,
                        &[("Content-Type", "application/json")],
                        b"{\"error\":\"bad_gateway\"}",
                    );
                }
            };
        let _ = upstream.set_nodelay(true);
        let _ = upstream.set_write_timeout(Some(UPSTREAM_STREAM_CONNECT_TIMEOUT));

        // 5) Write canonical HTTP/1.1 request (Connection: close)
        let mut wire_req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\n",
            req.method, effective_target, fwd_host
        );
        if let Some(rv) = range_val {
            wire_req.push_str(&format!("Range: {rv}\r\n"));
        }
        if let Some(iv) = inm_val {
            wire_req.push_str(&format!("If-None-Match: {iv}\r\n"));
        }
        wire_req.push_str("Connection: close\r\n\r\n");

        if upstream.write_all(wire_req.as_bytes()).is_err() || upstream.flush().is_err() {
            self.record_event(
                client_ip,
                "BAD_GATEWAY",
                "upstream_http_stream request write failed".into(),
                &req.raw_target,
            );
            return write_err(
                stream,
                502,
                &[("Content-Type", "application/json")],
                b"{\"error\":\"bad_gateway\"}",
            );
        }

        // 6) Read upstream response headers strictly bounded (<= 8 KiB) under 10s wall-clock deadline
        let header_deadline = Instant::now() + UPSTREAM_STREAM_HEADER_DEADLINE;
        let mut raw = Vec::with_capacity(2048);
        let mut tmp = [0u8; 4096];
        let hend = loop {
            let Some(rem_time) = header_deadline.checked_duration_since(Instant::now()) else {
                self.record_event(
                    client_ip,
                    "BAD_GATEWAY",
                    "upstream_http_stream header deadline exceeded".into(),
                    &req.raw_target,
                );
                return write_err(
                    stream,
                    502,
                    &[("Content-Type", "application/json")],
                    b"{\"error\":\"bad_gateway\"}",
                );
            };
            let _ = upstream.set_read_timeout(Some(rem_time.max(Duration::from_millis(1))));
            let cap_left = (UPSTREAM_STREAM_MAX_HEADER_BYTES + 1).saturating_sub(raw.len());
            if cap_left == 0 {
                self.record_event(
                    client_ip,
                    "BAD_GATEWAY",
                    "upstream_http_stream headers exceeded 8 KiB limit".into(),
                    &req.raw_target,
                );
                return write_err(
                    stream,
                    502,
                    &[("Content-Type", "application/json")],
                    b"{\"error\":\"bad_gateway\"}",
                );
            }
            let read_len = cap_left.min(tmp.len());
            match upstream.read(&mut tmp[..read_len]) {
                Ok(0) => {
                    self.record_event(
                        client_ip,
                        "BAD_GATEWAY",
                        "upstream_http_stream premature EOF during headers".into(),
                        &req.raw_target,
                    );
                    return write_err(
                        stream,
                        502,
                        &[("Content-Type", "application/json")],
                        b"{\"error\":\"bad_gateway\"}",
                    );
                }
                Ok(n) => {
                    raw.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = find_header_end(&raw) {
                        if pos > UPSTREAM_STREAM_MAX_HEADER_BYTES {
                            self.record_event(
                                client_ip,
                                "BAD_GATEWAY",
                                "upstream_http_stream headers exceeded 8 KiB limit".into(),
                                &req.raw_target,
                            );
                            return write_err(
                                stream,
                                502,
                                &[("Content-Type", "application/json")],
                                b"{\"error\":\"bad_gateway\"}",
                            );
                        }
                        break pos;
                    }
                    if raw.len() > UPSTREAM_STREAM_MAX_HEADER_BYTES {
                        self.record_event(
                            client_ip,
                            "BAD_GATEWAY",
                            "upstream_http_stream headers exceeded 8 KiB limit".into(),
                            &req.raw_target,
                        );
                        return write_err(
                            stream,
                            502,
                            &[("Content-Type", "application/json")],
                            b"{\"error\":\"bad_gateway\"}",
                        );
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.record_event(
                        client_ip,
                        "BAD_GATEWAY",
                        "upstream_http_stream header read failed".into(),
                        &req.raw_target,
                    );
                    return write_err(
                        stream,
                        502,
                        &[("Content-Type", "application/json")],
                        b"{\"error\":\"bad_gateway\"}",
                    );
                }
            }
        };

        // 7) Strictly parse status line & allowlisted headers
        let Ok(head_str) = std::str::from_utf8(&raw[..hend - 4]) else {
            return write_err(
                stream,
                502,
                &[("Content-Type", "application/json")],
                b"{\"error\":\"bad_gateway\"}",
            );
        };
        let mut lines = head_str.split("\r\n");
        let Some(status_line) = lines.next() else {
            return write_err(
                stream,
                502,
                &[("Content-Type", "application/json")],
                b"{\"error\":\"bad_gateway\"}",
            );
        };
        if status_line.bytes().any(|b| !(0x20..=0x7E).contains(&b)) {
            return write_err(
                stream,
                502,
                &[("Content-Type", "application/json")],
                b"{\"error\":\"bad_gateway\"}",
            );
        }
        let after_ver = status_line
            .strip_prefix("HTTP/1.1 ")
            .or_else(|| status_line.strip_prefix("HTTP/1.0 "));
        let Some(after_ver) = after_ver else {
            return write_err(
                stream,
                502,
                &[("Content-Type", "application/json")],
                b"{\"error\":\"bad_gateway\"}",
            );
        };
        if after_ver.len() < 3
            || !after_ver.as_bytes()[..3]
                .iter()
                .all(|b| b.is_ascii_digit())
            || (after_ver.len() > 3 && after_ver.as_bytes()[3] != b' ')
        {
            return write_err(
                stream,
                502,
                &[("Content-Type", "application/json")],
                b"{\"error\":\"bad_gateway\"}",
            );
        }
        let status: u16 = match after_ver[..3].parse() {
            Ok(s) => s,
            Err(_) => {
                return write_err(
                    stream,
                    502,
                    &[("Content-Type", "application/json")],
                    b"{\"error\":\"bad_gateway\"}",
                );
            }
        };
        let Some(reason) = allowed_stream_status_reason(status) else {
            self.record_event(
                client_ip,
                "BAD_GATEWAY",
                format!("upstream_http_stream disallowed status {status}"),
                &req.raw_target,
            );
            return write_err(
                stream,
                502,
                &[("Content-Type", "application/json")],
                b"{\"error\":\"bad_gateway\"}",
            );
        };

        let mut content_length: Option<u64> = None;
        let mut out_headers: Vec<(&'static str, String)> = Vec::with_capacity(16);
        let mut hdr_count = 0usize;

        for line in lines {
            hdr_count += 1;
            if hdr_count > UPSTREAM_STREAM_MAX_HEADER_COUNT
                || line.is_empty()
                || line.starts_with(' ')
                || line.starts_with('\t')
                || line.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
            {
                return write_err(
                    stream,
                    502,
                    &[("Content-Type", "application/json")],
                    b"{\"error\":\"bad_gateway\"}",
                );
            }
            let Some((raw_name, raw_val)) = line.split_once(':') else {
                return write_err(
                    stream,
                    502,
                    &[("Content-Type", "application/json")],
                    b"{\"error\":\"bad_gateway\"}",
                );
            };
            if !is_valid_http_header_name(raw_name) {
                return write_err(
                    stream,
                    502,
                    &[("Content-Type", "application/json")],
                    b"{\"error\":\"bad_gateway\"}",
                );
            }
            let val = raw_val.trim_matches(|c| c == ' ' || c == '\t');
            if !is_printable_ascii_header_val(val) {
                return write_err(
                    stream,
                    502,
                    &[("Content-Type", "application/json")],
                    b"{\"error\":\"bad_gateway\"}",
                );
            }

            // Fail closed on any Transfer-Encoding (chunked or otherwise)
            if raw_name.eq_ignore_ascii_case("transfer-encoding") {
                self.record_event(
                    client_ip,
                    "BAD_GATEWAY",
                    "upstream_http_stream rejected Transfer-Encoding".into(),
                    &req.raw_target,
                );
                return write_err(
                    stream,
                    502,
                    &[("Content-Type", "application/json")],
                    b"{\"error\":\"bad_gateway\"}",
                );
            }

            if raw_name.eq_ignore_ascii_case("content-length") {
                if content_length.is_some()
                    || val.is_empty()
                    || (val.len() > 1 && val.starts_with('0'))
                    || !val.bytes().all(|b| b.is_ascii_digit())
                {
                    return write_err(
                        stream,
                        502,
                        &[("Content-Type", "application/json")],
                        b"{\"error\":\"bad_gateway\"}",
                    );
                }
                let Ok(cl) = val.parse::<u64>() else {
                    return write_err(
                        stream,
                        502,
                        &[("Content-Type", "application/json")],
                        b"{\"error\":\"bad_gateway\"}",
                    );
                };
                content_length = Some(cl);
                continue;
            }

            if let Some(canon) = canonical_allowed_stream_header(raw_name) {
                if out_headers.iter().any(|(k, _)| *k == canon) {
                    return write_err(
                        stream,
                        502,
                        &[("Content-Type", "application/json")],
                        b"{\"error\":\"bad_gateway\"}",
                    );
                }
                out_headers.push((canon, val.to_string()));
            }
        }

        // Merge any allowlisted static vhost headers not already present from upstream
        for (hk, hv) in &vh.headers {
            if let Some(canon) = canonical_allowed_stream_header(hk) {
                if is_printable_ascii_header_val(hv)
                    && !out_headers.iter().any(|(k, _)| *k == canon)
                {
                    out_headers.push((canon, hv.clone()));
                }
            }
        }

        // Require Content-Range on 206 Partial Content and 416 Range Not Satisfiable
        if matches!(status, 206 | 416)
            && !out_headers.iter().any(|(k, _)| *k == "Content-Range")
        {
            self.record_event(
                client_ip,
                "BAD_GATEWAY",
                format!("upstream_http_stream status {status} missing Content-Range"),
                &req.raw_target,
            );
            return write_err(
                stream,
                502,
                &[("Content-Type", "application/json")],
                b"{\"error\":\"bad_gateway\"}",
            );
        }

        let initial_body = &raw[hend..];
        let is_bodyless = req.method == "HEAD" || status == 304;
        let stream_body_len: u64 = if is_bodyless {
            if !initial_body.is_empty() {
                self.record_event(
                    client_ip,
                    "BAD_GATEWAY",
                    "upstream_http_stream sent unexpected body on HEAD/304".into(),
                    &req.raw_target,
                );
                return write_err(
                    stream,
                    502,
                    &[("Content-Type", "application/json")],
                    b"{\"error\":\"bad_gateway\"}",
                );
            }
            0
        } else {
            let Some(cl) = content_length else {
                self.record_event(
                    client_ip,
                    "BAD_GATEWAY",
                    "upstream_http_stream missing Content-Length".into(),
                    &req.raw_target,
                );
                return write_err(
                    stream,
                    502,
                    &[("Content-Type", "application/json")],
                    b"{\"error\":\"bad_gateway\"}",
                );
            };
            if (initial_body.len() as u64) > cl {
                self.record_event(
                    client_ip,
                    "BAD_GATEWAY",
                    "upstream_http_stream body exceeded Content-Length".into(),
                    &req.raw_target,
                );
                return write_err(
                    stream,
                    502,
                    &[("Content-Type", "application/json")],
                    b"{\"error\":\"bad_gateway\"}",
                );
            }
            cl
        };

        // 8) Emit sanitized HTTP/1.1 response headers (never Server / X-Aegis-* / hop-by-hop)
        let mut resp_head = format!("HTTP/1.1 {status} {reason}\r\n");
        if status != 304 {
            if let Some(cl) = content_length {
                resp_head.push_str(&format!("Content-Length: {cl}\r\n"));
            }
        }
        if is_tls {
            resp_head.push_str(
                "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload\r\n",
            );
        }
        resp_head.push_str("Connection: close\r\n");
        for (k, v) in &out_headers {
            resp_head.push_str(&format!("{k}: {v}\r\n"));
        }
        resp_head.push_str("\r\n");

        if stream.write_all(resp_head.as_bytes()).is_err() {
            return status;
        }

        if stream_body_len == 0 {
            let _ = stream.flush();
            return status;
        }

        // 9) Stream exact Content-Length bytes directly via fixed 64 KiB buffer (30s stall timeout)
        let _ = upstream.set_read_timeout(Some(UPSTREAM_STREAM_CHUNK_TIMEOUT));
        let mut remaining = stream_body_len;
        if !initial_body.is_empty() {
            if stream.write_all(initial_body).is_err() {
                return status;
            }
            remaining -= initial_body.len() as u64;
        }

        let mut chunk = vec![0u8; UPSTREAM_STREAM_BUF_SIZE];
        while remaining > 0 {
            let to_read = (remaining as usize).min(chunk.len());
            match upstream.read(&mut chunk[..to_read]) {
                Ok(0) => {
                    // Truncated upstream EOF: return immediately so handle_stream closes client socket
                    self.record_event(
                        client_ip,
                        "BAD_GATEWAY",
                        format!("upstream_http_stream truncated EOF ({remaining} bytes remaining)"),
                        &req.raw_target,
                    );
                    let _ = stream.flush();
                    return status;
                }
                Ok(n) => {
                    if stream.write_all(&chunk[..n]).is_err() {
                        return status;
                    }
                    remaining -= n as u64;
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.record_event(
                        client_ip,
                        "BAD_GATEWAY",
                        "upstream_http_stream chunk read timeout/error".into(),
                        &req.raw_target,
                    );
                    let _ = stream.flush();
                    return status;
                }
            }
        }
        let _ = stream.flush();
        status
    }

    fn fetch_from_hidden_origin(
        &self,
        preferred_origin: Option<&str>,
        method: &str,
        target: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
        let origins = self.tunnel.connected_origins();
        if origins.is_empty() {
            return Err("no connected zero-trust origins".into());
        }

        let order = if let Some(req_oid) = preferred_origin {
            if origins.iter().any(|o| o == req_oid) {
                vec![req_oid.to_string()]
            } else {
                return Err(format!("target origin '{req_oid}' is not connected"));
            }
        } else {
            // Choose primary origin via Maglev consistent hash over request target
            let ring = MaglevRing::with_table_size(origins.clone(), 257);
            let primary = ring.lookup(target.as_bytes()).unwrap_or(&origins[0]).to_string();
            let mut list = Vec::with_capacity(origins.len());
            list.push(primary.clone());
            for o in origins {
                if o != primary {
                    list.push(o);
                }
            }
            list
        };

        let timeout = Duration::from_secs(self.origin_timeout_secs.load(Ordering::Relaxed).max(1));
        let mut last_err = String::from("all origins unavailable");
        for oid in order {
            let breaker = {
                self.origin_breakers
                    .read()
                    .unwrap()
                    .get(&oid)
                    .cloned()
            };
            if let Some(ref cb) = breaker {
                if !cb.allow_request() {
                    continue;
                }
            }
            self.origin_fetches.fetch_add(1, Ordering::Relaxed);
            match self.tunnel.forward_request(
                &oid,
                method,
                target,
                headers.to_vec(),
                body.to_vec(),
                timeout,
            ) {
                Ok(resp) => {
                    if let Some(ref cb) = breaker {
                        cb.record_success();
                    }
                    return Ok((resp.status, resp.headers, resp.body));
                }
                Err(e) => {
                    if let Some(ref cb) = breaker {
                        cb.record_failure();
                    }
                    last_err = e;
                }
            }
        }
        Err(last_err)
    }

    #[allow(clippy::too_many_arguments)]
    fn write_http<S: Write>(
        &self,
        stream: &mut S,
        status: u16,
        headers: &[(&str, &str)],
        body: &[u8],
        cache_status: CacheStatus,
        is_tls: bool,
        keep_alive: bool,
        expose_debug_headers: bool,
    ) {
        let reason = match status {
            200 => "OK",
            201 => "Created",
            204 => "No Content",
            206 => "Partial Content",
            301 => "Moved Permanently",
            302 => "Found",
            304 => "Not Modified",
            307 => "Temporary Redirect",
            308 => "Permanent Redirect",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            413 => "Payload Too Large",
            416 => "Range Not Satisfiable",
            421 => "Misdirected Request",
            429 => "Too Many Requests",
            500 => "Internal Server Error",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            504 => "Gateway Timeout",
            _ => "OK",
        };
        let conn_hdr = if keep_alive {
            "Connection: keep-alive\r\nKeep-Alive: timeout=5, max=256\r\n"
        } else {
            "Connection: close\r\n"
        };
        let has_hsts = headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("strict-transport-security"));
        let hsts_hdr = if is_tls && !has_hsts {
            "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload\r\n"
        } else {
            ""
        };
        let cl_hdr = if status == 204 {
            String::new()
        } else {
            format!("Content-Length: {}\r\n", body.len())
        };
        let debug_hdrs = if expose_debug_headers {
            format!(
                "X-Aegis-PoP: {} ({})\r\nX-Aegis-NodeId: {}\r\nX-Aegis-Cache: {}\r\n",
                self.pop_id,
                self.region,
                self.node_id,
                cache_status.as_header_value()
            )
        } else {
            String::new()
        };
        let mut out = format!(
            "HTTP/1.1 {status} {reason}\r\n{cl_hdr}{debug_hdrs}{hsts_hdr}{conn_hdr}"
        );
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("content-length")
                || k.eq_ignore_ascii_case("connection")
                || !is_safe_header_token(k)
                || !is_safe_header_token(v)
            {
                continue;
            }
            if !expose_debug_headers
                && (k.eq_ignore_ascii_case("server")
                    || k.eq_ignore_ascii_case("x-powered-by")
                    || k.to_ascii_lowercase().starts_with("x-aegis-"))
            {
                continue;
            }
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        out.push_str("\r\n");
        let _ = stream.write_all(out.as_bytes());
        if status != 204 && status != 304 && !body.is_empty() {
            let _ = stream.write_all(body);
        }
        let _ = stream.flush();
    }

    pub fn telemetry(&self) -> PopTelemetry {
        let cs = self.cache.stats();
        let ws = self.waf.stats();
        let ds = self.ddos.stats();
        let ts = self.tunnel.stats();
        let (gv, gr) = self.gossip_auth.stats();

        let (p50, p99) = {
            let mut v: Vec<u64> = self.latencies_us.lock().unwrap().iter().copied().collect();
            if v.is_empty() {
                (0, 0)
            } else {
                v.sort_unstable();
                let p50 = v[v.len() / 2];
                let p99 = v[((v.len() - 1) * 99) / 100];
                (p50, p99)
            }
        };

        PopTelemetry {
            pop_id: self.pop_id.clone(),
            node_id: self.node_id.clone(),
            region: self.region.clone(),
            healthy: self.is_healthy(),
            http_addr: self.http_addr,
            tunnel_addr: self.tunnel.local_addr,
            gossip_addr: self.gossip_addr,
            total_requests: self.total_requests.load(Ordering::Relaxed),
            origin_fetches: self.origin_fetches.load(Ordering::Relaxed),
            worker_short_circuits: self.worker_short_circuits.load(Ordering::Relaxed),
            cache_hits: cs.hits,
            cache_misses: cs.misses,
            cache_coalesced: cs.coalesced,
            cache_entries: cs.entries,
            cache_purges: cs.purges,
            waf_blocked: ws.blocked,
            waf_fast_path: ws.fast_path_clean,
            ddos_challenged: ds.challenged,
            ddos_rate_limited: ds.rate_limited,
            ddos_l4_dropped: ds.l4_dropped,
            gossip_verified: gv,
            gossip_rejected: gr,
            tunnel_origins: ts.connected_origins,
            tunnel_rotations: ts.key_rotations,
            tunnel_migrations: ts.migrations_verified,
            tunnel_replays_rejected: ts.replays_rejected,
            p50_us: p50,
            p99_us: p99,
        }
    }

    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
        self.tunnel.signal_shutdown();
        // Unblock the blocking TcpListener::accept() on HTTP and all TLS listeners
        let _ = TcpStream::connect_timeout(&self.http_addr, Duration::from_millis(50));
        for addr in self.tls_addrs.lock().unwrap().iter() {
            let _ = TcpStream::connect_timeout(addr, Duration::from_millis(50));
        }
        let threads = std::mem::take(&mut *self.threads.lock().unwrap());
        for t in threads {
            let _ = t.join();
        }
    }
}
