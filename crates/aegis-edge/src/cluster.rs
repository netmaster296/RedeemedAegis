//! Full Local Multi-PoP Aegis-Edge Cloud Cluster ($0 Spend, 100% `127.0.0.1`).
//!
//! Spins up:
//! - 1 Authoritative + Ed25519 DNSSEC + DoH DNS Server (`aegis-dns`)
//! - 3 Independent Edge PoPs: `iad-01` (us-east), `lhr-01` (eu-west), `nrt-01` (ap-northeast)
//! - 2 Hidden Zero-Trust Origins (`origin-alpha`, `origin-beta`) dialing OUTBOUND
//!   over encrypted `Noise_IK` + Hybrid PQ-PSK UDP tunnels to all 3 PoPs
//! - 1 Maglev Consistent-Hash Anycast Front-Door TCP Router (`M = 65537`)
//! - Authenticated Wegman-Carter M127 Cluster Gossip Control Plane

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aegis_ddos::ShieldConfig;
use aegis_dns::{AnycastTarget, DnsEngine, DnsRecord, DnsServerHandle, RData};
use aegis_tunnel::{
    GossipAuth, GossipMessage, GossipOp, IdentityDirectory, NewnetIdentity, TunnelHttpRequest,
    TunnelHttpResponse, TunnelKeypair, TunnelOriginHandle,
};
use rand::RngCore;

use crate::anycast::AnycastRouter;
use crate::pop::{EdgePop, PopTelemetry, SecurityEvent};

pub struct ClusterConfig {
    pub edge_bind: SocketAddr,
    pub dns_bind: SocketAddr,
    pub shield_cfg: ShieldConfig,
    /// Hardened default = `false`. When `false`, untrusted `X-Aegis-Client-IP`
    /// headers are ignored so external clients cannot spoof `10.0.0.1` to bypass
    /// CIDR rules or rate limits.
    pub trust_client_ip_headers: bool,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            edge_bind: "127.0.0.1:8080".parse().unwrap(),
            dns_bind: "127.0.0.1:5353".parse().unwrap(),
            shield_cfg: ShieldConfig::default(),
            trust_client_ip_headers: false,
        }
    }
}

impl ClusterConfig {
    pub fn ephemeral() -> Self {
        Self {
            edge_bind: "127.0.0.1:0".parse().unwrap(),
            dns_bind: "127.0.0.1:0".parse().unwrap(),
            shield_cfg: ShieldConfig::default(),
            trust_client_ip_headers: false,
        }
    }
}

pub struct AegisCluster {
    pub dns_engine: Arc<DnsEngine>,
    pub dns_server: Mutex<Option<DnsServerHandle>>,
    pub identity_directory: Arc<IdentityDirectory>,
    pub pops: Vec<Arc<EdgePop>>,
    pub anycast: Mutex<Option<AnycastRouter>>,
    pub edge_addr: SocketAddr,
    pub dns_addr: SocketAddr,
    origins: Mutex<Vec<TunnelOriginHandle>>,
    origin_hits: Arc<AtomicU64>,
    gossip_auth: GossipAuth,
    gossip_seq: AtomicU64,
    gossip_tx: UdpSocket,
}

impl AegisCluster {
    pub fn start(cfg: ClusterConfig) -> Result<Arc<Self>, String> {
        let mut pq_psk = [0u8; 32];
        let mut gossip_secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut pq_psk);
        rand::thread_rng().fill_bytes(&mut gossip_secret);

        // 1) Authoritative + Ed25519 DNSSEC DNS Engine
        let dns_engine = Arc::new(DnsEngine::new("aegis.local"));
        dns_engine.add_record(DnsRecord {
            name: "aegis.local".into(),
            ttl: 300,
            rdata: RData::Txt("v=redeemedaegis1;tagline=future-proof-infrastructure;asm=avx2+m127;dnssec=ed25519;spend=$0".into()),
        });
        dns_engine.add_record(DnsRecord {
            name: "edge.aegis.local".into(),
            ttl: 60,
            rdata: RData::A(Ipv4Addr::LOCALHOST),
        });
        dns_engine.block_domain("tracker.evil.local");
        dns_engine.block_domain("malware.c2.local");

        dns_engine.set_anycast_targets(
            "app.aegis.local",
            vec![
                AnycastTarget {
                    pop_id: "iad-01".into(),
                    region: "us-east".into(),
                    ip: Ipv4Addr::new(127, 0, 1, 1),
                    healthy: true,
                },
                AnycastTarget {
                    pop_id: "lhr-01".into(),
                    region: "eu-west".into(),
                    ip: Ipv4Addr::new(127, 0, 1, 2),
                    healthy: true,
                },
                AnycastTarget {
                    pop_id: "nrt-01".into(),
                    region: "ap-northeast".into(),
                    ip: Ipv4Addr::new(127, 0, 1, 3),
                    healthy: true,
                },
            ],
        );

        let dns_server = DnsServerHandle::spawn(Arc::clone(&dns_engine), cfg.dns_bind, None)
            .map_err(|e| format!("dns bind failed: {e}"))?;
        let dns_addr = dns_server.udp_addr;

        // 2) `newnet` Identity-First Core: generate Ed25519 + X25519 certified
        //    identities (`NEWNET-CERT1`) for every hidden origin, separating
        //    permanent cryptographic `NodeId` from mutable network destinations!
        let identity_directory = Arc::new(IdentityDirectory::new());
        let origin_alpha_id = NewnetIdentity::generate("origin-alpha");
        let origin_beta_id = NewnetIdentity::generate("origin-beta");

        let alpha_cert = origin_alpha_id.issue_cert(86_400);
        let beta_cert = origin_beta_id.issue_cert(86_400);
        let alpha_rec = identity_directory
            .register_certified("origin-alpha", origin_alpha_id.ed_pub(), &alpha_cert, None)
            .map_err(|e| format!("origin-alpha NEWNET-CERT1 verify failed: {e:?}"))?;
        let beta_rec = identity_directory
            .register_certified("origin-beta", origin_beta_id.ed_pub(), &beta_cert, None)
            .map_err(|e| format!("origin-beta NEWNET-CERT1 verify failed: {e:?}"))?;

        let origin_alpha_kp = TunnelKeypair::from_newnet_identity(&origin_alpha_id);
        let origin_beta_kp = TunnelKeypair::from_newnet_identity(&origin_beta_id);
        let mut allowed_origins = HashMap::new();
        allowed_origins.insert("origin-alpha".to_string(), alpha_rec.x25519_pub);
        allowed_origins.insert("origin-beta".to_string(), beta_rec.x25519_pub);

        // 3) Spawn 3 Independent Edge PoPs, each with its own certified `newnet` NodeId
        let pop_specs = [
            ("iad-01", "us-east"),
            ("lhr-01", "eu-west"),
            ("nrt-01", "ap-northeast"),
        ];
        let mut pops = Vec::with_capacity(pop_specs.len());
        let mut pop_keys = Vec::with_capacity(pop_specs.len());

        for (id, region) in pop_specs {
            let pop_ident = NewnetIdentity::generate(id);
            let pop_cert = pop_ident.issue_cert(86_400);
            let pop_kp = TunnelKeypair::from_newnet_identity(&pop_ident);
            let pop = EdgePop::spawn(
                id,
                pop_ident.node_id.clone(),
                region,
                "127.0.0.1:0".parse().unwrap(),
                pop_kp.clone(),
                allowed_origins.clone(),
                pq_psk,
                gossip_secret,
                Arc::clone(&dns_engine),
                cfg.shield_cfg.clone(),
                cfg.trust_client_ip_headers,
            )
            .map_err(|e| format!("pop {id} bind failed: {e}"))?;
            // Local 127.0.0.1 demo/NOC cluster opts into debug telemetry headers and DoH
            pop.set_expose_debug_headers(true);
            pop.set_doh_enabled(true);
            identity_directory
                .register_certified(id, pop_ident.ed_pub(), &pop_cert, Some(pop.tunnel.local_addr))
                .map_err(|e| format!("pop {id} NEWNET-CERT1 verify failed: {e:?}"))?;
            pops.push(pop);
            pop_keys.push(pop_kp.public);
        }

        // 4) Connect 2 Hidden Origins OUTBOUND to every Edge PoP (zero inbound ports!)
        let origin_hits = Arc::new(AtomicU64::new(0));
        let mut origins = Vec::new();
        let origin_defs = [
            ("origin-alpha", origin_alpha_kp),
            ("origin-beta", origin_beta_kp),
        ];

        for (oid, okp) in origin_defs {
            for (pop, edge_pub) in pops.iter().zip(pop_keys.iter()) {
                let hits_c = Arc::clone(&origin_hits);
                let oid_s = oid.to_string();
                let handle = TunnelOriginHandle::connect(
                    oid,
                    pop.tunnel.local_addr,
                    okp.clone(),
                    *edge_pub,
                    pq_psk,
                    move |req: TunnelHttpRequest| serve_hidden_origin(&oid_s, &hits_c, req),
                )?;
                origins.push(handle);
            }
        }

        // 5) Spawn Maglev Anycast Front-Door Router
        let anycast = AnycastRouter::spawn(cfg.edge_bind, pops.clone(), Arc::clone(&dns_engine))
            .map_err(|e| format!("anycast router bind failed: {e}"))?;
        let edge_addr = anycast.listen_addr;

        let gossip_tx = UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;

        Ok(Arc::new(Self {
            dns_engine,
            dns_server: Mutex::new(Some(dns_server)),
            identity_directory,
            pops,
            anycast: Mutex::new(Some(anycast)),
            edge_addr,
            dns_addr,
            origins: Mutex::new(origins),
            origin_hits,
            gossip_auth: GossipAuth::new(gossip_secret),
            gossip_seq: AtomicU64::new(1),
            gossip_tx,
        }))
    }

    pub fn origin_hit_count(&self) -> u64 {
        self.origin_hits.load(Ordering::Relaxed)
    }

    /// Sign a control-plane message with x86_64 ASM Wegman-Carter M127 MAC and
    /// broadcast it over UDP to all Edge PoPs!
    pub fn broadcast_gossip(&self, op: GossipOp) {
        let seq = self.gossip_seq.fetch_add(1, Ordering::Relaxed);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let msg = GossipMessage {
            sender_id: "control-plane".into(),
            seq,
            timestamp_ms: ts,
            op,
        };
        let packet = self.gossip_auth.sign(&msg);
        for pop in &self.pops {
            let _ = self.gossip_tx.send_to(&packet, pop.gossip_addr);
        }
    }

    pub fn set_pop_healthy(&self, pop_id: &str, healthy: bool) -> bool {
        let mut found = false;
        for pop in &self.pops {
            if pop.pop_id == pop_id {
                pop.set_healthy(healthy);
                self.dns_engine.set_pop_health(pop_id, healthy);
                found = true;
            }
        }
        if found {
            if let Some(ref router) = *self.anycast.lock().unwrap() {
                router.force_refresh();
            }
        }
        found
    }

    pub fn set_under_attack_mode(&self, enabled: bool) {
        for pop in &self.pops {
            pop.ddos.set_under_attack_mode(enabled);
        }
    }

    pub fn pop_telemetries(&self) -> Vec<PopTelemetry> {
        self.pops.iter().map(|p| p.telemetry()).collect()
    }

    pub fn recent_events(&self) -> Vec<SecurityEvent> {
        let mut all = Vec::new();
        for p in &self.pops {
            all.extend(p.recent_events());
        }
        all
    }

    pub fn anycast_stats(&self) -> (u64, u64, Vec<String>) {
        if let Some(ref r) = *self.anycast.lock().unwrap() {
            let (routed, failovers) = r.stats();
            (routed, failovers, r.active_backends())
        } else {
            (0, 0, vec![])
        }
    }

    pub fn stop(&self) {
        if let Some(r) = self.anycast.lock().unwrap().take() {
            r.stop();
        }
        let origins = std::mem::take(&mut *self.origins.lock().unwrap());
        for o in origins {
            o.stop();
        }
        for p in &self.pops {
            p.shutdown();
        }
        if let Some(dns) = self.dns_server.lock().unwrap().take() {
            dns.stop();
        }
    }
}

/// Simulated hidden origin application served exclusively over the encrypted
/// outbound-only `Noise_IK` + Hybrid PQ-PSK tunnel (zero exposed ports!).
fn serve_hidden_origin(
    origin_id: &str,
    hits: &AtomicU64,
    req: TunnelHttpRequest,
) -> TunnelHttpResponse {
    let n = hits.fetch_add(1, Ordering::Relaxed) + 1;
    let path = req.target.split('?').next().unwrap_or(&req.target);

    match path {
        "/" | "/index.html" => TunnelHttpResponse {
            req_id: req.req_id,
            status: 200,
            headers: vec![
                ("Content-Type".into(), "text/html; charset=utf-8".into()),
                ("Cache-Control".into(), "public, max-age=120, stale-while-revalidate=30".into()),
                ("Cache-Tag".into(), "homepage,static".into()),
                ("X-Origin-Node".into(), origin_id.to_string()),
            ],
            body: format!(
                "<!doctype html><html><body style='font-family:monospace;background:#060a14;color:#ece8dc;padding:2rem'>\
                <h1 style='color:#f3d77c'>RedeemedAegis: future-proof infrastructure</h1>\
                <p>Served over Zero-Trust Noise_IK + Hybrid PQ-PSK Tunnel from hidden origin <b>{origin_id}</b> (render #{n}).</p>\
                <p>Origin has ZERO listening public ports.</p></body></html>"
            )
            .into_bytes(),
        },
        "/api/catalog" | "/api/v2/catalog" => TunnelHttpResponse {
            req_id: req.req_id,
            status: 200,
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Cache-Control".into(), "public, max-age=60".into()),
                ("Cache-Tag".into(), "catalog,api".into()),
                ("X-Origin-Node".into(), origin_id.to_string()),
            ],
            body: format!(
                "{{\"origin\":\"{origin_id}\",\"path\":\"{path}\",\"render\":{n},\"items\":[\"edge-waf\",\"maglev-anycast\",\"pq-tunnel\",\"workers-vm\"]}}"
            )
            .into_bytes(),
        },
        "/api/slow" => {
            // Deliberately slow endpoint to verify Singleflight request coalescing!
            thread::sleep(Duration::from_millis(60));
            TunnelHttpResponse {
                req_id: req.req_id,
                status: 200,
                headers: vec![
                    ("Content-Type".into(), "application/json".into()),
                    ("Cache-Control".into(), "public, max-age=60".into()),
                    ("Cache-Tag".into(), "slow".into()),
                    ("X-Origin-Node".into(), origin_id.to_string()),
                ],
                body: format!("{{\"origin\":\"{origin_id}\",\"compute_render\":{n},\"coalesced_safe\":true}}").into_bytes(),
            }
        }
        "/api/private-session" => {
            // Deliberately emits Set-Cookie WITH Cache-Control: max-age=120 so
            // security tests verify EdgeCache hard-refuses caching Set-Cookie!
            TunnelHttpResponse {
                req_id: req.req_id,
                status: 200,
                headers: vec![
                    ("Content-Type".into(), "application/json".into()),
                    ("Cache-Control".into(), "public, max-age=120".into()),
                    ("Set-Cookie".into(), format!("session_tok=user-{n}; HttpOnly; SameSite=Strict")),
                    ("X-Origin-Node".into(), origin_id.to_string()),
                ],
                body: format!("{{\"origin\":\"{origin_id}\",\"session_render\":{n}}}").into_bytes(),
            }
        }
        "/api/dynamic" => TunnelHttpResponse {
            req_id: req.req_id,
            status: 200,
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Cache-Control".into(), "no-store".into()),
                ("X-Origin-Node".into(), origin_id.to_string()),
            ],
            body: format!("{{\"origin\":\"{origin_id}\",\"dynamic_hit\":{n},\"echo_len\":{}}}", req.body.len()).into_bytes(),
        },
        _ => TunnelHttpResponse {
            req_id: req.req_id,
            status: 200,
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Cache-Control".into(), "public, max-age=30".into()),
                ("X-Origin-Node".into(), origin_id.to_string()),
            ],
            body: format!("{{\"origin\":\"{origin_id}\",\"method\":\"{}\",\"target\":\"{}\",\"hit\":{n}}}", req.method, req.target).into_bytes(),
        },
    }
}
