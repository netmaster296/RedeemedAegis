//! `newnet` Central Core Integration for RedeemedAegis.
//!
//! Brings three foundational properties from `netmaster296/newnet` directly into
//! RedeemedAegis:
//! 1. **Cryptographic Identity Separated from Network Destination (`NewnetIdentity`,
//!    `IdentityDirectory`)**:
//!    - Every Edge PoP and Hidden Origin owns a permanent `newnet::identity::Identity`
//!      (`Ed25519` long-term identity key + `X25519` static transport key bound by a
//!      signed `NEWNET-CERT1` certificate).
//!    - Services are addressed by their immutable 128-bit cryptographic **`NodeId`**
//!      (`SHA-256(ed25519_pub)[0..16]`), completely decoupled from mutable IP/port
//!      locators (`SocketAddr`).
//!    - Supports zero-downtime key rotation via signed `NEWNET-HAND1` handovers
//!      (`newnet::identity::{make_handover, verify_handover}`).
//! 2. **Optimal Congestion-Controlled Wire v2 `NEW1` Core (`TransportProfile::high_speed_a7()`)**:
//!    - Real `newnet::udp::UdpEndpoint` with Cardwell BBRv1 congestion control,
//!      RFC 9002 loss recovery, batched ACKs, DH DoS budgeting, stateless `0.27`-amp
//!      cookies, and anti-replay protection.
//! 3. **Reverse-Compatibility Legacy Bridge (`NewnetLegacyBridge`)**:
//!    - Wraps `newnet::gate::{GateEngine, ExitEngine}` so ANY unmodified legacy
//!      TCP client/backend (HTTP, Postgres, Redis, SSH, custom TCP) transparently
//!      traverses the identity-separated, encrypted `newnet` BBRv1 core without
//!      exposing destination IPs or modifying existing software!

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::VerifyingKey;
use newnet::crypto::PeerRecord;
use newnet::gate::{ExitConfig, ExitEngine, GateConfig, GateEngine};
use newnet::identity::{
    make_handover, verify_cert, verify_handover, Identity, IdentityError,
};
use newnet::node::Node;
use newnet::policy::GatePolicy;
use newnet::session::TransportProfile;
use newnet::udp::UdpEndpoint;
use rand::RngCore;
use sha2::{Digest, Sha256};

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Cryptographic identity backed by `newnet::identity::Identity` (`Ed25519` + `X25519`).
/// Completely decoupled from any IP address or transport port!
#[derive(Clone)]
pub struct NewnetIdentity {
    pub service_name: String,
    pub inner: Identity,
    pub node_id: String,
}

impl NewnetIdentity {
    pub fn generate(service_name: impl Into<String>) -> Self {
        let mut secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut secret);
        let id = Self::from_secret(service_name, secret);
        aegis_asm::secure_zero(&mut secret);
        id
    }

    pub fn from_secret(service_name: impl Into<String>, mut secret: [u8; 32]) -> Self {
        let inner = Identity::from_secret(secret);
        aegis_asm::secure_zero(&mut secret);
        let node_id = compute_node_id(&inner.ed_pub());
        Self {
            service_name: service_name.into(),
            inner,
            node_id,
        }
    }

    pub fn ed_pub(&self) -> VerifyingKey {
        self.inner.ed_pub()
    }

    pub fn x25519_pub(&self) -> [u8; 32] {
        *self.inner.x_pub.as_bytes()
    }

    pub fn x25519_priv(&self) -> [u8; 32] {
        self.inner.x_static.to_bytes()
    }

    /// Issue a signed `NEWNET-CERT1` binding this node's Ed25519 identity to its
    /// X25519 static transport key with an explicit expiry timestamp.
    pub fn issue_cert(&self, ttl_secs: u64) -> Vec<u8> {
        self.inner.make_cert(now_unix_secs().saturating_add(ttl_secs))
    }

    /// Issue a signed `NEWNET-HAND1` cryptographic handover transferring trust
    /// from this identity to a freshly generated successor identity!
    pub fn issue_handover(&self, successor: &NewnetIdentity, ttl_secs: u64) -> Vec<u8> {
        make_handover(
            &self.inner,
            &successor.inner,
            now_unix_secs().saturating_add(ttl_secs),
        )
    }
}

/// Permanent 128-bit cryptographic NodeId = `hex(SHA-256(ed25519_pub)[0..16])`.
pub fn compute_node_id(ed_pub: &VerifyingKey) -> String {
    let digest = Sha256::digest(ed_pub.as_bytes());
    format!("nn1-{}", hex::encode(&digest[..16]))
}

#[derive(Clone, Debug)]
pub struct IdentityRecord {
    pub service_name: String,
    pub node_id: String,
    pub ed_pub: VerifyingKey,
    pub x25519_pub: [u8; 32],
    pub cert_expiry: u64,
    /// Mutable transport locator (can change freely on migration/roaming without
    /// altering `node_id` or breaking cryptographic trust!).
    pub current_locator: Option<SocketAddr>,
    pub locator_migrations: u64,
}

/// Cryptographic Identity-Destination Separation Directory.
/// Decouples *who* a service is (`NodeId` + pinned Ed25519 key + verified `NEWNET-CERT1`)
/// from *where* it currently resides (`current_locator: Option<SocketAddr>`).
pub struct IdentityDirectory {
    by_service: RwLock<HashMap<String, IdentityRecord>>,
    by_node_id: RwLock<HashMap<String, String>>,
}

impl Default for IdentityDirectory {
    fn default() -> Self {
        Self::new()
    }
}

impl IdentityDirectory {
    pub fn new() -> Self {
        Self {
            by_service: RwLock::new(HashMap::new()),
            by_node_id: RwLock::new(HashMap::new()),
        }
    }

    /// Register a service only after strictly verifying its `NEWNET-CERT1` signature
    /// and expiry against its Ed25519 public key!
    pub fn register_certified(
        &self,
        service_name: impl Into<String>,
        ed_pub: VerifyingKey,
        cert: &[u8],
        locator: Option<SocketAddr>,
    ) -> Result<IdentityRecord, IdentityError> {
        let info = verify_cert(&ed_pub, cert, now_unix_secs())?;
        let service_name = service_name.into();
        let node_id = compute_node_id(&ed_pub);
        let rec = IdentityRecord {
            service_name: service_name.clone(),
            node_id: node_id.clone(),
            ed_pub,
            x25519_pub: info.x25519,
            cert_expiry: info.expiry,
            current_locator: locator,
            locator_migrations: 0,
        };
        self.by_service
            .write()
            .unwrap()
            .insert(service_name.clone(), rec.clone());
        self.by_node_id.write().unwrap().insert(node_id, service_name);
        Ok(rec)
    }

    /// Update a service's mutable transport locator (IP/port) while keeping its
    /// cryptographic `NodeId` and pinned key completely unchanged.
    pub fn update_locator(&self, service_name: &str, new_locator: SocketAddr) -> bool {
        let mut map = self.by_service.write().unwrap();
        if let Some(rec) = map.get_mut(service_name) {
            if rec.current_locator != Some(new_locator) {
                rec.current_locator = Some(new_locator);
                rec.locator_migrations += 1;
            }
            return true;
        }
        false
    }

    /// Rotate a service's pinned cryptographic identity using a `NEWNET-HAND1`
    /// signed handover from the previously pinned Ed25519 key!
    pub fn apply_handover(
        &self,
        service_name: &str,
        handover: &[u8],
    ) -> Result<IdentityRecord, IdentityError> {
        let mut map = self.by_service.write().unwrap();
        let old = map
            .get_mut(service_name)
            .ok_or(IdentityError::PinMismatch)?;
        let info = verify_handover(&old.ed_pub, handover, now_unix_secs())?;
        let new_ed = VerifyingKey::from_bytes(&info.new_ed)
            .map_err(|_| IdentityError::HandoverBadSignature)?;
        let new_node_id = compute_node_id(&new_ed);
        old.ed_pub = new_ed;
        old.x25519_pub = info.new_x25519;
        old.node_id = new_node_id.clone();
        old.cert_expiry = info.expiry;
        let updated = old.clone();
        self.by_node_id
            .write()
            .unwrap()
            .insert(new_node_id, service_name.to_string());
        Ok(updated)
    }

    pub fn lookup_by_service(&self, service_name: &str) -> Option<IdentityRecord> {
        self.by_service.read().unwrap().get(service_name).cloned()
    }

    pub fn lookup_by_node_id(&self, node_id: &str) -> Option<IdentityRecord> {
        let svc = self.by_node_id.read().unwrap().get(node_id)?.clone();
        self.lookup_by_service(&svc)
    }

    pub fn all_records(&self) -> Vec<IdentityRecord> {
        let mut v: Vec<_> = self.by_service.read().unwrap().values().cloned().collect();
        v.sort_by(|a, b| a.service_name.cmp(&b.service_name));
        v
    }
}

/// Reverse-Compatibility Legacy TCP Bridge powered by real **`newnet` Wire v2
/// (`NEW1` + BBRv1 `TransportProfile::high_speed_a7()` + `GateEngine` <-> `ExitEngine`)**.
///
/// Unmodified legacy TCP clients connect to `legacy_ingress_addr`, which tunnels
/// their stream over an authenticated, identity-addressed `newnet` BBRv1 UDP
/// session to `hidden_backend_addr` — separating cryptographic service identity
/// from backend destination IP while maintaining 100% legacy compatibility!
pub struct NewnetLegacyBridge {
    pub legacy_ingress_addr: SocketAddr,
    pub gate_udp_addr: SocketAddr,
    pub exit_udp_addr: SocketAddr,
    pub gate_node_id: String,
    pub exit_node_id: String,
    shutdown: Arc<AtomicBool>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl NewnetLegacyBridge {
    pub fn spawn_tcp_bridge(
        ingress_bind: SocketAddr,
        hidden_backend: SocketAddr,
        gate_ident: &NewnetIdentity,
        exit_ident: &NewnetIdentity,
    ) -> Result<Self, String> {
        let mut gate_node = Node::from_identity("aegis-gate", gate_ident.inner.clone());
        let mut exit_node = Node::from_identity("aegis-exit", exit_ident.inner.clone());

        let exit_cert = exit_ident.issue_cert(86_400);
        let gate_cert = gate_ident.issue_cert(86_400);
        // Verify mutual NEWNET-CERT1 certificates before pinning peers!
        let exit_info = verify_cert(&exit_ident.ed_pub(), &exit_cert, now_unix_secs())
            .map_err(|e| format!("exit cert invalid: {e:?}"))?;
        let gate_info = verify_cert(&gate_ident.ed_pub(), &gate_cert, now_unix_secs())
            .map_err(|e| format!("gate cert invalid: {e:?}"))?;

        // Bind mutual cryptographic peer identities (independent of IP/port!)
        gate_node.records.insert(
            "aegis-exit".into(),
            PeerRecord {
                name: "aegis-exit".into(),
                ed: Some(exit_ident.ed_pub()),
                x: exit_ident.inner.x_pub,
                expiry: exit_info.expiry,
            },
        );
        exit_node.records.insert(
            "aegis-gate".into(),
            PeerRecord {
                name: "aegis-gate".into(),
                ed: Some(gate_ident.ed_pub()),
                x: gate_ident.inner.x_pub,
                expiry: gate_info.expiry,
            },
        );

        // Bind real newnet Wire v2 BBRv1 UDP endpoints
        let exit_ep = UdpEndpoint::bind_with_profile(
            exit_node,
            "127.0.0.1:0",
            64,
            TransportProfile::high_speed_a7(),
        )
        .map_err(|e| format!("newnet exit bind: {e}"))?;
        let exit_udp_addr = exit_ep.local_addr();

        let gate_ep = UdpEndpoint::bind_with_profile(
            gate_node,
            "127.0.0.1:0",
            64,
            TransportProfile::high_speed_a7(),
        )
        .map_err(|e| format!("newnet gate bind: {e}"))?;
        let gate_udp_addr = gate_ep.local_addr();

        let mut exit_engine = ExitEngine::new(
            exit_ep,
            ExitConfig {
                allow_private_dest: false,
                // Explicitly allow ONLY the registered hidden backend target (split-horizon locked!)
                allowed_dests: vec![hidden_backend],
            },
        );

        let mut gate_engine = GateEngine::new(
            gate_ep,
            GateConfig {
                peer_name: "aegis-exit".into(),
                exit_addr: exit_udp_addr,
                tcp_forward: Some((ingress_bind, hidden_backend)),
                udp_forward: None,
                dns_listen: None,
                policy: GatePolicy::default(),
                allow_private_dest: true,
            },
        )
        .map_err(|e| format!("newnet gate init: {e}"))?;

        let legacy_ingress_addr = gate_engine
            .tcp_local_addr()
            .ok_or_else(|| "missing gate tcp addr".to_string())?;

        // Complete the initial newnet Noise_IK + stateless cookie handshake before returning
        let mut connected = false;
        for _ in 0..400 {
            let _ = gate_engine.poll_once();
            let _ = exit_engine.poll_once();
            if gate_engine.is_connected() {
                connected = true;
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        if !connected {
            return Err("newnet BBRv1 legacy bridge handshake timed out".into());
        }

        let shutdown = Arc::new(AtomicBool::new(false));
        let sd1 = Arc::clone(&shutdown);
        let t_gate = thread::spawn(move || {
            while !sd1.load(Ordering::Relaxed) {
                let _ = gate_engine.poll_once();
                thread::sleep(Duration::from_millis(1));
            }
        });
        let sd2 = Arc::clone(&shutdown);
        let t_exit = thread::spawn(move || {
            while !sd2.load(Ordering::Relaxed) {
                let _ = exit_engine.poll_once();
                thread::sleep(Duration::from_millis(1));
            }
        });

        Ok(Self {
            legacy_ingress_addr,
            gate_udp_addr,
            exit_udp_addr,
            gate_node_id: gate_ident.node_id.clone(),
            exit_node_id: exit_ident.node_id.clone(),
            shutdown,
            threads: vec![t_gate, t_exit],
        })
    }

    pub fn stop(self) {
        self.shutdown.store(true, Ordering::Relaxed);
        for t in self.threads {
            let _ = t.join();
        }
    }
}
