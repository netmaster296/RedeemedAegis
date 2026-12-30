//! Defensive Security Audit Proof Suite for RedeemedAegis.
//!
//! Directly verifies every Data-in-Transit and Data-at-Rest hardening control
//! documented in `docs/SECURITY_AUDIT.md`, plus the `newnet` identity-separated
//! core and reverse-compatible BBRv1 legacy TCP bridge.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aegis_dns::{build_query, verify_response_rrsig_at, DnsEngine, DnsRecord, QTYPE_A, RData};
use aegis_edge::cluster::{AegisCluster, ClusterConfig};
use aegis_edge::dashboard::DashboardServer;
use aegis_edge::http_client::http_request;
use aegis_kv::EdgeKvStore;
use aegis_tunnel::{
    GossipAuth, GossipMessage, GossipOp, IdentityDirectory, NewnetIdentity, NewnetLegacyBridge,
    TunnelCipher,
};

#[test]
fn transit_agt2_anti_replay_and_forward_secret_ratchet() {
    let k1 = [0x11u8; 32];
    let k2 = [0x22u8; 32];
    let psk = [0x33u8; 32];

    let mut sender = TunnelCipher::new(&k1, &k2, &psk, true);
    let mut receiver = TunnelCipher::new(&k2, &k1, &psk, false);

    // 1) Replay protection: same ciphertext MUST NOT decrypt twice!
    let pkt0 = sender.seal(7, 0x05, b"sensitive-origin-request");
    let (_, _, ctr0, pt0) = receiver.open(&pkt0).expect("first open succeeds");
    assert_eq!(ctr0, 0);
    assert_eq!(pt0, b"sensitive-origin-request");
    assert!(
        receiver.open(&pkt0).is_err(),
        "replayed AGT2 UDP ciphertext MUST be rejected!"
    );
    assert_eq!(receiver.replays_rejected(), 1);

    // 2) Out-of-order within 256-packet window succeeds once, rejects duplicate
    let pkt1 = sender.seal(7, 0x05, b"p1");
    let pkt2 = sender.seal(7, 0x05, b"p2");
    let pkt3 = sender.seal(7, 0x05, b"p3");
    assert_eq!(receiver.open(&pkt3).unwrap().3, b"p3");
    assert_eq!(receiver.open(&pkt1).unwrap().3, b"p1");
    assert!(receiver.open(&pkt1).is_err(), "duplicate out-of-order packet rejected");
    assert_eq!(receiver.open(&pkt2).unwrap().3, b"p2");

    // 3) True forward-secret chain ratchet: advance across 2 epochs (2005 packets)
    //    and verify an old unreceived packet from epoch 0 is permanently unrecoverable!
    let old_epoch0_pkt = sender.seal(7, 0x05, b"epoch0-secret");
    for _ in 0..2010 {
        let p = sender.seal(7, 0x05, b"advance");
        let _ = receiver.open(&p).unwrap();
    }
    assert!(sender.current_tx_epoch() >= 2);
    assert!(
        receiver.open(&old_epoch0_pkt).is_err(),
        "packet from permanently erased epoch 0 MUST be unrecoverable!"
    );
}

#[test]
fn transit_agp2_gossip_encrypts_secrets_and_blocks_tamper_and_replay() {
    let auth_tx = GossipAuth::new([0x7Au8; 32]);
    let auth_rx = GossipAuth::new([0x7Au8; 32]);

    let secret_val = b"SUPER_SECRET_ORIGIN_API_TOKEN_99887766";
    let msg = GossipMessage {
        sender_id: "control-plane".into(),
        seq: 1,
        timestamp_ms: 1_700_000_000_000,
        op: GossipOp::KvPut {
            key: "vault:prod_api_key".into(),
            value: secret_val.to_vec(),
        },
    };

    let wire = auth_tx.sign(&msg);
    assert_eq!(&wire[..4], b"AGP2");

    // Confidentiality check: plaintext key and value MUST NOT appear on the wire!
    assert!(
        !wire.windows(secret_val.len()).any(|w| w == secret_val),
        "AGP2 gossip leaked plaintext KV secret in transit!"
    );
    assert!(
        !wire.windows(18).any(|w| w == b"vault:prod_api_key"),
        "AGP2 gossip leaked plaintext KV key in transit!"
    );

    // Authenticity + decrypt check
    assert_eq!(auth_rx.verify_and_decode(&wire).unwrap(), msg);

    // Replay rejected
    assert!(auth_rx.verify_and_decode(&wire).is_err());

    // 1-bit ciphertext tamper rejected BEFORE decrypt
    let msg2 = GossipMessage { seq: 2, ..msg };
    let mut wire2 = auth_tx.sign(&msg2);
    let mid = wire2.len() / 2;
    wire2[mid] ^= 0x01;
    assert!(auth_rx.verify_and_decode(&wire2).is_err());
}

#[test]
fn transit_newnet_identity_separation_handover_and_legacy_bbrv1_bridge() {
    // 1) Certified identity separation & zero-downtime NEWNET-HAND1 rotation
    let dir = IdentityDirectory::new();
    let origin_v1 = NewnetIdentity::generate("billing-db");
    let cert_v1 = origin_v1.issue_cert(3600);

    // Tampered cert MUST fail closed
    let mut bad_cert = cert_v1.clone();
    bad_cert[20] ^= 0xFF;
    assert!(dir
        .register_certified("billing-db", origin_v1.ed_pub(), &bad_cert, None)
        .is_err());

    // Valid NEWNET-CERT1 registers permanent NodeId decoupled from mutable locator
    let rec = dir
        .register_certified(
            "billing-db",
            origin_v1.ed_pub(),
            &cert_v1,
            Some("127.0.0.1:41001".parse().unwrap()),
        )
        .unwrap();
    let original_node_id = rec.node_id.clone();

    // Migrate locator to a completely different IP/port -> cryptographic NodeId unchanged!
    assert!(dir.update_locator("billing-db", "127.0.0.1:52002".parse().unwrap()));
    let after_mig = dir.lookup_by_node_id(&original_node_id).unwrap();
    assert_eq!(after_mig.node_id, original_node_id);
    assert_eq!(after_mig.locator_migrations, 1);
    assert_eq!(
        after_mig.current_locator,
        Some("127.0.0.1:52002".parse().unwrap())
    );

    // Zero-downtime key rotation via signed NEWNET-HAND1 handover
    let origin_v2 = NewnetIdentity::generate("billing-db");
    let attacker = NewnetIdentity::generate("evil");
    let forged_handover = attacker.issue_handover(&origin_v2, 3600);
    assert!(dir.apply_handover("billing-db", &forged_handover).is_err());

    let valid_handover = origin_v1.issue_handover(&origin_v2, 3600);
    let rotated = dir.apply_handover("billing-db", &valid_handover).unwrap();
    assert_eq!(rotated.node_id, origin_v2.node_id);
    assert_eq!(rotated.x25519_pub, origin_v2.x25519_pub());

    // 2) Live Reverse-Compatibility Bridge over REAL `newnet` Wire v2 BBRv1!
    //    An unmodified legacy TCP server sits behind `ExitEngine`, addressed by
    //    cryptographic `newnet` identity rather than public destination IP.
    let echo_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_thread = thread::spawn(move || {
        if let Ok((mut s, _)) = echo_listener.accept() {
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut b = [0u8; 256];
            if let Ok(n) = s.read(&mut b) {
                let mut reply = b"LEGACY-BACKEND-OK:".to_vec();
                reply.extend_from_slice(&b[..n]);
                let _ = s.write_all(&reply);
                let _ = s.flush();
            }
        }
    });

    let gate_id = NewnetIdentity::generate("aegis-gate");
    let exit_id = NewnetIdentity::generate("aegis-exit");
    let bridge = NewnetLegacyBridge::spawn_tcp_bridge(
        "127.0.0.1:0".parse().unwrap(),
        echo_addr,
        &gate_id,
        &exit_id,
    )
    .expect("newnet BBRv1 legacy bridge connected");

    // Unmodified legacy TCP client sends plaintext TCP into `legacy_ingress_addr`;
    // RedeemedAegis tunnels it transparently across encrypted `newnet` Wire v2 BBRv1!
    let mut client = TcpStream::connect(bridge.legacy_ingress_addr).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    client.write_all(b"hello-via-newnet-core").unwrap();
    client.flush().unwrap();
    let mut resp = [0u8; 256];
    let n = client.read(&mut resp).unwrap();
    assert_eq!(&resp[..n], b"LEGACY-BACKEND-OK:hello-via-newnet-core");

    drop(client);
    bridge.stop();
    let _ = echo_thread.join();
}

#[test]
fn at_rest_akv2_encrypted_snapshots_hide_secrets_and_reject_tamper() {
    let kv = EdgeKvStore::new();
    let secret = b"UltraSecretOriginMasterPassword!2026";
    kv.put("secret:db_pass", secret.to_vec(), None);

    let master_key = [0xABu8; 32];
    let wrong_key = [0xCDu8; 32];
    let mut enc = kv.snapshot_encrypted(&master_key);
    assert_eq!(&enc[..4], b"AKV2");

    // Zero plaintext secret bytes on disk!
    assert!(
        !enc.windows(secret.len()).any(|w| w == secret),
        "AKV2 encrypted snapshot leaked plaintext secret at rest!"
    );
    assert!(!enc.windows(14).any(|w| w == b"secret:db_pass"));

    // Wrong key MUST fail AEAD authentication
    let kv_bad = EdgeKvStore::new();
    assert!(kv_bad.restore_encrypted(&wrong_key, &enc).is_err());

    // Valid key restores accurately
    let kv_ok = EdgeKvStore::new();
    assert_eq!(kv_ok.restore_encrypted(&master_key, &enc).unwrap(), 1);
    assert_eq!(kv_ok.get("secret:db_pass").unwrap().value, secret);

    // Single-bit tamper in ciphertext MUST fail AEAD authentication
    let last = enc.len() - 1;
    enc[last] ^= 0x01;
    assert!(kv_bad.restore_encrypted(&master_key, &enc).is_err());
}

#[test]
fn at_rest_and_transit_hardened_cluster_blocks_cache_leaks_ip_spoofing_and_csrf() {
    // Default hardened ClusterConfig: `trust_client_ip_headers == false`!
    let cluster = AegisCluster::start(ClusterConfig::ephemeral()).expect("hardened cluster");
    let dash = DashboardServer::spawn("127.0.0.1:0".parse().unwrap(), Arc::clone(&cluster))
        .expect("hardened dash");
    let edge = cluster.edge_addr;

    // 1) Web Cache Deception Guard: origin emits Set-Cookie WITH Cache-Control: public, max-age=120
    //    EdgeCache MUST refuse storing Set-Cookie in shared cache!
    let s1 = http_request(edge, "GET", "/api/private-session", &[("X-Force-PoP", "iad-01")], &[]).unwrap();
    let s2 = http_request(edge, "GET", "/api/private-session", &[("X-Force-PoP", "iad-01")], &[]).unwrap();
    assert_eq!(s1.status, 200);
    assert_eq!(s2.status, 200);
    assert_eq!(s1.header("x-aegis-cache"), Some("BYPASS"));
    assert_eq!(s2.header("x-aegis-cache"), Some("BYPASS"));
    assert_ne!(s1.body, s2.body, "each user MUST get a fresh uncached session response");

    // 2) Shared Cache Authorization Guard: requests with `Authorization` MUST bypass shared cache!
    let a1 = http_request(
        edge,
        "GET",
        "/api/catalog",
        &[("X-Force-PoP", "iad-01"), ("Authorization", "Bearer user-secret-jwt")],
        &[],
    )
    .unwrap();
    assert_eq!(a1.status, 200);
    assert_eq!(a1.header("x-aegis-cache"), Some("BYPASS"));

    // 3) Anti-IP-Spoofing Lock: untrusted client spoofing `X-Aegis-Client-IP: 10.0.0.1`
    //    CANNOT bypass the `/internal-admin` CIDR rule in hardened mode!
    let spoof = http_request(
        edge,
        "GET",
        "/internal-admin/keys",
        &[("X-Aegis-Client-IP", "10.0.0.1")],
        &[],
    )
    .unwrap();
    assert_eq!(
        spoof.status, 403,
        "spoofed X-Aegis-Client-IP: 10.0.0.1 MUST NOT bypass CIDR ACL!"
    );

    // 4) NOC Dashboard CSRF & Constant-Time Admin Token Enforcement:
    //    GET mutation -> 405 Method Not Allowed (blocks <img src=...> browser CSRF!)
    for csrf_path in [
        "/api/purge",
        "/api/toggle-pop?id=iad-01&healthy=false",
        "/api/waf-mode?mode=monitor",
        "/api/kv?key=canary:target&val=evil",
    ] {
        let r = http_request(dash.listen_addr, "GET", csrf_path, &[], &[]).unwrap();
        assert_eq!(r.status, 405, "GET {csrf_path} must be rejected with 405");
    }

    //    POST without token or wrong token -> 401 Unauthorized
    let r_notok = http_request(dash.listen_addr, "POST", "/api/purge", &[], &[]).unwrap();
    assert_eq!(r_notok.status, 401);
    let r_badtok = http_request(
        dash.listen_addr,
        "POST",
        "/api/purge",
        &[("X-Aegis-Admin-Token", &"00".repeat(32))],
        &[],
    )
    .unwrap();
    assert_eq!(r_badtok.status, 401);

    //    POST with valid constant-time admin token -> 200 OK
    let r_ok = http_request(
        dash.listen_addr,
        "POST",
        "/api/purge",
        &[("X-Aegis-Admin-Token", dash.admin_token())],
        &[],
    )
    .unwrap();
    assert_eq!(r_ok.status, 200);

    dash.stop();
    cluster.stop();
}

#[test]
fn transit_dnssec_rrsig_rejects_expired_and_premature_replays() {
    let eng = DnsEngine::new("aegis.local");
    eng.add_record(DnsRecord {
        name: "app.aegis.local".into(),
        ttl: 60,
        rdata: RData::A(Ipv4Addr::new(127, 0, 1, 1)),
    });
    let q = build_query(0x7777, "app.aegis.local", QTYPE_A, true);
    let resp = eng.handle_wire_query(&q, IpAddr::V4(Ipv4Addr::LOCALHOST));

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;

    // Valid right now
    assert!(verify_response_rrsig_at(&resp, &eng.verifying_key(), now).unwrap());
    // Expired 48 hours later -> REJECTED!
    assert!(!verify_response_rrsig_at(&resp, &eng.verifying_key(), now + 172_800).unwrap());
    // Premature (before inception) -> REJECTED!
    assert!(!verify_response_rrsig_at(&resp, &eng.verifying_key(), now - 3600).unwrap());
}

#[test]
fn audit_v03_blocks_waf_bypass_prefix_smuggling_unknown_hosts_open_redirects_and_hidden_file_leaks() {
    use std::collections::HashMap;
    use std::fs;

    use aegis_ddos::ShieldConfig;
    use aegis_edge::config::VhostSpec;
    use aegis_edge::origin_proxy::{resolve_confined_static_file, serve_static_dir};
    use aegis_edge::pop::EdgePop;
    use aegis_edge::tls::AcmeHttpRedirectServer;
    use aegis_tunnel::{TunnelHttpRequest, TunnelHttpResponse, TunnelKeypair, TunnelOriginHandle};

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("redeemed_aegis_audit_v03_{ts}"));
    let site_dir = dir.join("site");
    fs::create_dir_all(&site_dir).unwrap();
    fs::write(site_dir.join("index.html"), "<h1>Safe</h1>").unwrap();
    fs::write(
        site_dir.join("_headers"),
        "/index.html\n  X-Strict-Rule: enforced\n/*\n  X-Frame-Options: DENY\n",
    )
    .unwrap();
    fs::write(dir.join("secret.txt"), "SHOULD_NEVER_BE_READ").unwrap();

    // [M-05] Hidden file case-insensitivity, NTFS ADS (`::$DATA`), encoded traversal & `//` normalization
    assert_eq!(resolve_confined_static_file(&site_dir, "/_headers").unwrap_err(), 404);
    assert_eq!(resolve_confined_static_file(&site_dir, "/_HEADERS").unwrap_err(), 404);
    assert_eq!(resolve_confined_static_file(&site_dir, "/_Headers").unwrap_err(), 404);
    assert_eq!(resolve_confined_static_file(&site_dir, "/_headers::$DATA").unwrap_err(), 403);
    assert_eq!(resolve_confined_static_file(&site_dir, "/%2e%2e/secret.txt").unwrap_err(), 403);
    assert_eq!(resolve_confined_static_file(&site_dir, "/%2e%2e%2fsecret.txt").unwrap_err(), 403);
    assert_eq!(resolve_confined_static_file(&site_dir, "/index.html::$DATA").unwrap_err(), 403);

    // Double-slash path still receives `_headers` security rules!
    let r_dbl = serve_static_dir(
        &site_dir,
        TunnelHttpRequest {
            req_id: 1,
            method: "GET".into(),
            target: "//index.html".into(),
            headers: vec![],
            body: vec![],
        },
    );
    assert_eq!(r_dbl.status, 200);
    assert!(r_dbl
        .headers
        .iter()
        .any(|(k, v)| k == "X-Strict-Rule" && v == "enforced"));

    // Boot hardened EdgePop with reject_unknown_hosts=true + billing waf_bypass_paths=["/webhooks/stripe"]
    let pop_id = NewnetIdentity::generate("pop-audit");
    let orig_id = NewnetIdentity::generate("orig-audit");
    let pq_psk = [0xE1u8; 32];
    let mut allowed = HashMap::new();
    allowed.insert("orig-audit".to_string(), orig_id.x25519_pub());

    let pop = EdgePop::spawn(
        "pop-audit",
        &pop_id.node_id,
        "us-east",
        "127.0.0.1:0".parse().unwrap(),
        TunnelKeypair::from_newnet_identity(&pop_id),
        allowed,
        pq_psk,
        [0xE2u8; 32],
        Arc::new(DnsEngine::new("guerrillacite.com")),
        ShieldConfig::default(),
        false,
    )
    .unwrap();
    pop.set_worker_enabled(false);
    pop.set_reject_unknown_hosts(true);

    let mut vh_bill = VhostSpec::new("billing.guerrillacite.com");
    vh_bill.origin = Some("orig-audit".into());
    vh_bill.cache = false;
    vh_bill.waf_bypass_paths = vec!["/webhooks/stripe".into()];
    pop.add_vhost(vh_bill);

    let mut vh_redir = VhostSpec::new("guerillacite.com");
    vh_redir.redirect = Some("https://guerrillacite.com".into());
    pop.add_vhost(vh_redir);

    let orig = TunnelOriginHandle::connect(
        "orig-audit",
        pop.tunnel.local_addr,
        TunnelKeypair::from_newnet_identity(&orig_id),
        pop_id.x25519_pub(),
        pq_psk,
        |req| TunnelHttpResponse {
            req_id: req.req_id,
            status: 200,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: b"{\"ok\":true}".to_vec(),
        },
    )
    .unwrap();

    // [M-04] Unknown Host header MUST return 421 Misdirected Request with ZERO origin fetch & ZERO cache entry!
    let r_unk = http_request(
        pop.http_addr,
        "GET",
        "/",
        &[("Host", "203.0.113.10"), ("User-Agent", "Mozilla/5.0"), ("Accept", "*/*")],
        &[],
    )
    .unwrap();
    assert_eq!(r_unk.status, 421, "unknown Host must be rejected with 421");
    assert_eq!(pop.telemetry().origin_fetches, 0);
    assert_eq!(pop.telemetry().cache_entries, 0);

    // [M-01] WAF bypass MUST require exact path match, empty query, and zero traversal!
    let ssti_body = b"{\"note\":\"{{7*7}}\"}";
    // 1) Exact `/webhooks/stripe` with empty query -> allowed (HMAC verified by app)
    let r_exact = http_request(
        pop.http_addr,
        "POST",
        "/webhooks/stripe",
        &[
            ("Host", "billing.guerrillacite.com"),
            ("User-Agent", "Stripe/1.0"),
            ("Accept", "*/*"),
        ],
        ssti_body,
    )
    .unwrap();
    assert_eq!(r_exact.status, 200);

    // 2) Prefix smuggling `/webhooks/stripe_evil` -> MUST BE BLOCKED (403)!
    let r_pfx = http_request(
        pop.http_addr,
        "POST",
        "/webhooks/stripe_evil",
        &[
            ("Host", "billing.guerrillacite.com"),
            ("User-Agent", "Mozilla/5.0"),
            ("Accept", "*/*"),
        ],
        ssti_body,
    )
    .unwrap();
    assert_eq!(r_pfx.status, 403, "prefix smuggling must NOT bypass WAF");

    // 3) Traversal smuggling `/webhooks/stripe/../admin` -> MUST BE BLOCKED (403)!
    let r_trav = http_request(
        pop.http_addr,
        "POST",
        "/webhooks/stripe/../admin",
        &[
            ("Host", "billing.guerrillacite.com"),
            ("User-Agent", "Mozilla/5.0"),
            ("Accept", "*/*"),
        ],
        ssti_body,
    )
    .unwrap();
    assert_eq!(r_trav.status, 403, "path traversal must NOT bypass WAF");

    // 4) Non-empty query `/webhooks/stripe?q=1%20UNION%20SELECT%201` -> MUST BE BLOCKED (403)!
    let r_qry = http_request(
        pop.http_addr,
        "GET",
        "/webhooks/stripe?q=1%20UNION%20SELECT%201",
        &[
            ("Host", "billing.guerrillacite.com"),
            ("User-Agent", "Mozilla/5.0"),
            ("Accept", "*/*"),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(r_qry.status, 403, "query-string attack on bypass path must NOT bypass WAF");

    // [M-03] Redirect sanitization: leading `//evil.com` collapses cleanly; empty/invalid Host on :80 returns 400!
    // Clear WAF strikes accrued by 127.0.0.1 during the 3 attack probes above so DdosShield allows this probe.
    pop.ddos.clear_bans();
    let r_open = http_request(
        pop.http_addr,
        "GET",
        "//evil.com/phish",
        &[
            ("Host", "guerillacite.com"),
            ("User-Agent", "Mozilla/5.0"),
            ("Accept", "*/*"),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(r_open.status, 301);
    assert_eq!(
        r_open.header("location"),
        Some("https://guerrillacite.com/evil.com/phish")
    );

    let acme = AcmeHttpRedirectServer::spawn("127.0.0.1:0".parse().unwrap(), 443, None).unwrap();
    let r_badhost = http_request(
        acme.listen_addr,
        "GET",
        "//evil.com",
        &[("Host", "!!!")],
        &[],
    )
    .unwrap();
    assert_eq!(
        r_badhost.status, 400,
        "empty sanitized Host on :80 redirector must return 400, never open-redirect!"
    );

    acme.stop();
    orig.stop();
    pop.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn audit_v04_external_pentest_remediations_f5_f9_f10_f11_f12_f13_f14() {
    use std::collections::HashMap;
    use std::fs;

    use aegis_ddos::{solve_challenge_pow, ShieldConfig};
    use aegis_dns::base64url_encode;
    use aegis_edge::config::{PopConfig, VhostSpec};
    use aegis_edge::http_client::send_raw_http;
    use aegis_edge::pop::EdgePop;
    use aegis_edge::tls::TlsManager;
    use aegis_tunnel::{TunnelHttpResponse, TunnelKeypair, TunnelOriginHandle};
    use rustls::pki_types::{CertificateDer, ServerName};
    use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

    let pop_id = NewnetIdentity::generate("pop-v04-audit");
    let orig_id = NewnetIdentity::generate("orig-v04-audit");
    let pq_psk = [0xC1u8; 32];
    let gossip_secret = [0xC2u8; 32];
    let mut allowed = HashMap::new();
    allowed.insert("orig-v04-audit".to_string(), orig_id.x25519_pub());

    // Empty DNS engine (no custom records loaded) -> F13 DoH must NOT answer!
    let dns = Arc::new(DnsEngine::new("guerrillalawfare.legal"));
    assert!(!dns.has_loaded_zone());

    // Default PopConfig must disable DNS/5353, DoH, and debug headers
    let default_cfg = PopConfig::parse_str("").unwrap();
    assert!(default_cfg.dns_udp_bind.is_empty());
    assert!(default_cfg.dns_tcp_bind.is_empty());
    assert!(!default_cfg.enable_doh);
    assert!(!default_cfg.expose_debug_headers);
    assert_eq!(default_cfg.challenge_ttl_secs, 120);
    assert_eq!(default_cfg.challenge_pow_bits, 16);

    let mut shield_cfg = ShieldConfig::default();
    shield_cfg.challenge_pow_bits = 12; // fast deterministic PoW in CI while proving non-trivial work
    let pop = EdgePop::spawn(
        "pop-onprem-standby",
        &pop_id.node_id,
        "us-home-standby",
        "127.0.0.1:0".parse().unwrap(),
        TunnelKeypair::from_newnet_identity(&pop_id),
        allowed,
        pq_psk,
        gossip_secret,
        Arc::clone(&dns),
        shield_cfg,
        false,
    )
    .unwrap();
    pop.set_worker_enabled(false);
    pop.set_reject_unknown_hosts(true);

    let mut vh_legal = VhostSpec::new("guerrillalawfare.legal");
    vh_legal.origin = Some("orig-v04-audit".into());
    pop.add_vhost(vh_legal);

    let mut vh_bill = VhostSpec::new("billing.guerrillacite.com");
    vh_bill.origin = Some("orig-v04-audit".into());
    vh_bill.cache = false;
    pop.add_vhost(vh_bill);

    let orig = TunnelOriginHandle::connect(
        "orig-v04-audit",
        pop.tunnel.local_addr,
        TunnelKeypair::from_newnet_identity(&orig_id),
        pop_id.x25519_pub(),
        pq_psk,
        |req| {
            let path = req.target.split('?').next().unwrap_or(&req.target);
            if path == "/" || path == "/api/ok" {
                TunnelHttpResponse {
                    req_id: req.req_id,
                    status: 200,
                    headers: vec![
                        ("Content-Type".into(), "application/json".into()),
                        ("Server".into(), "uvicorn".into()),
                        ("X-Powered-By".into(), "FastAPI".into()),
                    ],
                    body: b"{\"ok\":true}".to_vec(),
                }
            } else {
                TunnelHttpResponse {
                    req_id: req.req_id,
                    status: 404,
                    headers: vec![("Content-Type".into(), "application/json".into())],
                    body: b"{\"error\":\"Not found\"}".to_vec(),
                }
            }
        },
    )
    .unwrap();

    // [F5] Public response strips ALL X-Aegis-* headers AND upstream Server/X-Powered-By!
    let r_pub = http_request(
        pop.http_addr,
        "GET",
        "/",
        &[
            ("Host", "guerrillalawfare.legal"),
            ("User-Agent", "Mozilla/5.0"),
            ("Accept", "*/*"),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(r_pub.status, 200);
    assert!(r_pub.header("x-aegis-pop").is_none());
    assert!(r_pub.header("x-aegis-nodeid").is_none());
    assert!(r_pub.header("x-aegis-cache").is_none());
    assert!(r_pub.header("server").is_none());
    assert!(r_pub.header("x-powered-by").is_none());

    // [F9] Unauthenticated `/_aegis/health` falls through to 404 (no PoP/region disclosure!)
    let r_health_unauth = http_request(
        pop.http_addr,
        "GET",
        "/_aegis/health",
        &[
            ("Host", "guerrillalawfare.legal"),
            ("User-Agent", "Mozilla/5.0"),
            ("Accept", "*/*"),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(r_health_unauth.status, 404);
    assert!(!r_health_unauth.body_text().contains("pop-onprem-standby"));
    assert!(!r_health_unauth.body_text().contains("us-home-standby"));

    // Forged or stale HMAC on `/_aegis/health` also falls through to 404
    let stale_auth = EdgePop::sign_internal_auth(&gossip_secret, 1_000_000);
    let r_health_stale = http_request(
        pop.http_addr,
        "GET",
        "/_aegis/health",
        &[
            ("Host", "guerrillalawfare.legal"),
            ("User-Agent", "Mozilla/5.0"),
            ("Accept", "*/*"),
            ("X-Aegis-Internal-Auth", &stale_auth),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(r_health_stale.status, 404);

    // Valid HMAC on `/_aegis/health` returns 200 JSON!
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let valid_auth = EdgePop::sign_internal_auth(&gossip_secret, now_secs);
    let r_health_ok = http_request(
        pop.http_addr,
        "GET",
        "/_aegis/health",
        &[
            ("Host", "guerrillalawfare.legal"),
            ("User-Agent", "Mozilla/5.0"),
            ("Accept", "*/*"),
            ("X-Aegis-Internal-Auth", &valid_auth),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(r_health_ok.status, 200);
    assert!(r_health_ok.body_text().contains("\"status\":\"ok\""));

    // [F13] Dead DoH `/dns-query` is disabled by default -> returns 404 (not 200 NXDOMAIN)
    let q = build_query(0x1111, "guerrillalawfare.legal", QTYPE_A, false);
    let r_doh_off = http_request(
        pop.http_addr,
        "GET",
        &format!("/dns-query?dns={}", base64url_encode(&q)),
        &[
            ("Host", "guerrillalawfare.legal"),
            ("User-Agent", "Mozilla/5.0"),
            ("Accept", "*/*"),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(r_doh_off.status, 404);
    // Even if `doh_enabled` is flipped on, empty zone still refuses serving dead NXDOMAIN DoH!
    pop.set_doh_enabled(true);
    let r_doh_empty = http_request(
        pop.http_addr,
        "GET",
        &format!("/dns-query?dns={}", base64url_encode(&q)),
        &[
            ("Host", "guerrillalawfare.legal"),
            ("User-Agent", "Mozilla/5.0"),
            ("Accept", "*/*"),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(r_doh_empty.status, 404);
    pop.set_doh_enabled(false);

    // [F10 + F12] WAF blocks tautology, SSTI, triple-encoding with GENERIC 403 (zero oracle!)
    for payload in [
        "/?q='%3D'1",
        "/?q=%7B%7B7*7%7D%7D",
        "/?q=${7*7}",
        "/?q=%25252e%25252e%25252fetc%25252fpasswd",
    ] {
        pop.ddos.clear_bans();
        let r_waf = http_request(
            pop.http_addr,
            "GET",
            payload,
            &[
                ("Host", "guerrillalawfare.legal"),
                ("User-Agent", "Mozilla/5.0"),
                ("Accept", "*/*"),
            ],
            &[],
        )
        .unwrap();
        assert_eq!(r_waf.status, 403, "payload {payload} MUST be blocked");
        assert_eq!(r_waf.body_text(), "{\"error\":\"forbidden\"}");
        assert!(r_waf.header("x-aegis-waf").is_none());
        assert!(r_waf.header("x-aegis-waf-rules").is_none());
    }
    // Confirm server-side security event log still captured detailed rule IDs!
    assert!(
        pop.recent_events().iter().any(|e| e.kind == "WAF_BLOCK" && e.detail.contains("rules=[")),
        "server-side WAF_BLOCK event must record full rule details"
    );

    // [F11] Challenge page NEVER hands out pre-solved cookie and requires PoW + host/path binding
    pop.ddos.clear_bans();
    let r_ch = http_request(
        pop.http_addr,
        "GET",
        "/api/ok",
        &[
            ("Host", "billing.guerrillacite.com"),
            ("User-Agent", "sqlmap/1.8"),
            ("Accept", "*/*"),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(r_ch.status, 403);
    assert!(r_ch.header("x-aegis-challenge").is_none());
    let ch_html = r_ch.body_text();
    assert!(!ch_html.contains("Retry with header:"));
    assert!(!ch_html.contains("Wegman-Carter"));
    // Extract the unsolved challenge seed `var c="..."` from the JS PoW page
    let marker = "var c=\"";
    let start_i = ch_html.find(marker).expect("challenge seed in JS") + marker.len();
    let end_i = ch_html[start_i..].find('"').expect("end quote") + start_i;
    let seed = &ch_html[start_i..end_i];

    // Unsolved replay fails (403)
    let r_replay_raw = http_request(
        pop.http_addr,
        "GET",
        "/api/ok",
        &[
            ("Host", "billing.guerrillacite.com"),
            ("User-Agent", "sqlmap/1.8"),
            ("Accept", "*/*"),
            ("Cookie", &format!("__aegis_chk={seed}")),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(r_replay_raw.status, 403);

    // Solved PoW passes on matching host+path-class, fails on DIFFERENT host!
    let solved = solve_challenge_pow(seed, 12);
    let r_pow_ok = http_request(
        pop.http_addr,
        "GET",
        "/api/ok",
        &[
            ("Host", "billing.guerrillacite.com"),
            ("User-Agent", "sqlmap/1.8"),
            ("Accept", "*/*"),
            ("Cookie", &format!("__aegis_chk={solved}")),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(r_pow_ok.status, 200);

    let r_pow_other_host = http_request(
        pop.http_addr,
        "GET",
        "/api/ok",
        &[
            ("Host", "guerrillalawfare.legal"),
            ("User-Agent", "sqlmap/1.8"),
            ("Accept", "*/*"),
            ("Cookie", &format!("__aegis_chk={solved}")),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(r_pow_other_host.status, 403, "cross-host PoW replay MUST fail");

    // [F14] TRACE rejected with 405; smuggling returns generic 400; cross-vhost TLS SNI mismatch returns 421!
    pop.ddos.clear_bans();
    let r_trace = http_request(
        pop.http_addr,
        "TRACE",
        "/",
        &[
            ("Host", "guerrillalawfare.legal"),
            ("User-Agent", "Mozilla/5.0"),
            ("Accept", "*/*"),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(r_trace.status, 405);

    let r_smug = send_raw_http(
        pop.http_addr,
        b"POST / HTTP/1.1\r\nHost: guerrillalawfare.legal\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        Duration::from_secs(2),
    )
    .unwrap();
    assert_eq!(r_smug.status, 400);
    assert_eq!(r_smug.body_text(), "{\"error\":\"bad_request\"}");

    // Cross-vhost TLS SNI fronting: SNI=guerrillalawfare.legal + Host=billing.guerrillacite.com -> 421!
    let (tls_mgr, cert_pem, _) = TlsManager::generate_self_signed(&[
        "guerrillalawfare.legal".into(),
        "billing.guerrillacite.com".into(),
    ])
    .unwrap();
    let https_addr = pop
        .attach_tls_listener("127.0.0.1:0".parse().unwrap(), Arc::new(tls_mgr))
        .unwrap();
    let mut roots = RootCertStore::empty();
    let mut rdr = std::io::BufReader::new(cert_pem.as_bytes());
    for cert in rustls_pemfile::certs(&mut rdr) {
        let c: CertificateDer<'static> = cert.unwrap();
        roots.add(c).unwrap();
    }
    #[allow(deprecated)]
    let client_cfg = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let tcp = TcpStream::connect(https_addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let conn = ClientConnection::new(
        client_cfg,
        ServerName::try_from("guerrillalawfare.legal").unwrap(),
    )
    .unwrap();
    let mut tls_stream = StreamOwned::new(conn, tcp);
    tls_stream
        .write_all(b"GET / HTTP/1.1\r\nHost: billing.guerrillacite.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n")
        .unwrap();
    tls_stream.flush().unwrap();
    let mut resp_buf = Vec::new();
    let _ = tls_stream.read_to_end(&mut resp_buf);
    let resp_str = String::from_utf8_lossy(&resp_buf);
    assert!(
        resp_str.starts_with("HTTP/1.1 421 Misdirected Request"),
        "cross-vhost TLS SNI/Host fronting MUST return 421, got: {resp_str}"
    );

    // [F6] Custom static `404.html` served with HTTP 404 + `_headers`
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp_static = std::env::temp_dir().join(format!("aegis_v04_404_{ts}"));
    fs::create_dir_all(&tmp_static).unwrap();
    fs::write(tmp_static.join("404.html"), "<h1>Custom 404</h1>").unwrap();
    fs::write(tmp_static.join("_headers"), "/*\n  X-Frame-Options: DENY\n").unwrap();
    let r404 = aegis_edge::origin_proxy::serve_static_dir(
        &tmp_static,
        aegis_tunnel::TunnelHttpRequest {
            req_id: 99,
            method: "GET".into(),
            target: "/does-not-exist".into(),
            headers: vec![],
            body: vec![],
        },
    );
    assert_eq!(r404.status, 404);
    assert_eq!(r404.body, b"<h1>Custom 404</h1>");
    assert!(r404.headers.iter().any(|(k, v)| k == "X-Frame-Options" && v == "DENY"));
    let _ = fs::remove_dir_all(&tmp_static);

    orig.stop();
    pop.shutdown();
}
