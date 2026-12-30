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
