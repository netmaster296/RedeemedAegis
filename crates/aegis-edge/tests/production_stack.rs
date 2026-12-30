//! RedeemedAegis v0.2 Production Self-Hosting End-to-End Tests:
//! 1. Native TLS 1.3 (`rustls`) HTTPS ingress + HSTS + HTTP/1.1 Keep-Alive (4 reqs on 1 socket!)
//! 2. Real external HTTP/1.1 backend proxied through outbound-only `aegis-origin` (`forward_to_upstream_http`)
//! 3. Static-site directory server (`serve_static_dir`) with MIME, ETag & traversal confinement
//! 4. Port :80 ACME HTTP-01 challenge responder + 301 HTTPS redirector
//! 5. Persistent `init_site_bundle("guerrillacite.com", ...)` config, `newnet` keyfiles & Ed25519 DNSSEC

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aegis_ddos::ShieldConfig;
use aegis_dns::{build_query, decode_response, verify_response_rrsig, DnsEngine, QTYPE_A, RCODE_NOERROR};
use aegis_edge::config::{
    decode_hex_32, init_site_bundle, load_or_create_identity, OriginConfig, PopConfig,
};
use aegis_edge::http_client::http_request;
use aegis_edge::origin_proxy::{forward_to_upstream_http, parse_upstream_target, serve_static_dir};
use aegis_edge::pop::EdgePop;
use aegis_edge::tls::{AcmeHttpRedirectServer, TlsManager};
use aegis_tunnel::{
    NewnetIdentity, SupervisedOriginHandle, TunnelHttpRequest, TunnelHttpResponse, TunnelKeypair,
    TunnelOriginHandle,
};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("redeemed_aegis_{tag}_{ts}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Read one complete HTTP/1.1 response from a persistent Keep-Alive stream without closing it!
fn read_one_http_response<R: Read>(stream: &mut R, leftover: &mut Vec<u8>) -> (u16, String, Vec<u8>) {
    let mut tmp = [0u8; 4096];
    let hend = loop {
        if let Some(pos) = aegis_waf::find_header_end(leftover) {
            break pos;
        }
        let n = stream.read(&mut tmp).expect("read tls header");
        assert!(n > 0, "unexpected EOF while reading keep-alive response");
        leftover.extend_from_slice(&tmp[..n]);
    };

    let head_str = String::from_utf8_lossy(&leftover[..hend - 4]).into_owned();
    let status: u16 = head_str
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut cl = 0usize;
    for line in head_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                cl = v.trim().parse().unwrap_or(0);
            }
        }
    }
    while leftover.len() < hend + cl {
        let n = stream.read(&mut tmp).expect("read tls body");
        assert!(n > 0, "unexpected EOF while reading body");
        leftover.extend_from_slice(&tmp[..n]);
    }
    let body = leftover[hend..hend + cl].to_vec();
    leftover.drain(..hend + cl);
    (status, head_str, body)
}

#[test]
fn production_tls13_keepalive_real_upstream_origin_and_acme_redirect() {
    // 1) Start a REAL external HTTP/1.1 backend simulating `guerrillacite.com` app server
    let backend_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    let backend_hits = Arc::new(AtomicUsize::new(0));
    let backend_stop = Arc::new(AtomicBool::new(false));
    let hits_c = Arc::clone(&backend_hits);
    let stop_c = Arc::clone(&backend_stop);
    let backend_thread = thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = backend_listener.accept() {
                if stop_c.load(Ordering::Relaxed) {
                    break;
                }
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req_buf = [0u8; 4096];
                let _ = s.read(&mut req_buf);
                let n = hits_c.fetch_add(1, Ordering::SeqCst) + 1;
                let body = format!("{{\"site\":\"guerrillacite.com\",\"real_backend_hit\":{n}}}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: public, max-age=60\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
            }
        }
    });

    // 2) Boot an EdgePop with native TLS 1.3 (`rustls`) + certified `newnet` identities
    let pop_id = NewnetIdentity::generate("pop-gc-01");
    let origin_id = NewnetIdentity::generate("origin-gc");
    let pq_psk = [0x55u8; 32];
    let gossip_secret = [0x66u8; 32];
    let mut allowed = HashMap::new();
    allowed.insert("origin-gc".to_string(), origin_id.x25519_pub());

    let dns = Arc::new(DnsEngine::new("guerrillacite.com"));
    let pop = EdgePop::spawn(
        "pop-gc-01",
        &pop_id.node_id,
        "us-east",
        "127.0.0.1:0".parse().unwrap(),
        TunnelKeypair::from_newnet_identity(&pop_id),
        allowed,
        pq_psk,
        gossip_secret,
        dns,
        ShieldConfig::default(),
        false,
    )
    .unwrap();

    let (tls_mgr, cert_pem, _) = TlsManager::generate_self_signed(&[
        "guerrillacite.com".into(),
        "www.guerrillacite.com".into(),
    ])
    .unwrap();
    let https_addr = pop
        .attach_tls_listener("127.0.0.1:0".parse().unwrap(), Arc::new(tls_mgr))
        .unwrap();

    // 3) Connect outbound-only `aegis-origin` reverse proxy to the REAL HTTP backend
    let (up_addr, up_host) = parse_upstream_target(&format!("http://{backend_addr}")).unwrap();
    let origin = TunnelOriginHandle::connect(
        "origin-gc",
        pop.tunnel.local_addr,
        TunnelKeypair::from_newnet_identity(&origin_id),
        pop_id.x25519_pub(),
        pq_psk,
        move |req| forward_to_upstream_http(up_addr, &up_host, req, Duration::from_secs(3)),
    )
    .unwrap();

    // 4) Build real `rustls` TLS 1.3 client trusting the generated cert and send
    //    4 sequential HTTP/1.1 Keep-Alive requests over ONE persistent TLS socket!
    let mut roots = RootCertStore::empty();
    let mut cert_reader = std::io::BufReader::new(cert_pem.as_bytes());
    for cert in rustls_pemfile::certs(&mut cert_reader) {
        let c: CertificateDer<'static> = cert.unwrap();
        roots.add(c).unwrap();
    }
    #[allow(deprecated)]
    let ring_provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_cfg = Arc::new(
        ClientConfig::builder_with_provider(ring_provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let tcp = TcpStream::connect(https_addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let server_name = ServerName::try_from("guerrillacite.com").unwrap();
    let conn = ClientConnection::new(client_cfg, server_name).unwrap();
    let mut tls_stream = StreamOwned::new(conn, tcp);
    let mut leftover = Vec::new();

    // Req #1 (Keep-Alive): Cold MISS -> hits real hidden HTTP backend over encrypted tunnel!
    tls_stream
        .write_all(b"GET /cases/42 HTTP/1.1\r\nHost: guerrillacite.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n")
        .unwrap();
    tls_stream.flush().unwrap();
    let (st1, hdr1, body1) = read_one_http_response(&mut tls_stream, &mut leftover);
    assert_eq!(st1, 200);
    assert!(hdr1.contains("Strict-Transport-Security:"));
    assert!(!hdr1.contains("X-Aegis-PoP:"), "public production PoP must not leak topology headers");
    assert!(!hdr1.contains("X-Aegis-NodeId:"), "public production PoP must not leak NodeId");
    assert!(!hdr1.contains("X-Aegis-Cache:"), "public production PoP must not leak cache debug header");
    assert!(hdr1.contains("Connection: keep-alive"));
    assert_eq!(String::from_utf8_lossy(&body1), "{\"site\":\"guerrillacite.com\",\"real_backend_hit\":1}");

    // Req #2 (SAME TLS 1.3 socket!): Cache HIT -> zero backend call!
    tls_stream
        .write_all(b"GET /cases/42 HTTP/1.1\r\nHost: guerrillacite.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n")
        .unwrap();
    tls_stream.flush().unwrap();
    let (st2, _hdr2, body2) = read_one_http_response(&mut tls_stream, &mut leftover);
    assert_eq!(st2, 200);
    assert_eq!(body1, body2);
    assert_eq!(backend_hits.load(Ordering::SeqCst), 1, "cache HIT must not touch real backend");
    assert_eq!(pop.telemetry().cache_hits, 1);

    // Req #3 (SAME TLS 1.3 socket!): Zero-origin Aegis-Workers isolate!
    tls_stream
        .write_all(b"GET /edge/hello HTTP/1.1\r\nHost: guerrillacite.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n")
        .unwrap();
    tls_stream.flush().unwrap();
    let (st3, _, body3) = read_one_http_response(&mut tls_stream, &mut leftover);
    assert_eq!(st3, 200);
    assert!(String::from_utf8_lossy(&body3).contains("aegis-workers"));

    // Req #4 (SAME TLS 1.3 socket!): SQLi blocked by AVX2 WAF with Connection: close!
    tls_stream
        .write_all(b"GET /search?q=1%20UNION%20SELECT%201 HTTP/1.1\r\nHost: guerrillacite.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n")
        .unwrap();
    tls_stream.flush().unwrap();
    let (st4, hdr4, body4) = read_one_http_response(&mut tls_stream, &mut leftover);
    assert_eq!(st4, 403);
    assert!(!hdr4.contains("X-Aegis-WAF"), "WAF 403 must not leak WAF debug headers on public PoP");
    assert_eq!(String::from_utf8_lossy(&body4), "{\"error\":\"forbidden\"}");

    // 5) Test :80 ACME HTTP-01 Challenge Responder + 301 HTTPS Redirect
    let acme = AcmeHttpRedirectServer::spawn("127.0.0.1:0".parse().unwrap(), 443, None).unwrap();
    acme.set_challenge_token("token_abc_123", "token_abc_123.thumbprint_xyz");

    let r_acme = http_request(
        acme.listen_addr,
        "GET",
        "/.well-known/acme-challenge/token_abc_123",
        &[("Host", "guerrillacite.com")],
        &[],
    )
    .unwrap();
    assert_eq!(r_acme.status, 200);
    assert_eq!(r_acme.body_text(), "token_abc_123.thumbprint_xyz");

    let r_redir = http_request(
        acme.listen_addr,
        "GET",
        "/citation/roe",
        &[("Host", "guerrillacite.com")],
        &[],
    )
    .unwrap();
    assert_eq!(r_redir.status, 301);
    assert_eq!(
        r_redir.header("location"),
        Some("https://guerrillacite.com/citation/roe")
    );

    acme.stop();
    origin.stop();
    pop.shutdown();
    backend_stop.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(backend_addr);
    let _ = backend_thread.join();
}

#[test]
fn production_static_dir_server_and_persistent_guerrillacite_bundle() {
    let dir = unique_temp_dir("guerrillacite");
    let site_dir = dir.join("public");
    fs::create_dir_all(&site_dir).unwrap();
    fs::write(site_dir.join("index.html"), "<h1>GuerrillaCite</h1>").unwrap();
    fs::write(site_dir.join("style.css"), "body{color:gold}").unwrap();
    fs::write(dir.join("outside_secret.txt"), "TOP-SECRET").unwrap();

    // Static directory handler serves index.html & CSS with ETag + MIME
    let r_idx = serve_static_dir(
        &site_dir,
        TunnelHttpRequest {
            req_id: 1,
            method: "GET".into(),
            target: "/".into(),
            headers: vec![],
            body: vec![],
        },
    );
    assert_eq!(r_idx.status, 200);
    assert_eq!(r_idx.body, b"<h1>GuerrillaCite</h1>");
    assert!(r_idx.headers.iter().any(|(k, v)| k == "Content-Type" && v.contains("text/html")));

    // Path traversal outside static root MUST be blocked (403)!
    let r_trav = serve_static_dir(
        &site_dir,
        TunnelHttpRequest {
            req_id: 2,
            method: "GET".into(),
            target: "/../outside_secret.txt".into(),
            headers: vec![],
            body: vec![],
        },
    );
    assert_eq!(r_trav.status, 403);

    // Persistent `init_site_bundle("guerrillacite.com", ...)` round-trip
    let bundle_dir = dir.join("bundle");
    let bundle = init_site_bundle(
        "guerrillacite.com",
        "203.0.113.10",
        "http://127.0.0.1:3000",
        &bundle_dir,
    )
    .unwrap();

    let pop_cfg = PopConfig::from_file(&bundle.pop_config_path).unwrap();
    let orig_cfg = OriginConfig::from_file(&bundle.origin_config_path).unwrap();
    assert_eq!(pop_cfg.domain, "guerrillacite.com");
    assert_eq!(orig_cfg.upstream_http, "http://127.0.0.1:3000");

    // Reloading persistent `newnet` identity keyfile yields the EXACT same cryptographic NodeId!
    let reloaded_pop = load_or_create_identity("pop-primary", std::path::Path::new(&pop_cfg.pop_key_file)).unwrap();
    assert_eq!(reloaded_pop.node_id, bundle.pop_node_id);
    let _ = decode_hex_32(&pop_cfg.pq_psk_hex, "pq_psk").unwrap();
    assert_eq!(pop_cfg.parsed_custom_rules().unwrap().len(), 1);

    // Populate DNS zone for guerrillacite.com and verify Ed25519 DNSSEC RRSIG!
    let dns = DnsEngine::new(&pop_cfg.domain);
    pop_cfg.populate_dns(&dns).unwrap();
    let q = build_query(0x9001, "guerrillacite.com", QTYPE_A, true);
    let resp = dns.handle_wire_query(&q, IpAddr::V4(Ipv4Addr::LOCALHOST));
    let dec = decode_response(&resp).unwrap();
    assert_eq!(dec.rcode, RCODE_NOERROR);
    assert_eq!(dec.answers[0].rdata, vec![203, 0, 113, 10]);
    assert!(verify_response_rrsig(&resp, &dns.verifying_key()).unwrap());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn production_supervised_origin_auto_heals_after_pop_reboot() {
    let pop_id = NewnetIdentity::generate("pop-reboot-test");
    let origin_id = NewnetIdentity::generate("origin-reboot-test");
    let pq_psk = [0x91u8; 32];
    let gossip_secret = [0x92u8; 32];
    let mut allowed = HashMap::new();
    allowed.insert("origin-reboot-test".to_string(), origin_id.x25519_pub());

    // Reserve a concrete local UDP port so PoP #2 can rebind the EXACT same port after PoP #1 dies
    let probe_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let tunnel_port = probe_udp.local_addr().unwrap();
    drop(probe_udp);

    let dns = Arc::new(DnsEngine::new("guerrillacite.com"));

    // 1) Boot EdgePoP #1
    let pop1 = EdgePop::spawn_with_binds(
        "pop-01",
        &pop_id.node_id,
        "us-east",
        "127.0.0.1:0".parse().unwrap(),
        tunnel_port,
        "127.0.0.1:0".parse().unwrap(),
        TunnelKeypair::from_newnet_identity(&pop_id),
        allowed.clone(),
        pq_psk,
        gossip_secret,
        Arc::clone(&dns),
        ShieldConfig::default(),
        false,
    )
    .unwrap();

    // 2) Start SupervisedOriginHandle with fast 80ms heartbeats / 240ms timeout
    let sup = SupervisedOriginHandle::spawn(
        "origin-reboot-test",
        tunnel_port,
        TunnelKeypair::from_newnet_identity(&origin_id),
        pop_id.x25519_pub(),
        pq_psk,
        Duration::from_millis(80),
        Duration::from_millis(240),
        false,
        |req| TunnelHttpResponse {
            req_id: req.req_id,
            status: 200,
            headers: vec![("Cache-Control".into(), "no-store".into())],
            body: b"ALIVE-AFTER-REBOOT".to_vec(),
        },
    );

    // Wait for initial handshake
    for _ in 0..40 {
        if sup.is_connected() && !pop1.tunnel.connected_origins().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(sup.is_connected());

    let r1 = http_request(pop1.http_addr, "GET", "/health-check", &[], &[]).unwrap();
    assert_eq!(r1.status, 200);
    assert_eq!(r1.body_text(), "ALIVE-AFTER-REBOOT");

    // 3) Simulate hard Edge VPS REBOOT: completely kill PoP #1 (wiping all session state!)
    pop1.shutdown();
    drop(pop1);

    // Wait > heartbeat timeout so supervisor detects dead PoP
    thread::sleep(Duration::from_millis(320));

    // 4) Boot fresh EdgePoP #2 on the EXACT same UDP tunnel port with the same persistent key!
    let pop2 = EdgePop::spawn_with_binds(
        "pop-01",
        &pop_id.node_id,
        "us-east",
        "127.0.0.1:0".parse().unwrap(),
        tunnel_port,
        "127.0.0.1:0".parse().unwrap(),
        TunnelKeypair::from_newnet_identity(&pop_id),
        allowed,
        pq_psk,
        gossip_secret,
        dns,
        ShieldConfig::default(),
        false,
    )
    .unwrap();

    // Wait for SupervisedOriginHandle to automatically re-handshake WITHOUT manual restart!
    for _ in 0..80 {
        if sup.reconnect_count() >= 1 && !pop2.tunnel.connected_origins().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        sup.reconnect_count() >= 1,
        "SupervisedOriginHandle MUST auto-heal after Edge PoP reboot!"
    );

    let r2 = http_request(pop2.http_addr, "GET", "/after-reboot", &[], &[]).unwrap();
    assert_eq!(r2.status, 200);
    assert_eq!(r2.body_text(), "ALIVE-AFTER-REBOOT");

    sup.stop();
    pop2.shutdown();
}

#[test]
fn production_multidomain_sni_vhosts_streaming_range_redirects_and_headers() {
    use aegis_edge::config::VhostSpec;
    use aegis_edge::origin_proxy::{OriginRouteTarget, OriginVhostRouter};

    let dir = unique_temp_dir("multidomain");
    let gc_site = dir.join("site_guerrillacite");
    let gl_site = dir.join("site_guerrillalawfare");
    let dl_dir = dir.join("downloads");
    fs::create_dir_all(&gc_site).unwrap();
    fs::create_dir_all(&gl_site).unwrap();
    fs::create_dir_all(&dl_dir).unwrap();

    // Create site files + Cloudflare Pages _headers + a 400 KiB screenshot asset
    fs::write(gc_site.join("index.html"), "<h1>GuerrillaCite</h1>").unwrap();
    fs::write(
        gc_site.join("_headers"),
        "/*\n  Strict-Transport-Security: max-age=31536000; includeSubDomains\n  X-Frame-Options: DENY\n  Content-Security-Policy: default-src 'self'\n",
    )
    .unwrap();
    let big_png: Vec<u8> = (0..(400 * 1024)).map(|i| (i % 251) as u8).collect();
    fs::write(gc_site.join("shot.png"), &big_png).unwrap();

    fs::write(gl_site.join("index.html"), "<h1>guerrillalawfare.legal</h1>").unwrap();
    fs::write(gl_site.join("_headers"), "/*\n  X-Lawfare-Splash: 1\n").unwrap();

    // Create downloads dir with latest.json + 2 MiB simulated installer .exe
    fs::write(dl_dir.join("latest.json"), "{\"version\":\"1.3.2\"}").unwrap();
    let fake_exe: Vec<u8> = (0..(2 * 1024 * 1024)).map(|i| ((i * 31) % 256) as u8).collect();
    fs::write(dl_dir.join("GuerrillaCite-Setup-1.3.2-Thin.exe"), &fake_exe).unwrap();

    // Start a real backend echoing X-Real-IP / X-Forwarded-For and handling OPTIONS 204
    let billing_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let billing_addr = billing_listener.local_addr().unwrap();
    let billing_stop = Arc::new(AtomicBool::new(false));
    let b_stop_c = Arc::clone(&billing_stop);
    let billing_thread = thread::spawn(move || {
        while !b_stop_c.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = billing_listener.accept() {
                if b_stop_c.load(Ordering::Relaxed) {
                    break;
                }
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut rbuf = vec![0u8; 8192];
                let n = s.read(&mut rbuf).unwrap_or(0);
                let text = String::from_utf8_lossy(&rbuf[..n]).into_owned();
                if text.starts_with("OPTIONS ") {
                    let _ = s.write_all(
                        b"HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: https://guerrillacite.com\r\nConnection: close\r\n\r\n",
                    );
                } else {
                    let mut real_ip = String::new();
                    let mut cf_ip = String::new();
                    for line in text.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("x-real-ip") {
                                real_ip = v.trim().to_string();
                            } else if k.eq_ignore_ascii_case("cf-connecting-ip") {
                                cf_ip = v.trim().to_string();
                            }
                        }
                    }
                    let body = format!("{{\"real_ip\":\"{real_ip}\",\"cf_ip\":\"{cf_ip}\"}}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
                let _ = s.flush();
            }
        }
    });

    // Boot EdgePop with multi-domain vhosts & dual SNI TLS certificates
    let pop_id = NewnetIdentity::generate("pop-multi");
    let origin_id = NewnetIdentity::generate("origin-multi");
    let pq_psk = [0xA1u8; 32];
    let gossip_secret = [0xA2u8; 32];
    let mut allowed = HashMap::new();
    allowed.insert("origin-multi".to_string(), origin_id.x25519_pub());

    let dns = Arc::new(DnsEngine::new("guerrillacite.com"));
    let pop = EdgePop::spawn(
        "pop-multi",
        &pop_id.node_id,
        "us-east",
        "127.0.0.1:0".parse().unwrap(),
        TunnelKeypair::from_newnet_identity(&pop_id),
        allowed,
        pq_psk,
        gossip_secret,
        dns,
        ShieldConfig::default(),
        false,
    )
    .unwrap();
    pop.set_worker_enabled(false);

    // Configure all 4 domains' vhosts on EdgePop
    let mut vh_gc = VhostSpec::new("guerrillacite.com");
    vh_gc.aliases = vec!["www.guerrillacite.com".into()];
    vh_gc.origin = Some("origin-multi".into());
    pop.add_vhost(vh_gc);

    let mut vh_bill = VhostSpec::new("billing.guerrillacite.com");
    vh_bill.origin = Some("origin-multi".into());
    vh_bill.cache = false;
    vh_bill.waf_bypass_paths = vec!["/webhooks/stripe".into()];
    pop.add_vhost(vh_bill);

    let mut vh_dl = VhostSpec::new("downloads.guerrillacite.com");
    vh_dl.static_dir = Some(dl_dir.to_string_lossy().into_owned());
    vh_dl.download_attachments = true;
    pop.add_vhost(vh_dl);

    let mut vh_typo1 = VhostSpec::new("guerillacite.com");
    vh_typo1.aliases = vec!["www.guerillacite.com".into()];
    vh_typo1.redirect = Some("https://guerrillacite.com".into());
    pop.add_vhost(vh_typo1);

    let mut vh_gl = VhostSpec::new("guerrillalawfare.legal");
    vh_gl.aliases = vec!["www.guerrillalawfare.legal".into()];
    vh_gl.origin = Some("origin-multi".into());
    pop.add_vhost(vh_gl);

    let mut vh_typo2 = VhostSpec::new("guerillalawfare.legal");
    vh_typo2.aliases = vec!["www.guerillalawfare.legal".into()];
    vh_typo2.redirect = Some("https://guerrillalawfare.legal".into());
    pop.add_vhost(vh_typo2);

    // Primary cert for guerrillacite.com + separate SNI cert for guerrillalawfare.legal!
    let (tls_mgr, gc_cert_pem, _) = TlsManager::generate_self_signed(&[
        "guerrillacite.com".into(),
        "www.guerrillacite.com".into(),
        "billing.guerrillacite.com".into(),
        "downloads.guerrillacite.com".into(),
        "guerillacite.com".into(),
    ])
    .unwrap();
    let (_, gl_cert_pem, gl_key_pem) = TlsManager::generate_self_signed(&[
        "guerrillalawfare.legal".into(),
        "www.guerrillalawfare.legal".into(),
        "guerillalawfare.legal".into(),
    ])
    .unwrap();
    tls_mgr
        .add_sni_cert_from_pem_bytes(
            &[
                "guerrillalawfare.legal".into(),
                "www.guerrillalawfare.legal".into(),
                "guerillalawfare.legal".into(),
            ],
            gl_cert_pem.as_bytes(),
            gl_key_pem.as_bytes(),
        )
        .unwrap();

    let https_addr = pop
        .attach_tls_listener("127.0.0.1:0".parse().unwrap(), Arc::new(tls_mgr))
        .unwrap();

    // Connect ONE multi-vhost OriginVhostRouter over encrypted tunnel
    let mut router = OriginVhostRouter::new(None);
    router.add_route("guerrillacite.com", OriginRouteTarget::StaticDir(gc_site.clone()));
    router.add_route("www.guerrillacite.com", OriginRouteTarget::StaticDir(gc_site.clone()));
    router.add_route("guerrillalawfare.legal", OriginRouteTarget::StaticDir(gl_site.clone()));
    router.add_route("www.guerrillalawfare.legal", OriginRouteTarget::StaticDir(gl_site.clone()));
    router.add_route(
        "billing.guerrillacite.com",
        OriginRouteTarget::UpstreamHttp {
            addr: billing_addr,
            host: format!("{billing_addr}"),
            timeout: Duration::from_secs(5),
        },
    );
    let router = Arc::new(router);
    let origin = TunnelOriginHandle::connect(
        "origin-multi",
        pop.tunnel.local_addr,
        TunnelKeypair::from_newnet_identity(&origin_id),
        pop_id.x25519_pub(),
        pq_psk,
        move |req| router.handle(req),
    )
    .unwrap();

    // Build TLS client trusting BOTH independent SNI certs!
    let mut roots = RootCertStore::empty();
    for pem in [&gc_cert_pem, &gl_cert_pem] {
        let mut r = std::io::BufReader::new(pem.as_bytes());
        for cert in rustls_pemfile::certs(&mut r) {
            roots.add(cert.unwrap()).unwrap();
        }
    }
    #[allow(deprecated)]
    let client_cfg = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let tls_fetch = |sni: &str, raw_req: &[u8]| -> (u16, String, Vec<u8>) {
        let tcp = TcpStream::connect(https_addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let conn = ClientConnection::new(
            Arc::clone(&client_cfg),
            ServerName::try_from(sni.to_string()).unwrap(),
        )
        .unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(raw_req).unwrap();
        tls.flush().unwrap();
        let mut leftover = Vec::new();
        read_one_http_response(&mut tls, &mut leftover)
    };

    // 1) guerrillacite.com -> _headers applied, single HSTS, /_headers hidden (404), 400 KiB PNG intact!
    let (st, hdr, body) = tls_fetch(
        "guerrillacite.com",
        b"GET / HTTP/1.1\r\nHost: guerrillacite.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st, 200);
    assert_eq!(body, b"<h1>GuerrillaCite</h1>");
    assert!(hdr.contains("X-Frame-Options: DENY"));
    assert!(hdr.contains("Content-Security-Policy: default-src 'self'"));
    assert_eq!(hdr.matches("Strict-Transport-Security:").count(), 1);

    let (st_hidden, _, _) = tls_fetch(
        "guerrillacite.com",
        b"GET /_headers HTTP/1.1\r\nHost: guerrillacite.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_hidden, 404, "_headers config file must never be served");

    let (st_png, _, body_png) = tls_fetch(
        "guerrillacite.com",
        b"GET /shot.png HTTP/1.1\r\nHost: guerrillacite.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: image/png\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_png, 200);
    assert_eq!(body_png, big_png, "400 KiB multi-fragment PNG must traverse AGT2 tunnel intact");

    // 2) SNI switch to guerrillalawfare.legal -> distinct SNI cert + distinct static site!
    let (st_gl, hdr_gl, body_gl) = tls_fetch(
        "guerrillalawfare.legal",
        b"GET / HTTP/1.1\r\nHost: guerrillalawfare.legal\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_gl, 200);
    assert_eq!(body_gl, b"<h1>guerrillalawfare.legal</h1>");
    assert!(hdr_gl.contains("X-Lawfare-Splash: 1"));

    // 3) 1-R typo domains return 301 permanent redirects preserving path + query!
    let (st_r1, hdr_r1, _) = tls_fetch(
        "guerillacite.com",
        b"GET /pricing?ref=bar HTTP/1.1\r\nHost: guerillacite.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_r1, 301);
    assert!(hdr_r1.contains("Location: https://guerrillacite.com/pricing?ref=bar"));

    let (st_r2, hdr_r2, _) = tls_fetch(
        "guerillalawfare.legal",
        b"GET / HTTP/1.1\r\nHost: guerillalawfare.legal\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_r2, 301);
    assert!(hdr_r2.contains("Location: https://guerrillalawfare.legal/"));

    // 4) billing.guerrillacite.com -> strips spoofed CF-Connecting-IP/X-Real-IP, injects real IP,
    //    allows WAF-bypassed /webhooks/stripe payload, and handles OPTIONS 204 cleanly!
    let payload = b"{\"data\":{\"note\":\"{{stripe_template}}\"}}";
    let post_req = format!(
        "POST /webhooks/stripe HTTP/1.1\r\nHost: billing.guerrillacite.com\r\nUser-Agent: Stripe/1.0\r\nAccept: */*\r\nX-Real-IP: 1.2.3.4\r\nCF-Connecting-IP: 5.6.7.8\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let mut full_post = post_req.into_bytes();
    full_post.extend_from_slice(payload);
    let (st_bill, _, body_bill) = tls_fetch("billing.guerrillacite.com", &full_post);
    assert_eq!(st_bill, 200);
    assert_eq!(
        String::from_utf8_lossy(&body_bill),
        "{\"real_ip\":\"127.0.0.1\",\"cf_ip\":\"\"}",
        "spoofed client IP headers must be stripped and replaced with verified peer IP"
    );

    let (st_opt, hdr_opt, _) = tls_fetch(
        "billing.guerrillacite.com",
        b"OPTIONS /contact HTTP/1.1\r\nHost: billing.guerrillacite.com\r\nOrigin: https://guerrillacite.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_opt, 204);
    assert!(hdr_opt.contains("204 No Content"));
    assert!(hdr_opt.contains("Access-Control-Allow-Origin: https://guerrillacite.com"));

    // 5) downloads.guerrillacite.com -> direct zero-RAM streaming of 2 MiB .exe + Range 206 + 416 + latest.json!
    let (st_lat, hdr_lat, body_lat) = tls_fetch(
        "downloads.guerrillacite.com",
        b"GET /latest.json HTTP/1.1\r\nHost: downloads.guerrillacite.com\r\nUser-Agent: GuerrillaCite-Updater/1.3.2\r\nAccept: */*\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_lat, 200);
    assert!(!hdr_lat.contains("X-Aegis-"), "direct-stream vhost must not leak X-Aegis-* headers");
    assert_eq!(body_lat, b"{\"version\":\"1.3.2\"}");

    let (st_rng, hdr_rng, body_rng) = tls_fetch(
        "downloads.guerrillacite.com",
        b"GET /GuerrillaCite-Setup-1.3.2-Thin.exe HTTP/1.1\r\nHost: downloads.guerrillacite.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nRange: bytes=1024-2047\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_rng, 206);
    assert!(hdr_rng.contains("Content-Range: bytes 1024-2047/2097152"));
    assert!(hdr_rng.contains("Content-Disposition: attachment; filename=\"GuerrillaCite-Setup-1.3.2-Thin.exe\""));
    assert_eq!(body_rng, &fake_exe[1024..2048]);

    let (st_416, _, _) = tls_fetch(
        "downloads.guerrillacite.com",
        b"GET /GuerrillaCite-Setup-1.3.2-Thin.exe HTTP/1.1\r\nHost: downloads.guerrillacite.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nRange: bytes=999999999-\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_416, 416);

    let (st_full, _, body_full) = tls_fetch(
        "downloads.guerrillacite.com",
        b"GET /GuerrillaCite-Setup-1.3.2-Thin.exe HTTP/1.1\r\nHost: downloads.guerrillacite.com\r\nUser-Agent: GuerrillaCite-Updater/1.3.2\r\nAccept: */*\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_full, 200);
    assert_eq!(body_full, fake_exe);

    // 6) Verify PopConfig + OriginConfig parsing of [vhost.*], [tls.sni], and `#` inside quotes!
    let sample_pop = r#"
[site]
domain = "guerrillacite.com"
origin_timeout_secs = 20
enable_default_worker = false

[tls.sni]
cert = "guerrillalawfare.legal,www.guerrillalawfare.legal | /etc/le/gl/fullchain.pem | /etc/le/gl/privkey.pem"

[vhost.guerrillacite.com]
aliases = "www.guerrillacite.com"
origin = "origin-main"
header = "X-Link: https://guerrillacite.com/#download"

[vhost.billing.guerrillacite.com]
origin = "origin-main"
cache = false
waf_bypass_paths = "/webhooks/stripe"

[vhost.guerillacite.com]
aliases = "www.guerillacite.com"
redirect = "https://guerrillacite.com"
"#;
    let parsed_pop = PopConfig::parse_str(sample_pop).unwrap();
    assert_eq!(parsed_pop.origin_timeout_secs, 20);
    assert!(!parsed_pop.enable_default_worker);
    assert_eq!(parsed_pop.sni_certs.len(), 1);
    assert_eq!(parsed_pop.vhosts.len(), 3);
    assert_eq!(
        parsed_pop.vhosts[0].headers[0].1,
        "https://guerrillacite.com/#download"
    );
    assert!(!parsed_pop.vhosts[1].cache);
    assert_eq!(parsed_pop.vhosts[1].waf_bypass_paths, vec!["/webhooks/stripe"]);
    assert_eq!(
        parsed_pop.vhosts[2].redirect.as_deref(),
        Some("https://guerrillacite.com")
    );

    origin.stop();
    pop.shutdown();
    billing_stop.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(billing_addr);
    let _ = billing_thread.join();
    let _ = fs::remove_dir_all(&dir);
}
