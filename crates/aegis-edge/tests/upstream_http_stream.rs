//! Automated proof suite for `VhostSpec::upstream_http_stream` zero-RAM 64 KiB
//! loopback streaming proxy in `aegis-edge` (SSRF guard, multi-MiB streaming,
//! Range/206/416/304/HEAD, header sanitization, 405 method guard, 502 fail-closed
//! header/framing bounds, truncated EOF, WAF front-door, and TLS 1.3 SNI/HSTS).

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use aegis_ddos::ShieldConfig;
use aegis_dns::DnsEngine;
use aegis_edge::config::{parse_loopback_http_stream_url, PopConfig, VhostSpec};
use aegis_edge::http_client::{http_request, send_raw_http};
use aegis_edge::pop::EdgePop;
use aegis_edge::tls::TlsManager;
use aegis_tunnel::{NewnetIdentity, TunnelKeypair};

fn spawn_test_pop() -> Arc<EdgePop> {
    let pop_id = NewnetIdentity::generate("pop-stream-test");
    let pop_kp = TunnelKeypair::from_newnet_identity(&pop_id);
    let dns = Arc::new(DnsEngine::new("example.test"));
    let mut shield = ShieldConfig::default();
    shield.per_ip_rps = 10_000;
    shield.per_ip_burst = 10_000;
    let pop = EdgePop::spawn(
        "pop-stream-test",
        &pop_id.node_id,
        "test-region",
        "127.0.0.1:0".parse().unwrap(),
        pop_kp,
        HashMap::new(),
        [0x42u8; 32],
        [0x24u8; 32],
        dns,
        shield,
        false,
    )
    .expect("spawn test EdgePop");
    pop.set_worker_enabled(false);
    pop.set_reject_unknown_hosts(true);
    pop
}

/// Read an entire HTTP/1.1 response from `stream` until EOF (handles large multi-MiB
/// streaming bodies and detects truncated EOF accurately).
fn read_raw_http_until_eof(
    addr: SocketAddr,
    raw_req: &[u8],
    timeout: Duration,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut s = TcpStream::connect_timeout(&addr, timeout).expect("connect pop");
    s.set_read_timeout(Some(timeout)).unwrap();
    s.set_write_timeout(Some(timeout)).unwrap();
    s.write_all(raw_req).unwrap();
    s.flush().unwrap();

    let mut all = Vec::new();
    let mut tmp = [0u8; 64 * 1024];
    loop {
        match s.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => all.extend_from_slice(&tmp[..n]),
            Err(e) => panic!("unexpected read error: {e}"),
        }
    }
    let hend = aegis_waf::find_header_end(&all).expect("complete HTTP response headers");
    let head = std::str::from_utf8(&all[..hend - 4]).expect("utf8 headers");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut hdrs = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            hdrs.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    (status, hdrs, all[hend..].to_vec())
}

fn find_hdr<'a>(hdrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    hdrs.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

// =========================================================================
// 1. SSRF Guard & Config Conflict Validation
// =========================================================================
#[test]
fn ssrf_guard_rejects_non_loopback_userinfo_paths_and_conflicts() {
    // Valid loopback forms accepted
    assert_eq!(
        parse_loopback_http_stream_url("http://127.0.0.1:19083").unwrap(),
        "127.0.0.1:19083".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        parse_loopback_http_stream_url("http://[::1]:19083").unwrap(),
        "[::1]:19083".parse::<SocketAddr>().unwrap()
    );

    // Hostile / non-loopback / smuggling URLs MUST be rejected fail-closed
    let rejected = [
        "",
        "http://198.51.100.10:8080",
        "http://example.com",
        "http://example.com:80",
        "http://localhost:8080",
        "http://a@127.0.0.1:80",
        "http://user:pass@127.0.0.1:19083",
        "http://127.0.0.1:19083/",
        "http://127.0.0.1:19083/api",
        "http://127.0.0.1:19083?x=1",
        "http://127.0.0.1:19083#frag",
        "https://127.0.0.1:19083",
        "HTTP://127.0.0.1:19083",
        "http://127.0.0.1:0",
        "http://127.0.0.1:65536",
        "http://127.0.0.1:+80",
        "http://127.0.0.1:080",
        "http://127.0.0.1:80\r\nX-Inject: 1",
        "http://127.0.0.1:80 ",
        " http://127.0.0.1:80",
        "http://127.0.0.2:19083",
        "http://0.0.0.0:19083",
        "http://[::ffff:127.0.0.1]:19083",
        "http://[0:0:0:0:0:0:0:1]:19083",
        "127.0.0.1:19083",
    ];
    for bad in rejected {
        assert!(
            parse_loopback_http_stream_url(bad).is_err(),
            "SSRF guard MUST reject `{bad}`"
        );
        let toml = format!(
            "[vhost.downloads.example.test]\nupstream_http_stream = \"{bad}\"\n"
        );
        assert!(
            PopConfig::parse_str(&toml).is_err(),
            "PopConfig::parse_str MUST reject `{bad}`"
        );
    }

    // Valid TOML parses cleanly
    let ok_toml = "\
[vhost.downloads.example.test]
upstream_http_stream = \"http://127.0.0.1:19083\"
";
    let cfg = PopConfig::parse_str(ok_toml).expect("valid loopback TOML");
    assert_eq!(cfg.vhosts.len(), 1);
    assert_eq!(
        cfg.vhosts[0].upstream_http_stream.as_deref(),
        Some("http://127.0.0.1:19083")
    );

    // Ambiguous conflict: static_dir + upstream_http_stream rejected fail-closed
    let conflict_static = "\
[vhost.downloads.example.test]
static_dir = \"./downloads\"
upstream_http_stream = \"http://127.0.0.1:19083\"
";
    assert!(PopConfig::parse_str(conflict_static).is_err());

    // Ambiguous conflict: origin + upstream_http_stream rejected fail-closed
    let conflict_origin = "\
[vhost.downloads.example.test]
origin = \"origin-primary\"
upstream_http_stream = \"http://127.0.0.1:19083\"
";
    assert!(PopConfig::parse_str(conflict_origin).is_err());

    // Ambiguous conflict: redirect + upstream_http_stream rejected fail-closed
    let conflict_redirect = "\
[vhost.downloads.example.test]
redirect = \"https://example.test\"
upstream_http_stream = \"http://127.0.0.1:19083\"
";
    assert!(PopConfig::parse_str(conflict_redirect).is_err());

    // Defense-in-depth runtime check: try_add_vhost rejects, and even raw add_vhost fails closed 502
    let pop = spawn_test_pop();
    let mut bad_vh = VhostSpec::new("bad.example.test");
    bad_vh.upstream_http_stream = Some("http://198.51.100.10:8080".into());
    assert!(pop.try_add_vhost(bad_vh.clone()).is_err());
    pop.add_vhost(bad_vh);
    let r = http_request(
        pop.http_addr,
        "GET",
        "/file.bin",
        &[("Host", "bad.example.test")],
        &[],
    )
    .expect("502 response");
    assert_eq!(r.status, 502);

    // FINDING-AEGIS-2: Programmatic add_vhost conflicts (redirect / origin / static_dir
    // combined with upstream_http_stream) MUST fail closed with 502 BEFORE redirect/origin!
    let mut vh_redir_conflict = VhostSpec::new("redir-conflict.example.test");
    vh_redir_conflict.redirect = Some("https://example.test".into());
    vh_redir_conflict.upstream_http_stream = Some("http://127.0.0.1:19083".into());
    assert!(pop.try_add_vhost(vh_redir_conflict.clone()).is_err());
    pop.add_vhost(vh_redir_conflict);
    let r_rc = http_request(
        pop.http_addr,
        "GET",
        "/file.bin",
        &[("Host", "redir-conflict.example.test")],
        &[],
    )
    .expect("502 on redirect+upstream conflict");
    assert_eq!(r_rc.status, 502);
    assert!(r_rc.header("location").is_none());

    let mut vh_origin_conflict = VhostSpec::new("origin-conflict.example.test");
    vh_origin_conflict.origin = Some("origin-primary".into());
    vh_origin_conflict.upstream_http_stream = Some("http://127.0.0.1:19083".into());
    assert!(pop.try_add_vhost(vh_origin_conflict.clone()).is_err());
    pop.add_vhost(vh_origin_conflict);
    let r_oc = http_request(
        pop.http_addr,
        "GET",
        "/file.bin",
        &[("Host", "origin-conflict.example.test")],
        &[],
    )
    .expect("502 on origin+upstream conflict");
    assert_eq!(r_oc.status, 502);

    let mut vh_static_conflict = VhostSpec::new("static-conflict.example.test");
    vh_static_conflict.static_dir = Some("./downloads".into());
    vh_static_conflict.upstream_http_stream = Some("http://127.0.0.1:19083".into());
    assert!(pop.try_add_vhost(vh_static_conflict.clone()).is_err());
    pop.add_vhost(vh_static_conflict);
    let r_sc = http_request(
        pop.http_addr,
        "GET",
        "/file.bin",
        &[("Host", "static-conflict.example.test")],
        &[],
    )
    .expect("502 on static_dir+upstream conflict");
    assert_eq!(r_sc.status, 502);

    pop.shutdown();
}

// =========================================================================
// 2. Multi-MiB (>= 4 MiB) Streaming GET, HEAD, Range/206, 416, 304, 405, WAF
// =========================================================================
#[test]
fn multi_mib_streaming_get_head_range_206_416_304_405_and_header_sanitization() {
    // 4.5 MiB deterministic artifact (72 * 64 KiB chunks)
    const ARTIFACT_LEN: usize = 4 * 1024 * 1024 + 512 * 1024;
    let artifact: Arc<Vec<u8>> = Arc::new(
        (0..ARTIFACT_LEN)
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 8)) & 0xFF) as u8)
            .collect(),
    );
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let seen_client_cookie = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = listener.local_addr().unwrap();

    let art_srv = Arc::clone(&artifact);
    let hits_srv = Arc::clone(&upstream_hits);
    let cookie_srv = Arc::clone(&seen_client_cookie);
    let srv_handle = thread::spawn(move || {
        // Expect 5 valid proxied requests: GET, HEAD, Range/206, Range/416, 304
        for _ in 0..5 {
            let Ok((mut conn, _)) = listener.accept() else {
                break;
            };
            hits_srv.fetch_add(1, Ordering::SeqCst);
            let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 2048];
            loop {
                match conn.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => {
                        req_buf.extend_from_slice(&tmp[..n]);
                        if aegis_waf::find_header_end(&req_buf).is_some() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let req_text = String::from_utf8_lossy(&req_buf);
            if req_text.to_ascii_lowercase().contains("cookie:")
                || req_text.to_ascii_lowercase().contains("authorization:")
            {
                cookie_srv.fetch_add(1, Ordering::SeqCst);
            }
            let mut lines = req_text.split("\r\n");
            let req_line = lines.next().unwrap_or("");
            let method = req_line.split_whitespace().next().unwrap_or("GET");
            let mut range_hdr: Option<String> = None;
            let mut inm_hdr: Option<String> = None;
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("range") {
                        range_hdr = Some(v.trim().to_string());
                    } else if k.eq_ignore_ascii_case("if-none-match") {
                        inm_hdr = Some(v.trim().to_string());
                    }
                }
            }

            let common_hdrs = concat!(
                "Content-Type: application/octet-stream\r\n",
                "Accept-Ranges: bytes\r\n",
                "ETag: \"480000-blake3\"\r\n",
                "Content-Disposition: attachment; filename=\"installer-test.exe\"\r\n",
                "X-RedeemedNet-Verified: blake3-merkle\r\n",
                "Cache-Control: public, max-age=3600\r\n",
                "X-Content-Type-Options: nosniff\r\n",
                "Server: internal-secret-backend/9.9\r\n",
                "X-Aegis-PoP: spoofed-pop\r\n",
                "X-Aegis-Debug: secret-internal\r\n",
                "X-Powered-By: hidden-engine\r\n",
                "Set-Cookie: leak=1\r\n",
                "Connection: close\r\n",
            );

            if inm_hdr.as_deref() == Some("\"480000-blake3\"") {
                let resp = format!(
                    "HTTP/1.1 304 Not Modified\r\n\
                     ETag: \"480000-blake3\"\r\n\
                     X-RedeemedNet-Verified: blake3-merkle\r\n\
                     Server: internal-secret-backend/9.9\r\n\
                     X-Aegis-Leak: yes\r\n\
                     Connection: close\r\n\r\n"
                );
                let _ = conn.write_all(resp.as_bytes());
                let _ = conn.flush();
                continue;
            }

            if let Some(rng) = range_hdr {
                if rng == "bytes=1048576-2097151" {
                    let slice = &art_srv[1_048_576..=2_097_151];
                    let resp = format!(
                        "HTTP/1.1 206 Partial Content\r\n\
                         Content-Length: {}\r\n\
                         Content-Range: bytes 1048576-2097151/{}\r\n\
                         {common_hdrs}\r\n",
                        slice.len(),
                        art_srv.len()
                    );
                    let _ = conn.write_all(resp.as_bytes());
                    if method != "HEAD" {
                        let _ = conn.write_all(slice);
                    }
                    let _ = conn.flush();
                } else {
                    let body = b"Range Not Satisfiable";
                    let resp = format!(
                        "HTTP/1.1 416 Range Not Satisfiable\r\n\
                         Content-Length: {}\r\n\
                         Content-Range: bytes */{}\r\n\
                         Content-Type: text/plain\r\n\
                         X-RedeemedNet-Verified: blake3-merkle\r\n\
                         Server: internal-secret-backend/9.9\r\n\
                         Connection: close\r\n\r\n",
                        body.len(),
                        art_srv.len()
                    );
                    let _ = conn.write_all(resp.as_bytes());
                    if method != "HEAD" {
                        let _ = conn.write_all(body);
                    }
                    let _ = conn.flush();
                }
                continue;
            }

            let resp = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Length: {}\r\n\
                 {common_hdrs}\r\n",
                art_srv.len()
            );
            let _ = conn.write_all(resp.as_bytes());
            if method != "HEAD" {
                for ch in art_srv.chunks(64 * 1024) {
                    if conn.write_all(ch).is_err() {
                        break;
                    }
                }
            }
            let _ = conn.flush();
        }
    });

    let pop = spawn_test_pop();
    let mut vh = VhostSpec::new("downloads.example.test");
    vh.upstream_http_stream = Some(format!("http://127.0.0.1:{}", up_addr.port()));
    pop.try_add_vhost(vh).expect("register streaming vhost");

    // (a) POST & PUT rejected 405 Method Not Allowed with Allow: GET, HEAD (never hits upstream!)
    for bad_method in ["POST", "PUT", "DELETE"] {
        let r = http_request(
            pop.http_addr,
            bad_method,
            "/installer-test.exe",
            &[("Host", "downloads.example.test")],
            b"payload",
        )
        .expect("405 response");
        assert_eq!(r.status, 405, "{bad_method} must return 405");
        assert_eq!(r.header("allow"), Some("GET, HEAD"));
    }

    // (b) AVX2 WAF still blocks attacks BEFORE proxying to upstream!
    let waf_r = http_request(
        pop.http_addr,
        "GET",
        "/installer-test.exe?q=1%27%20UNION%20SELECT%20password%20FROM%20users--",
        &[("Host", "downloads.example.test")],
        &[],
    )
    .expect("WAF 403");
    assert_eq!(waf_r.status, 403);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

    // (b2) FINDING-AEGIS-1: Inbound smuggling, duplicate/malformed/trailing-dot Host,
    //      TE/Trailer/Expect/Upgrade, zero-byte chunked GET, and `#` fragment rejected 400!
    let smuggling_reqs: &[(&str, &[u8])] = &[
        (
            "duplicate_host",
            b"GET /installer-test.exe HTTP/1.1\r\nHost: downloads.example.test\r\nHost: evil.example\r\nUser-Agent: ua/1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        ),
        (
            "malformed_host_port_userinfo",
            b"GET /installer-test.exe HTTP/1.1\r\nHost: downloads.example.test:bad@evil\r\nUser-Agent: ua/1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        ),
        (
            "trailing_dot_host",
            b"GET /installer-test.exe HTTP/1.1\r\nHost: downloads.example.test.\r\nUser-Agent: ua/1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        ),
        (
            "zero_byte_chunked_get",
            b"GET /installer-test.exe HTTP/1.1\r\nHost: downloads.example.test\r\nTransfer-Encoding: chunked\r\nUser-Agent: ua/1\r\nAccept: */*\r\nConnection: close\r\n\r\n0\r\n\r\n",
        ),
        (
            "te_trailers",
            b"GET /installer-test.exe HTTP/1.1\r\nHost: downloads.example.test\r\nTE: trailers\r\nUser-Agent: ua/1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        ),
        (
            "expect_100_continue",
            b"GET /installer-test.exe HTTP/1.1\r\nHost: downloads.example.test\r\nExpect: 100-continue\r\nUser-Agent: ua/1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        ),
        (
            "trailer_header",
            b"GET /installer-test.exe HTTP/1.1\r\nHost: downloads.example.test\r\nTrailer: X-Check\r\nUser-Agent: ua/1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        ),
        (
            "upgrade_header",
            b"GET /installer-test.exe HTTP/1.1\r\nHost: downloads.example.test\r\nUpgrade: h2c\r\nUser-Agent: ua/1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        ),
        (
            "fragment_in_target",
            b"GET /installer-test.exe#frag HTTP/1.1\r\nHost: downloads.example.test\r\nUser-Agent: ua/1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        ),
    ];
    for (label, raw) in smuggling_reqs {
        let r = send_raw_http(pop.http_addr, raw, Duration::from_secs(3))
            .unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(r.status, 400, "{label} MUST be rejected 400 Bad Request");
    }
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        0,
        "none of the smuggling requests may reach loopback upstream"
    );

    // (c) Full 4.5 MiB GET streams byte-exact with sanitized headers (Cookie/Auth NOT forwarded!)
    let raw_get = b"GET /installer-test.exe HTTP/1.1\r\n\
Host: downloads.example.test\r\n\
User-Agent: test-browser/1.0\r\n\
Accept: */*\r\n\
Cookie: client_secret=abc\r\n\
Authorization: Bearer nope\r\n\
Connection: keep-alive\r\n\r\n";
    let (st, hdrs, body) = read_raw_http_until_eof(pop.http_addr, raw_get, Duration::from_secs(10));
    assert_eq!(st, 200);
    assert_eq!(body.len(), ARTIFACT_LEN);
    assert_eq!(body, *artifact, "4.5 MiB streamed payload must be byte-exact");
    assert_eq!(find_hdr(&hdrs, "content-length"), Some("4718592"));
    assert_eq!(find_hdr(&hdrs, "x-redeemednet-verified"), Some("blake3-merkle"));
    assert_eq!(
        find_hdr(&hdrs, "content-disposition"),
        Some("attachment; filename=\"installer-test.exe\"")
    );
    assert_eq!(find_hdr(&hdrs, "accept-ranges"), Some("bytes"));
    assert_eq!(find_hdr(&hdrs, "etag"), Some("\"480000-blake3\""));
    assert_eq!(find_hdr(&hdrs, "x-content-type-options"), Some("nosniff"));
    assert_eq!(find_hdr(&hdrs, "connection"), Some("close"));
    // Stripped headers MUST NOT leak
    assert!(find_hdr(&hdrs, "server").is_none());
    assert!(find_hdr(&hdrs, "x-powered-by").is_none());
    assert!(find_hdr(&hdrs, "set-cookie").is_none());
    assert!(!hdrs.iter().any(|(k, _)| k.starts_with("x-aegis-")));
    assert_eq!(seen_client_cookie.load(Ordering::SeqCst), 0);

    // (d) HEAD returns 200 + full Content-Length + 0 body bytes and closes cleanly
    let raw_head = b"HEAD /installer-test.exe HTTP/1.1\r\n\
Host: downloads.example.test\r\n\
User-Agent: test-browser/1.0\r\n\
Accept: */*\r\n\r\n";
    let (st, hdrs, body) = read_raw_http_until_eof(pop.http_addr, raw_head, Duration::from_secs(5));
    assert_eq!(st, 200);
    assert_eq!(find_hdr(&hdrs, "content-length"), Some("4718592"));
    assert_eq!(find_hdr(&hdrs, "x-redeemednet-verified"), Some("blake3-merkle"));
    assert!(body.is_empty());
    assert!(find_hdr(&hdrs, "server").is_none());

    // (e) Range / 206 Partial Content streams exact 1 MiB mid-file slice
    let raw_range = b"GET /installer-test.exe HTTP/1.1\r\n\
Host: downloads.example.test\r\n\
User-Agent: test-browser/1.0\r\n\
Accept: */*\r\n\
Range: bytes=1048576-2097151\r\n\r\n";
    let (st, hdrs, body) =
        read_raw_http_until_eof(pop.http_addr, raw_range, Duration::from_secs(10));
    assert_eq!(st, 206);
    assert_eq!(
        find_hdr(&hdrs, "content-range"),
        Some("bytes 1048576-2097151/4718592")
    );
    assert_eq!(find_hdr(&hdrs, "x-redeemednet-verified"), Some("blake3-merkle"));
    assert_eq!(body.len(), 1_048_576);
    assert_eq!(body, artifact[1_048_576..=2_097_151]);

    // (f) Unsatisfiable Range -> 416 Range Not Satisfiable
    let raw_416 = b"GET /installer-test.exe HTTP/1.1\r\n\
Host: downloads.example.test\r\n\
User-Agent: test-browser/1.0\r\n\
Accept: */*\r\n\
Range: bytes=9999999-\r\n\r\n";
    let (st, hdrs, _) = read_raw_http_until_eof(pop.http_addr, raw_416, Duration::from_secs(5));
    assert_eq!(st, 416);
    assert_eq!(find_hdr(&hdrs, "content-range"), Some("bytes */4718592"));
    assert!(find_hdr(&hdrs, "server").is_none());

    // (g) If-None-Match -> 304 Not Modified with 0 body bytes
    let raw_304 = b"GET /installer-test.exe HTTP/1.1\r\n\
Host: downloads.example.test\r\n\
User-Agent: test-browser/1.0\r\n\
Accept: */*\r\n\
If-None-Match: \"480000-blake3\"\r\n\r\n";
    let (st, hdrs, body) = read_raw_http_until_eof(pop.http_addr, raw_304, Duration::from_secs(5));
    assert_eq!(st, 304);
    assert_eq!(find_hdr(&hdrs, "etag"), Some("\"480000-blake3\""));
    assert_eq!(find_hdr(&hdrs, "x-redeemednet-verified"), Some("blake3-merkle"));
    assert!(body.is_empty());
    assert!(find_hdr(&hdrs, "server").is_none());
    assert!(!hdrs.iter().any(|(k, _)| k.starts_with("x-aegis-")));

    assert_eq!(upstream_hits.load(Ordering::SeqCst), 5);
    let _ = srv_handle.join();
    pop.shutdown();
}

// =========================================================================
// 3. Fail-Closed 502 (Oversized >8KiB Headers, Chunked, Missing CL, Bad Status, Truncated EOF)
// =========================================================================
#[test]
fn oversized_headers_chunked_missing_cl_bad_status_and_truncated_eof_fail_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = listener.local_addr().unwrap();

    let srv = thread::spawn(move || {
        for case in 0..10 {
            let Ok((mut conn, _)) = listener.accept() else {
                break;
            };
            let _ = conn.set_read_timeout(Some(Duration::from_secs(3)));
            let mut drain = [0u8; 1024];
            let _ = conn.read(&mut drain);

            match case {
                // Case 0: Oversized header (> 8 KiB)
                0 => {
                    let big_val = "A".repeat(9 * 1024);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Pad: {big_val}\r\n\r\nOK"
                    );
                    let _ = conn.write_all(resp.as_bytes());
                }
                // Case 1: Chunked Transfer-Encoding (must fail closed 502)
                1 => {
                    let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nOK\r\n0\r\n\r\n";
                    let _ = conn.write_all(resp.as_bytes());
                }
                // Case 2: Missing Content-Length on 200 GET (must fail closed 502)
                2 => {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nhello";
                    let _ = conn.write_all(resp.as_bytes());
                }
                // Case 3: Disallowed upstream status code 500 (must fail closed 502)
                3 => {
                    let resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\nboom";
                    let _ = conn.write_all(resp.as_bytes());
                }
                // Case 4 (FINDING-AEGIS-3): Leading-zero Content-Length: 02 (must fail closed 502)
                4 => {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 02\r\n\r\nOK";
                    let _ = conn.write_all(resp.as_bytes());
                }
                // Case 5 (FINDING-AEGIS-3): 206 missing Content-Range (must fail closed 502)
                5 => {
                    let resp = "HTTP/1.1 206 Partial Content\r\nContent-Length: 2\r\n\r\nOK";
                    let _ = conn.write_all(resp.as_bytes());
                }
                // Case 6 (FINDING-AEGIS-3): 416 missing Content-Range (must fail closed 502)
                6 => {
                    let resp = "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 3\r\n\r\nbad";
                    let _ = conn.write_all(resp.as_bytes());
                }
                // Case 7 (FINDING-AEGIS-3): 405 preserves Allow header
                7 => {
                    let resp = "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nContent-Length: 3\r\n\r\nno!";
                    let _ = conn.write_all(resp.as_bytes());
                }
                // Case 8 (FINDING-AEGIS-3): 503 preserves Retry-After header
                8 => {
                    let resp = "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 30\r\nContent-Length: 4\r\n\r\nbusy";
                    let _ = conn.write_all(resp.as_bytes());
                }
                // Case 9: Truncated upstream EOF mid-stream (declares 512 KiB, closes after 64 KiB)
                _ => {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 524288\r\nContent-Type: application/octet-stream\r\n\r\n";
                    let _ = conn.write_all(resp.as_bytes());
                    let _ = conn.write_all(&vec![0xABu8; 64 * 1024]);
                }
            }
            let _ = conn.flush();
            drop(conn);
        }
    });

    let pop = spawn_test_pop();
    let mut vh = VhostSpec::new("edge.example.test");
    vh.upstream_http_stream = Some(format!("http://127.0.0.1:{}", up_addr.port()));
    pop.try_add_vhost(vh).unwrap();

    for label in [
        "oversized_header_gt_8k",
        "chunked_te",
        "missing_content_length",
        "disallowed_status_500",
        "leading_zero_content_length",
        "206_missing_content_range",
        "416_missing_content_range",
    ] {
        let r = http_request(
            pop.http_addr,
            "GET",
            "/test.bin",
            &[("Host", "edge.example.test")],
            &[],
        )
        .unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(r.status, 502, "{label} MUST fail closed with 502");
        assert!(r.header("server").is_none());
    }

    // Upstream 405 preserves Allow; upstream 503 preserves Retry-After
    let r_405 = http_request(
        pop.http_addr,
        "GET",
        "/test.bin",
        &[("Host", "edge.example.test")],
        &[],
    )
    .expect("405 allow");
    assert_eq!(r_405.status, 405);
    assert_eq!(r_405.header("allow"), Some("GET, HEAD"));

    let r_503 = http_request(
        pop.http_addr,
        "GET",
        "/test.bin",
        &[("Host", "edge.example.test")],
        &[],
    )
    .expect("503 retry-after");
    assert_eq!(r_503.status, 503);
    assert_eq!(r_503.header("retry-after"), Some("30"));

    // Truncated EOF: client sees 200 + Content-Length: 524288 + clean immediate EOF after 64 KiB
    let raw_trunc = b"GET /trunc.bin HTTP/1.1\r\n\
Host: edge.example.test\r\n\
User-Agent: test-browser/1.0\r\n\
Accept: */*\r\n\
Connection: keep-alive\r\n\r\n";
    let (st, hdrs, body) =
        read_raw_http_until_eof(pop.http_addr, raw_trunc, Duration::from_secs(5));
    assert_eq!(st, 200);
    assert_eq!(find_hdr(&hdrs, "content-length"), Some("524288"));
    assert_eq!(find_hdr(&hdrs, "connection"), Some("close"));
    assert_eq!(
        body.len(),
        64 * 1024,
        "truncated upstream EOF must close client cleanly without padding"
    );

    let _ = srv.join();
    pop.shutdown();
}

// =========================================================================
// 4. TLS 1.3 HTTPS Streaming + HSTS + Cross-Vhost SNI Binding
// =========================================================================
#[test]
fn tls13_streaming_adds_hsts_and_enforces_sni_binding() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            let _ = conn.set_read_timeout(Some(Duration::from_secs(3)));
            let mut drain = [0u8; 1024];
            let _ = conn.read(&mut drain);
            let payload = vec![0x5Au8; 128 * 1024];
            let head = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Length: {}\r\n\
                 Content-Type: application/octet-stream\r\n\
                 X-RedeemedNet-Verified: blake3-merkle\r\n\
                 Server: leaked-upstream\r\n\
                 Connection: close\r\n\r\n",
                payload.len()
            );
            let _ = conn.write_all(head.as_bytes());
            let _ = conn.write_all(&payload);
            let _ = conn.flush();
        }
    });

    let pop = spawn_test_pop();
    let mut vh_dl = VhostSpec::new("downloads.example.test");
    vh_dl.upstream_http_stream = Some(format!("http://127.0.0.1:{}", up_addr.port()));
    pop.try_add_vhost(vh_dl).unwrap();
    pop.try_add_vhost(VhostSpec::new("other.example.test")).unwrap();

    let (tls_mgr, cert_pem, _) = TlsManager::generate_self_signed(&[
        "downloads.example.test".into(),
        "other.example.test".into(),
    ])
    .expect("generate self-signed SAN cert");
    let https_addr = pop
        .attach_tls_listener("127.0.0.1:0".parse().unwrap(), Arc::new(tls_mgr))
        .expect("bind TLS listener");

    // Build rustls client trusting our ephemeral self-signed test cert
    let mut roots = rustls::RootCertStore::empty();
    let mut cursor = std::io::Cursor::new(cert_pem.as_bytes());
    for cert in rustls_pemfile::certs(&mut cursor) {
        roots.add(cert.unwrap()).unwrap();
    }
    #[allow(deprecated)]
    let ring_provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(ring_provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let tls_fetch = |sni_name: &'static str, host_hdr: &str| -> (u16, Vec<(String, String)>, Vec<u8>) {
        let server_name = rustls::pki_types::ServerName::try_from(sni_name).unwrap();
        let conn = rustls::ClientConnection::new(Arc::clone(&client_cfg), server_name).unwrap();
        let tcp = TcpStream::connect_timeout(&https_addr, Duration::from_secs(5)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let req = format!(
            "GET /pkg.bin HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: test-tls/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(req.as_bytes()).unwrap();
        tls.flush().unwrap();
        let mut raw = Vec::new();
        let mut tmp = [0u8; 32 * 1024];
        loop {
            match tls.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => raw.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => panic!("TLS read error: {e}"),
            }
        }
        let hend = aegis_waf::find_header_end(&raw).expect("TLS HTTP headers");
        let head = std::str::from_utf8(&raw[..hend - 4]).unwrap();
        let mut lines = head.split("\r\n");
        let status: u16 = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut hdrs = Vec::new();
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                hdrs.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
        }
        (status, hdrs, raw[hend..].to_vec())
    };

    // Cross-vhost SNI fronting MUST fail closed with 421 before touching upstream
    let (st_421, _, _) = tls_fetch("other.example.test", "downloads.example.test");
    assert_eq!(st_421, 421);

    // Matching SNI + Host streams cleanly over TLS 1.3 with HSTS and sanitized headers
    let (st, hdrs, body) = tls_fetch("downloads.example.test", "downloads.example.test");
    assert_eq!(st, 200);
    assert_eq!(body.len(), 128 * 1024);
    assert!(body.iter().all(|&b| b == 0x5A));
    assert!(
        find_hdr(&hdrs, "strict-transport-security")
            .is_some_and(|v| v.contains("max-age=31536000")),
        "TLS streaming response must include HSTS"
    );
    assert_eq!(find_hdr(&hdrs, "x-redeemednet-verified"), Some("blake3-merkle"));
    assert!(find_hdr(&hdrs, "server").is_none());

    // Sanity check: unknown host rejected 421 on HTTP too
    let r_421 = send_raw_http(
        pop.http_addr,
        b"GET / HTTP/1.1\r\nHost: unknown.example.test\r\nUser-Agent: ua/1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        Duration::from_secs(3),
    )
    .unwrap();
    assert_eq!(r_421.status, 421);

    let _ = srv.join();
    pop.shutdown();
}
