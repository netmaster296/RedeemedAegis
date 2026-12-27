//! `aegis-ctl`: Local CLI control-plane client for a running `aegis-cluster`.
//!
//! Examples:
//!   aegis-ctl status
//!   aegis-ctl purge-all
//!   aegis-ctl purge-tag catalog
//!   aegis-ctl kv-put canary:target v2
//!   aegis-ctl dns-query app.aegis.local

#![forbid(unsafe_code)]

use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use aegis_dns::{build_query, decode_response, QTYPE_A, QTYPE_RRSIG};
use aegis_edge::http_client::http_request;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("help");
    let dash_addr: SocketAddr = std::env::var("AEGIS_DASH")
        .unwrap_or_else(|_| "127.0.0.1:8888".into())
        .parse()
        .expect("invalid AEGIS_DASH");
    let dns_addr: SocketAddr = std::env::var("AEGIS_DNS")
        .unwrap_or_else(|_| "127.0.0.1:5353".into())
        .parse()
        .expect("invalid AEGIS_DNS");

    match cmd {
        "status" => {
            let r = http_request(dash_addr, "GET", "/api/status", &[], &[]).expect("connect dash");
            println!("{}", r.body_text());
        }
        "purge-all" => {
            let r = http_request(dash_addr, "GET", "/api/purge", &[], &[]).expect("connect dash");
            println!("{}", r.body_text());
        }
        "purge-tag" => {
            let tag = args.get(2).expect("usage: aegis-ctl purge-tag <tag>");
            let r = http_request(dash_addr, "GET", &format!("/api/purge?tag={tag}"), &[], &[])
                .expect("connect dash");
            println!("{}", r.body_text());
        }
        "kv-put" => {
            let k = args.get(2).expect("usage: aegis-ctl kv-put <key> <val>");
            let v = args.get(3).expect("usage: aegis-ctl kv-put <key> <val>");
            let r = http_request(
                dash_addr,
                "GET",
                &format!("/api/kv?key={k}&val={v}"),
                &[],
                &[],
            )
            .expect("connect dash");
            println!("{}", r.body_text());
        }
        "pop-toggle" => {
            let id = args.get(2).expect("usage: aegis-ctl pop-toggle <pop_id> <true|false>");
            let healthy = args.get(3).expect("usage: aegis-ctl pop-toggle <pop_id> <true|false>");
            let r = http_request(
                dash_addr,
                "GET",
                &format!("/api/toggle-pop?id={id}&healthy={healthy}"),
                &[],
                &[],
            )
            .expect("connect dash");
            println!("{}", r.body_text());
        }
        "dns-query" => {
            let host = args.get(2).map(|s| s.as_str()).unwrap_or("app.aegis.local");
            let q = build_query(0x4242, host, QTYPE_A, true);
            let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            sock.send_to(&q, dns_addr).expect("send dns");
            let mut buf = [0u8; 1024];
            let (n, _) = sock.recv_from(&mut buf).expect("recv dns");
            let dec = decode_response(&buf[..n]).expect("decode dns");
            println!("DNS response for {host} (rcode={}, AA={}):", dec.rcode, dec.authoritative);
            for a in &dec.answers {
                if a.rtype == QTYPE_A && a.rdata.len() == 4 {
                    println!(
                        "  A     {} TTL={} -> {}.{}.{}.{}",
                        a.name, a.ttl, a.rdata[0], a.rdata[1], a.rdata[2], a.rdata[3]
                    );
                } else if a.rtype == QTYPE_RRSIG {
                    println!(
                        "  RRSIG {} TTL={} ({} bytes Ed25519 DNSSEC signature)",
                        a.name,
                        a.ttl,
                        a.rdata.len()
                    );
                }
            }
        }
        _ => {
            println!("aegis-ctl — Control CLI for RedeemedAegis: future-proof infrastructure");
            println!("  aegis-ctl status");
            println!("  aegis-ctl purge-all");
            println!("  aegis-ctl purge-tag <tag>");
            println!("  aegis-ctl kv-put <key> <val>");
            println!("  aegis-ctl pop-toggle <iad-01|lhr-01|nrt-01> <true|false>");
            println!("  aegis-ctl dns-query <host>");
        }
    }
}
