//! `aegis-cluster`: Launch the complete local multi-PoP Aegis-Edge Cloud
//! ($0 spend, 100% `127.0.0.1`).
//!
//! Usage:
//!   aegis-cluster [--edge-port 8080] [--dns-port 5353] [--dash-port 8888] [--smoke-test]

#![forbid(unsafe_code)]

use std::net::{SocketAddr, UdpSocket};
use std::thread;
use std::time::Duration;

use aegis_dns::{base64url_encode, build_query, decode_response, verify_response_rrsig, QTYPE_A, RCODE_NOERROR};
use aegis_edge::cluster::{AegisCluster, ClusterConfig};
use aegis_edge::dashboard::DashboardServer;
use aegis_edge::http_client::{http_request, send_raw_http};
use aegis_tunnel::GossipOp;

fn parse_arg_u16(args: &[String], flag: &str, default: u16) -> u16 {
    args.windows(2)
        .find(|w| w[0] == flag)
        .and_then(|w| w[1].parse::<u16>().ok())
        .unwrap_or(default)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let smoke_test = args.iter().any(|a| a == "--smoke-test");

    let edge_port = if smoke_test { 0 } else { parse_arg_u16(&args, "--edge-port", 8080) };
    let dns_port = if smoke_test { 0 } else { parse_arg_u16(&args, "--dns-port", 5353) };
    let dash_port = if smoke_test { 0 } else { parse_arg_u16(&args, "--dash-port", 8888) };

    let mut cfg = ClusterConfig::default();
    cfg.edge_bind = SocketAddr::from(([127, 0, 0, 1], edge_port));
    cfg.dns_bind = SocketAddr::from(([127, 0, 0, 1], dns_port));

    let cluster = AegisCluster::start(cfg).expect("failed to start Aegis-Edge cluster");
    let dash = DashboardServer::spawn(
        SocketAddr::from(([127, 0, 0, 1], dash_port)),
        cluster.clone(),
    )
    .expect("failed to start NOC dashboard");

    println!("=========================================================================");
    println!("  REDEEMEDAEGIS // FUTURE-PROOF INFRASTRUCTURE ($0 LOCAL EDGE CLOUD)");
    println!("=========================================================================");
    println!("  ASM Backend     : {}", aegis_asm::active_backend());
    println!("  Anycast Edge    : http://{}", cluster.edge_addr);
    println!("  NOC Dashboard   : http://{}", dash.listen_addr);
    println!("  DNS (UDP/DNSSEC): {}", cluster.dns_addr);
    println!("  DoH (RFC 8484)  : http://{}/dns-query", cluster.edge_addr);
    for p in &cluster.pops {
        println!(
            "  Edge PoP {:<7}: region={:<12} http={} tunnel(UDP)={} gossip(UDP)={}",
            p.pop_id, p.region, p.http_addr, p.tunnel.local_addr, p.gossip_addr
        );
    }
    println!("  Hidden Origins  : origin-alpha, origin-beta (outbound-only Noise_IK + PQ-PSK)");
    println!("=========================================================================");

    if smoke_test {
        run_smoke_test(&cluster, dash.listen_addr);
        dash.stop();
        cluster.stop();
        println!("SMOKE TEST: ALL CHECKS PASSED (exit 0)");
        return;
    }

    println!("Cluster running locally on 127.0.0.1. Press Ctrl+C to stop.");
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}

fn run_smoke_test(cluster: &AegisCluster, dash_addr: SocketAddr) {
    let edge = cluster.edge_addr;

    // 1. Hidden Origin + Cache MISS -> HIT
    let r1 = http_request(edge, "GET", "/api/catalog", &[("X-Flow-Key", "smoke-1")], &[]).unwrap();
    assert_eq!(r1.status, 200);
    assert_eq!(r1.header("x-aegis-cache"), Some("MISS"));
    let r2 = http_request(edge, "GET", "/api/catalog", &[("X-Flow-Key", "smoke-1")], &[]).unwrap();
    assert_eq!(r2.status, 200);
    assert_eq!(r2.header("x-aegis-cache"), Some("HIT"));
    println!("  [PASS] Zero-Trust Origin Tunnel + Edge Cache MISS -> HIT");

    // 2. Workers Zero-Origin Edge Compute
    let rw = http_request(edge, "GET", "/edge/hello", &[], &[]).unwrap();
    assert_eq!(rw.status, 200);
    assert!(rw.body_text().contains("aegis-workers"));
    println!("  [PASS] Sandboxed Aegis-Workers Edge Isolate (/edge/hello)");

    // 3. AVX2 WAF + Anti-Smuggling Defense
    let r_sqli = http_request(edge, "GET", "/u?id=1%20UNION%20SELECT%201", &[("X-Aegis-Client-IP", "198.51.100.1")], &[]).unwrap();
    assert_eq!(r_sqli.status, 403);
    let r_smug = send_raw_http(
        edge,
        b"POST / HTTP/1.1\r\nHost: edge.aegis.local\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        Duration::from_secs(2),
    ).unwrap();
    assert_eq!(r_smug.status, 400);
    println!("  [PASS] AVX2 WAF SQLi Block (403) + Anti-Smuggling Reject (400)");

    // 4. Authenticated Wegman-Carter M127 Global Cache Purge
    cluster.broadcast_gossip(GossipOp::PurgeTag("catalog".into()));
    thread::sleep(Duration::from_millis(80));
    let r3 = http_request(edge, "GET", "/api/catalog", &[("X-Flow-Key", "smoke-1")], &[]).unwrap();
    assert_eq!(r3.header("x-aegis-cache"), Some("MISS"));
    println!("  [PASS] Wegman-Carter M127 Authenticated Global Purge (HIT -> MISS)");

    // 5. Live UDP DNS + DoH + Ed25519 DNSSEC RRSIG Verification
    let q = build_query(0xCAFE, "app.aegis.local", QTYPE_A, true);
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    udp.send_to(&q, cluster.dns_addr).unwrap();
    let mut buf = [0u8; 1024];
    let (n, _) = udp.recv_from(&mut buf).unwrap();
    assert!(verify_response_rrsig(&buf[..n], &cluster.dns_engine.verifying_key()).unwrap());

    let doh_path = format!("/dns-query?dns={}", base64url_encode(&q));
    let doh_r = http_request(edge, "GET", &doh_path, &[], &[]).unwrap();
    assert_eq!(doh_r.status, 200);
    assert_eq!(decode_response(&doh_r.body).unwrap().rcode, RCODE_NOERROR);
    assert!(verify_response_rrsig(&doh_r.body, &cluster.dns_engine.verifying_key()).unwrap());
    println!("  [PASS] Live UDP DNS + DoH (RFC 8484) + Ed25519 DNSSEC RRSIG Verified");

    // 6. Live Maglev Anycast Failover (Kill iad-01 -> zero failed requests!)
    assert!(cluster.set_pop_healthy("iad-01", false));
    thread::sleep(Duration::from_millis(60));
    let r_fail = http_request(edge, "GET", "/api/catalog", &[("X-Force-PoP", "iad-01")], &[]).unwrap();
    assert_eq!(r_fail.status, 200);
    assert!(!r_fail.header("x-aegis-pop").unwrap_or("").starts_with("iad-01"));
    cluster.set_pop_healthy("iad-01", true);
    println!("  [PASS] Maglev Anycast PoP Failover (iad-01 drained -> rerouted seamlessly)");

    // 7. Embedded NOC Dashboard API Check
    let rd = http_request(dash_addr, "GET", "/api/status", &[], &[]).unwrap();
    assert_eq!(rd.status, 200);
    assert!(rd.body_text().contains("asm_backend"));
    println!("  [PASS] Embedded Local NOC Dashboard & REST API (200 OK)");
}
