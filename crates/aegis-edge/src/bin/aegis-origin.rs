//! `aegis-origin`: Outbound-Only Zero-Trust Origin Connector (`cloudflared` Competitor).
//!
//! Runs alongside your real web server or static website folder (e.g. `guerrillacite.com`).
//! Opens **ZERO inbound ports** on the origin server — dials outbound over UDP to one
//! or more `aegis-pop` nodes using mutually authenticated `newnet` identities,
//! `Noise_IK`, forward-secret Hybrid PQ-PSK ratchets, and RFC 6479 anti-replay.
//!
//! Usage:
//!   aegis-origin --config ./guerrillacite/aegis-origin.toml

#![forbid(unsafe_code)]

use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use aegis_edge::config::{decode_hex_32, load_or_create_identity, OriginConfig};
use aegis_edge::origin_proxy::{forward_to_upstream_http, parse_upstream_target, serve_static_dir};
use aegis_tunnel::{TunnelHttpRequest, TunnelHttpResponse, TunnelKeypair, TunnelOriginHandle};

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cfg_path = arg_val(&args, "--config").unwrap_or_else(|| "aegis-origin.toml".into());
    let cfg = OriginConfig::from_file(Path::new(&cfg_path)).unwrap_or_else(|e| {
        eprintln!("Failed to load {cfg_path}: {e}");
        std::process::exit(1);
    });

    if cfg.edge_tunnel_addrs.is_empty()
        || cfg.edge_tunnel_addrs.len() != cfg.edge_public_keys_hex.len()
    {
        eprintln!("Config must specify matching edge_tunnel_addr and edge_public_key_hex pairs.");
        std::process::exit(1);
    }

    let origin_ident = load_or_create_identity(&cfg.origin_id, Path::new(&cfg.origin_key_file))
        .expect("load/create origin newnet identity");
    let origin_kp = TunnelKeypair::from_newnet_identity(&origin_ident);
    let pq_psk = decode_hex_32(&cfg.pq_psk_hex, "pq_psk_hex").expect("invalid pq_psk_hex");

    let handler: Arc<dyn Fn(TunnelHttpRequest) -> TunnelHttpResponse + Send + Sync> =
        if !cfg.static_dir.is_empty() {
            let root = PathBuf::from(&cfg.static_dir);
            println!("  Mode            : Static Site Directory ({})", root.display());
            Arc::new(move |req| serve_static_dir(&root, req))
        } else if !cfg.upstream_http.is_empty() {
            let (addr, host) = parse_upstream_target(&cfg.upstream_http)
                .expect("resolve upstream_http");
            println!("  Mode            : Upstream HTTP Reverse Proxy -> http://{host} ({addr})");
            Arc::new(move |req| forward_to_upstream_http(addr, &host, req, Duration::from_secs(10)))
        } else {
            eprintln!("Config must set either upstream_http = \"http://127.0.0.1:3000\" or static_dir = \"./public\"");
            std::process::exit(1);
        };

    println!("=========================================================================");
    println!("  REDEEMEDAEGIS HIDDEN ORIGIN CONNECTOR (`aegis-origin`)");
    println!("=========================================================================");
    println!("  Origin ID       : {}", cfg.origin_id);
    println!("  newnet NodeId   : {}", origin_ident.node_id);
    println!("  X25519 Pubkey   : {}", hex::encode(origin_ident.x25519_pub()));
    println!("  Inbound Ports   : ZERO (outbound-only Noise_IK + Forward PQ-PSK UDP)");
    println!("=========================================================================");

    let mut handles = Vec::new();
    for (addr_s, pub_hex) in cfg
        .edge_tunnel_addrs
        .iter()
        .zip(cfg.edge_public_keys_hex.iter())
    {
        let edge_addr = addr_s
            .to_socket_addrs()
            .expect("resolve edge_tunnel_addr")
            .next()
            .expect("edge socket addr");
        let edge_pub = decode_hex_32(pub_hex, "edge_public_key_hex").expect("edge pubkey");
        let h = Arc::clone(&handler);

        // Retry outbound handshake until edge PoP is reachable
        let conn = loop {
            match TunnelOriginHandle::connect(
                &cfg.origin_id,
                edge_addr,
                origin_kp.clone(),
                edge_pub,
                pq_psk,
                {
                    let hc = Arc::clone(&h);
                    move |req| hc(req)
                },
            ) {
                Ok(c) => break c,
                Err(e) => {
                    eprintln!("  [WAIT] Dialing edge PoP {edge_addr} failed ({e}); retrying in 2s...");
                    thread::sleep(Duration::from_secs(2));
                }
            }
        };
        println!("  [CONNECTED] Encrypted Zero-Trust Tunnel established to PoP {edge_addr}");
        handles.push(conn);
    }

    println!("Origin tunnel online. Press Ctrl+C to disconnect.");
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}
