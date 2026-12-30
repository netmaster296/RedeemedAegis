//! `aegis-origin`: Self-Healing Outbound-Only Zero-Trust Origin Connector
//! (`cloudflared` Competitor).
//!
//! Runs alongside your real web server(s) and/or static website folders
//! (e.g. `guerrillacite.com`, `billing.guerrillacite.com`, `guerrillalawfare.legal`).
//! Opens **ZERO inbound ports** on the origin server — dials outbound over UDP to one
//! or more `aegis-pop` nodes using mutually authenticated `newnet` identities,
//! `Noise_IK`, forward-secret Hybrid PQ-PSK ratchets, RFC 6479 anti-replay,
//! selective `PT_NACK` recovery, and automatic `PT_PING`/`PT_PONG` supervision!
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
use aegis_edge::origin_proxy::{
    parse_upstream_target, OriginRouteTarget, OriginVhostRouter,
};
use aegis_tunnel::{SupervisedOriginHandle, TunnelHttpRequest, TunnelHttpResponse, TunnelKeypair};

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn build_target(
    static_dir: &str,
    upstream_http: &str,
    timeout_secs: u64,
) -> Result<OriginRouteTarget, String> {
    if !static_dir.is_empty() {
        Ok(OriginRouteTarget::StaticDir(PathBuf::from(static_dir)))
    } else if !upstream_http.is_empty() {
        let (addr, host) = parse_upstream_target(upstream_http)?;
        Ok(OriginRouteTarget::UpstreamHttp {
            addr,
            host,
            timeout: Duration::from_secs(timeout_secs.max(1)),
        })
    } else {
        Err("route must specify either static_dir or upstream_http".into())
    }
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

    let default_target = if !cfg.static_dir.is_empty() || !cfg.upstream_http.is_empty() {
        Some(
            build_target(
                &cfg.static_dir,
                &cfg.upstream_http,
                cfg.upstream_timeout_secs,
            )
            .expect("invalid default origin target"),
        )
    } else {
        None
    };

    if default_target.is_none() && cfg.vhosts.is_empty() {
        eprintln!(
            "Config must set upstream_http, static_dir, or at least one [vhost.<host>] section."
        );
        std::process::exit(1);
    }

    let mut router = OriginVhostRouter::new(default_target);
    for vh in &cfg.vhosts {
        let tgt = build_target(&vh.static_dir, &vh.upstream_http, vh.upstream_timeout_secs)
            .unwrap_or_else(|e| panic!("invalid [vhost.{}]: {e}", vh.host));
        router.add_route(&vh.host, tgt.clone());
        for al in &vh.aliases {
            router.add_route(al, tgt.clone());
        }
    }
    let router = Arc::new(router);
    let handler: Arc<dyn Fn(TunnelHttpRequest) -> TunnelHttpResponse + Send + Sync> =
        Arc::new(move |req| router.handle(req));

    println!("=========================================================================");
    println!("  REDEEMEDAEGIS SELF-HEALING HIDDEN ORIGIN CONNECTOR (`aegis-origin`)");
    println!("=========================================================================");
    println!("  Origin ID       : {}", cfg.origin_id);
    println!("  newnet NodeId   : {}", origin_ident.node_id);
    println!("  X25519 Pubkey   : {}", hex::encode(origin_ident.x25519_pub()));
    println!("  Inbound Ports   : ZERO (outbound-only Noise_IK + Forward PQ-PSK UDP)");
    println!("  Watchdog        : Encrypted PT_PING every 2s / auto re-handshake at 6s");
    if !cfg.vhosts.is_empty() {
        println!("  Vhost Routes    : {}", cfg.vhosts.len());
        for vh in &cfg.vhosts {
            let desc = if !vh.static_dir.is_empty() {
                format!("static({})", vh.static_dir)
            } else {
                format!("upstream({})", vh.upstream_http)
            };
            let aliases = if vh.aliases.is_empty() {
                String::new()
            } else {
                format!(" (+{})", vh.aliases.join(", "))
            };
            println!("    - {}{} => {}", vh.host, aliases, desc);
        }
    } else if !cfg.static_dir.is_empty() {
        println!("  Mode            : Static Site Directory ({})", cfg.static_dir);
    } else {
        println!("  Mode            : Upstream HTTP Reverse Proxy -> {}", cfg.upstream_http);
    }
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

        let sup = SupervisedOriginHandle::spawn(
            &cfg.origin_id,
            edge_addr,
            origin_kp.clone(),
            edge_pub,
            pq_psk,
            Duration::from_secs(2),
            Duration::from_secs(6),
            true,
            move |req| h(req),
        );
        handles.push(sup);
    }

    println!("Supervised origin tunnels running (set-and-forget). Press Ctrl+C to stop.");
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}
