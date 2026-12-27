//! `aegis-pop`: Standalone Production Edge Point-of-Presence Daemon for RedeemedAegis.
//!
//! Serves real public websites (e.g. `guerrillacite.com`) with:
//! - Native **TLS 1.3 (`rustls`) HTTPS** on `:443` with automatic zero-downtime
//!   Let's Encrypt certificate hot-reloading (`fullchain.pem` mtime watcher)
//! - Port `:80` **ACME HTTP-01** responder + automatic `301` HTTPS redirect
//! - **HTTP/1.1 Keep-Alive**, AVX2 WAF + CIDR DSL, DDoS shield, Singleflight Cache
//! - **Authoritative UDP/TCP DNS + DoH + Ed25519 DNSSEC**
//! - Outbound-only **Zero-Trust `newnet` / `AGT2` UDP Origin Tunnel** (`:7443`)
//!
//! Usage:
//!   aegis-pop --config ./guerrillacite/aegis-pop.toml

#![forbid(unsafe_code)]

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use aegis_ddos::ShieldConfig;
use aegis_dns::{DnsEngine, DnsServerHandle};
use aegis_edge::config::{decode_hex_32, load_or_create_identity, PopConfig};
use aegis_edge::pop::EdgePop;
use aegis_edge::tls::{AcmeHttpRedirectServer, TlsManager};
use aegis_tunnel::TunnelKeypair;
use rand::RngCore;

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cfg_path = arg_val(&args, "--config").unwrap_or_else(|| "aegis-pop.toml".into());
    let cfg = PopConfig::from_file(Path::new(&cfg_path)).unwrap_or_else(|e| {
        eprintln!("Failed to load {cfg_path}: {e}");
        eprintln!("Tip: Generate a ready-to-run site bundle first:");
        eprintln!("  aegis-ctl init-site guerrillacite.com 127.0.0.1 http://127.0.0.1:3000 ./guerrillacite");
        std::process::exit(1);
    });

    let pop_ident = load_or_create_identity(&cfg.pop_id, Path::new(&cfg.pop_key_file))
        .expect("load/create pop newnet identity");
    let pop_kp = TunnelKeypair::from_newnet_identity(&pop_ident);

    let pq_psk = if cfg.pq_psk_hex.is_empty() {
        let mut k = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut k);
        k
    } else {
        decode_hex_32(&cfg.pq_psk_hex, "pq_psk_hex").expect("invalid pq_psk_hex")
    };
    let gossip_secret = if cfg.gossip_secret_hex.is_empty() {
        let mut k = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut k);
        k
    } else {
        decode_hex_32(&cfg.gossip_secret_hex, "gossip_secret_hex").expect("invalid gossip_secret_hex")
    };

    let allowed_origins = cfg
        .parsed_allowed_origins()
        .expect("parse [origins] x25519 keys");

    // 1) Authoritative DNS + Ed25519 DNSSEC
    let dns = Arc::new(DnsEngine::new(&cfg.domain));
    cfg.populate_dns(&dns).expect("populate DNS zone");
    let dns_udp: SocketAddr = cfg.dns_udp_bind.parse().expect("invalid dns_udp_bind");
    let dns_tcp: Option<SocketAddr> = if cfg.dns_tcp_bind.is_empty() {
        None
    } else {
        Some(cfg.dns_tcp_bind.parse().expect("invalid dns_tcp_bind"))
    };
    let dns_srv = DnsServerHandle::spawn(Arc::clone(&dns), dns_udp, dns_tcp)
        .expect("bind authoritative DNS server");

    // 2) Edge PoP Core + Zero-Trust Tunnel Listener
    let mut shield_cfg = ShieldConfig::default();
    shield_cfg.per_ip_rps = cfg.per_ip_rps;
    shield_cfg.per_ip_burst = cfg.per_ip_burst;
    shield_cfg.under_attack_mode = cfg.under_attack_mode;

    let tunnel_bind: SocketAddr = cfg.tunnel_bind.parse().expect("invalid tunnel_bind");
    let pop = EdgePop::spawn_with_binds(
        &cfg.pop_id,
        &pop_ident.node_id,
        &cfg.region,
        "127.0.0.1:0".parse().unwrap(),
        tunnel_bind,
        "127.0.0.1:0".parse().unwrap(),
        pop_kp,
        allowed_origins,
        pq_psk,
        gossip_secret,
        Arc::clone(&dns),
        shield_cfg,
        cfg.trust_client_ip_headers,
    )
    .expect("spawn EdgePop");

    pop.set_access_logging(true);
    pop.waf.set_mode(cfg.parsed_waf_mode());
    for rule in cfg.parsed_custom_rules().expect("parse custom WAF rules") {
        pop.waf.add_custom_rule(rule);
    }

    // 3) Native TLS 1.3 (`rustls`) HTTPS Listener + Automatic Cert Hot-Reloader
    let https_bind: SocketAddr = cfg.https_bind.parse().expect("invalid https_bind");
    let tls_mgr = if !cfg.cert_pem.is_empty() && !cfg.key_pem.is_empty() && Path::new(&cfg.cert_pem).exists() {
        Arc::new(
            TlsManager::from_pem_files(Path::new(&cfg.cert_pem), Path::new(&cfg.key_pem))
                .expect("load TLS PEM cert/key"),
        )
    } else if cfg.auto_self_signed {
        let (mgr, _, _) = TlsManager::generate_self_signed(&[
            cfg.domain.clone(),
            format!("www.{}", cfg.domain),
        ])
        .expect("generate self-signed TLS cert");
        Arc::new(mgr)
    } else {
        panic!("TLS cert/key missing and auto_self_signed = false");
    };

    let https_addr = pop
        .attach_tls_listener(https_bind, Arc::clone(&tls_mgr))
        .expect("bind TLS 1.3 HTTPS listener");

    // Watch cert PEM mtime every 60s for zero-downtime `certbot renew` hot-reload
    if !cfg.cert_pem.is_empty() && !cfg.key_pem.is_empty() {
        let cert_p = PathBuf::from(&cfg.cert_pem);
        let key_p = PathBuf::from(&cfg.key_pem);
        let tls_w = Arc::clone(&tls_mgr);
        thread::spawn(move || {
            let mut last_mod = fs::metadata(&cert_p).and_then(|m| m.modified()).ok();
            loop {
                thread::sleep(Duration::from_secs(60));
                let cur_mod = fs::metadata(&cert_p).and_then(|m| m.modified()).ok();
                if cur_mod.is_some() && cur_mod != last_mod {
                    match tls_w.reload_from_pem_files(&cert_p, &key_p) {
                        Ok(()) => {
                            println!("[TLS] Hot-reloaded renewed certificate from {}", cert_p.display());
                            last_mod = cur_mod;
                        }
                        Err(e) => eprintln!("[TLS] Cert reload failed: {e}"),
                    }
                }
            }
        });
    }

    // 4) Port :80 ACME HTTP-01 Responder + Automatic HTTPS 301 Redirector
    let http_bind: SocketAddr = cfg.http_bind.parse().expect("invalid http_bind");
    let acme_root = if cfg.acme_webroot.is_empty() {
        None
    } else {
        Some(PathBuf::from(&cfg.acme_webroot))
    };
    let acme_srv = AcmeHttpRedirectServer::spawn(http_bind, https_addr.port(), acme_root)
        .expect("bind HTTP ACME/redirect listener");

    println!("=========================================================================");
    println!("  REDEEMEDAEGIS PRODUCTION EDGE PoP // {}", cfg.domain);
    println!("=========================================================================");
    println!("  PoP ID          : {} ({})", cfg.pop_id, cfg.region);
    println!("  newnet NodeId   : {}", pop_ident.node_id);
    println!("  X25519 Pubkey   : {}", hex::encode(pop_ident.x25519_pub()));
    println!("  ASM Backend     : {}", aegis_asm::active_backend());
    println!("  HTTPS (TLS 1.3) : https://{}", https_addr);
    println!("  HTTP / ACME-01  : http://{} -> 301 HTTPS", acme_srv.listen_addr);
    println!("  Origin Tunnel   : udp://{} (Noise_IK + Forward PQ-PSK + Anti-Replay)", pop.tunnel.local_addr);
    println!("  AuthoritativeDNS: udp://{} (Ed25519 DNSSEC)", dns_srv.udp_addr);
    println!("  DoH (RFC 8484)  : https://{}/dns-query", https_addr);
    println!("=========================================================================");
    println!("Waiting for outbound aegis-origin tunnel connections... (Ctrl+C to stop)");

    loop {
        thread::sleep(Duration::from_secs(60));
    }
}
