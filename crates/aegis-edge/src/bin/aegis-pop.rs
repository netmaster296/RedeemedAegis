//! `aegis-pop`: Standalone Production Edge Point-of-Presence Daemon for RedeemedAegis.
//!
//! Serves real multi-domain public websites (e.g. `guerrillacite.com`,
//! `billing.guerrillacite.com`, `downloads.guerrillacite.com`, `guerillacite.com`,
//! `guerrillalawfare.legal`, `guerillalawfare.legal`) with:
//! - Native **TLS 1.3 (`rustls`) HTTPS** on `:443` with multi-domain **SNI** and
//!   automatic zero-downtime Let's Encrypt certificate hot-reloading
//! - Port `:80` **ACME HTTP-01** responder + automatic `301` HTTPS redirect
//! - **Per-Host Virtual Routing**: hidden `newnet` origins, direct zero-RAM
//!   large-file streaming (`Range`/`206` for 1.42 GB installers), and `301` redirects
//! - **HTTP/1.1 Keep-Alive**, AVX2 WAF + CIDR DSL, DDoS shield, Singleflight Cache
//! - Optional **Authoritative UDP/TCP DNS + DoH + Ed25519 DNSSEC**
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
use std::time::{Duration, SystemTime};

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
        decode_hex_32(&cfg.gossip_secret_hex, "gossip_secret_hex")
            .expect("invalid gossip_secret_hex")
    };

    let allowed_origins = cfg
        .parsed_allowed_origins()
        .expect("parse [origins] x25519 keys");

    // 1) Optional Authoritative DNS + Ed25519 DNSSEC (skipped when dns_udp_bind is empty,
    //    e.g. when using Porkbun Free DNS externally)
    let dns = Arc::new(DnsEngine::new(&cfg.domain));
    cfg.populate_dns(&dns).expect("populate DNS zone");
    let dns_srv = if !cfg.dns_udp_bind.is_empty() {
        let dns_udp: SocketAddr = cfg.dns_udp_bind.parse().expect("invalid dns_udp_bind");
        let dns_tcp: Option<SocketAddr> = if cfg.dns_tcp_bind.is_empty() {
            None
        } else {
            Some(cfg.dns_tcp_bind.parse().expect("invalid dns_tcp_bind"))
        };
        Some(
            DnsServerHandle::spawn(Arc::clone(&dns), dns_udp, dns_tcp)
                .expect("bind authoritative DNS server"),
        )
    } else {
        None
    };

    // 2) Edge PoP Core + Zero-Trust Tunnel Listener + Multi-Vhost Table
    let mut shield_cfg = ShieldConfig::default();
    shield_cfg.per_ip_rps = cfg.per_ip_rps;
    shield_cfg.per_ip_burst = cfg.per_ip_burst;
    shield_cfg.under_attack_mode = cfg.under_attack_mode;
    shield_cfg.challenge_ttl_secs = cfg.challenge_ttl_secs;
    shield_cfg.challenge_pow_bits = cfg.challenge_pow_bits;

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
    pop.set_worker_enabled(cfg.enable_default_worker);
    pop.set_origin_timeout_secs(cfg.origin_timeout_secs);
    pop.set_expose_debug_headers(cfg.expose_debug_headers);
    pop.set_doh_enabled(cfg.enable_doh && dns.has_loaded_zone());
    let reject_unknown = cfg
        .reject_unknown_hosts
        .unwrap_or(!cfg.vhosts.is_empty());
    pop.set_reject_unknown_hosts(reject_unknown);
    pop.waf.set_mode(cfg.parsed_waf_mode());
    for rule in cfg.parsed_custom_rules().expect("parse custom WAF rules") {
        pop.waf.add_custom_rule(rule);
    }
    for vh in &cfg.vhosts {
        pop.add_vhost(vh.clone());
    }

    // 3) Native TLS 1.3 (`rustls`) HTTPS Listener + Multi-Domain SNI + Automatic Hot-Reloader
    let https_bind: SocketAddr = cfg.https_bind.parse().expect("invalid https_bind");
    let tls_mgr = if !cfg.cert_pem.is_empty()
        && !cfg.key_pem.is_empty()
        && Path::new(&cfg.cert_pem).exists()
    {
        Arc::new(
            TlsManager::from_pem_files(Path::new(&cfg.cert_pem), Path::new(&cfg.key_pem))
                .expect("load TLS PEM cert/key"),
        )
    } else if cfg.auto_self_signed {
        let mut san_domains = vec![cfg.domain.clone(), format!("www.{}", cfg.domain)];
        for vh in &cfg.vhosts {
            if !san_domains.contains(&vh.host) {
                san_domains.push(vh.host.clone());
            }
            for al in &vh.aliases {
                if !san_domains.contains(al) {
                    san_domains.push(al.clone());
                }
            }
        }
        let (mgr, _, _) = TlsManager::generate_self_signed(&san_domains)
            .expect("generate self-signed TLS cert");
        Arc::new(mgr)
    } else {
        panic!("TLS cert/key missing and auto_self_signed = false");
    };

    for sni in &cfg.sni_certs {
        if Path::new(&sni.cert_pem).exists() && Path::new(&sni.key_pem).exists() {
            tls_mgr
                .add_sni_cert_from_pem_files(
                    &sni.hostnames,
                    Path::new(&sni.cert_pem),
                    Path::new(&sni.key_pem),
                )
                .unwrap_or_else(|e| panic!("load SNI cert for {:?}: {e}", sni.hostnames));
        } else {
            eprintln!(
                "[TLS] Warning: SNI cert for {:?} not found yet ({}) — will hot-load when created",
                sni.hostnames, sni.cert_pem
            );
        }
    }

    let https_addr = pop
        .attach_tls_listener(https_bind, Arc::clone(&tls_mgr))
        .expect("bind TLS 1.3 HTTPS listener");

    // Watch primary cert + all SNI cert PEM mtimes every 60s for zero-downtime `certbot renew`
    {
        let primary_cert = if !cfg.cert_pem.is_empty() && !cfg.key_pem.is_empty() {
            Some((PathBuf::from(&cfg.cert_pem), PathBuf::from(&cfg.key_pem)))
        } else {
            None
        };
        let sni_list = cfg.sni_certs.clone();
        if primary_cert.is_some() || !sni_list.is_empty() {
            let tls_w = Arc::clone(&tls_mgr);
            thread::spawn(move || {
                let mut last_primary: Option<SystemTime> = primary_cert
                    .as_ref()
                    .and_then(|(c, _)| fs::metadata(c).and_then(|m| m.modified()).ok());
                let mut last_sni: Vec<Option<SystemTime>> = sni_list
                    .iter()
                    .map(|s| fs::metadata(&s.cert_pem).and_then(|m| m.modified()).ok())
                    .collect();
                loop {
                    thread::sleep(Duration::from_secs(60));
                    if let Some((ref cp, ref kp)) = primary_cert {
                        let cur = fs::metadata(cp).and_then(|m| m.modified()).ok();
                        if cur.is_some() && cur != last_primary {
                            match tls_w.reload_from_pem_files(cp, kp) {
                                Ok(()) => {
                                    println!(
                                        "[TLS] Hot-reloaded renewed default cert from {}",
                                        cp.display()
                                    );
                                    last_primary = cur;
                                }
                                Err(e) => eprintln!("[TLS] Default cert reload failed: {e}"),
                            }
                        }
                    }
                    for (idx, sni) in sni_list.iter().enumerate() {
                        let cp = Path::new(&sni.cert_pem);
                        let kp = Path::new(&sni.key_pem);
                        let cur = fs::metadata(cp).and_then(|m| m.modified()).ok();
                        if cur.is_some() && cur != last_sni[idx] {
                            match tls_w.add_sni_cert_from_pem_files(&sni.hostnames, cp, kp) {
                                Ok(()) => {
                                    println!(
                                        "[TLS] Hot-reloaded SNI cert for {:?} from {}",
                                        sni.hostnames, sni.cert_pem
                                    );
                                    last_sni[idx] = cur;
                                }
                                Err(e) => eprintln!(
                                    "[TLS] SNI cert reload failed for {:?}: {e}",
                                    sni.hostnames
                                ),
                            }
                        }
                    }
                }
            });
        }
    }

    // 4) Port :80 ACME HTTP-01 Responder + Automatic HTTPS 301 Redirector
    let acme_srv = if !cfg.http_bind.is_empty() {
        let http_bind: SocketAddr = cfg.http_bind.parse().expect("invalid http_bind");
        let acme_root = if cfg.acme_webroot.is_empty() {
            None
        } else {
            Some(PathBuf::from(&cfg.acme_webroot))
        };
        Some(
            AcmeHttpRedirectServer::spawn(http_bind, https_addr.port(), acme_root)
                .expect("bind HTTP ACME/redirect listener"),
        )
    } else {
        None
    };

    println!("=========================================================================");
    println!("  REDEEMEDAEGIS PRODUCTION EDGE PoP // {}", cfg.domain);
    println!("=========================================================================");
    println!("  PoP ID          : {} ({})", cfg.pop_id, cfg.region);
    println!("  newnet NodeId   : {}", pop_ident.node_id);
    println!("  X25519 Pubkey   : {}", hex::encode(pop_ident.x25519_pub()));
    println!("  ASM Backend     : {}", aegis_asm::active_backend());
    println!("  HTTPS (TLS 1.3) : https://{} (SNI certs: {})", https_addr, cfg.sni_certs.len());
    if let Some(ref acme) = acme_srv {
        println!("  HTTP / ACME-01  : http://{} -> 301 HTTPS", acme.listen_addr);
    }
    println!(
        "  Origin Tunnel   : udp://{} (Noise_IK + Forward PQ-PSK + PT_NACK)",
        pop.tunnel.local_addr
    );
    if let Some(ref ds) = dns_srv {
        println!("  AuthoritativeDNS: udp://{} (Ed25519 DNSSEC)", ds.udp_addr);
    } else {
        println!("  AuthoritativeDNS: disabled (external DNS e.g. Porkbun)");
    }
    println!(
        "  Hardening       : debug_headers={} doh={} health=hmac-gated challenge_pow={}b/{}s",
        cfg.expose_debug_headers,
        cfg.enable_doh && dns.has_loaded_zone(),
        cfg.challenge_pow_bits,
        cfg.challenge_ttl_secs
    );
    if !cfg.vhosts.is_empty() {
        println!("  Virtual Hosts   : {}", cfg.vhosts.len());
        for vh in &cfg.vhosts {
            let mode = if let Some(ref r) = vh.redirect {
                format!("redirect({}) -> {}", vh.redirect_status, r)
            } else if let Some(ref s) = vh.static_dir {
                format!("direct-stream({})", s)
            } else {
                format!(
                    "origin({}, cache={})",
                    vh.origin.as_deref().unwrap_or("maglev-pool"),
                    vh.cache
                )
            };
            let aliases = if vh.aliases.is_empty() {
                String::new()
            } else {
                format!(" (+{})", vh.aliases.join(", "))
            };
            println!("    - {}{} => {}", vh.host, aliases, mode);
        }
    }
    println!("=========================================================================");
    println!("Waiting for outbound aegis-origin tunnel connections... (Ctrl+C to stop)");

    loop {
        thread::sleep(Duration::from_secs(60));
    }
}
