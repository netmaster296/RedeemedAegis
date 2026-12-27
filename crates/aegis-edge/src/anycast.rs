//! Maglev Anycast Front-Door Router (Local BGP Anycast ECMP Simulation).
//!
//! Routes incoming client TCP traffic across all healthy local PoPs using
//! Google/Cloudflare Maglev consistent hashing (`M = 65537`), continuously
//! monitors PoP health, updates the authoritative DNS Anycast targets, and
//! fails over instantaneously when a PoP goes offline!

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use aegis_dns::DnsEngine;
use aegis_tunnel::MaglevRing;

use crate::pop::EdgePop;

pub struct AnycastRouter {
    pub listen_addr: SocketAddr,
    pops: Arc<HashMap<String, Arc<EdgePop>>>,
    ring: Arc<RwLock<MaglevRing>>,
    routed_total: Arc<AtomicU64>,
    failovers: Arc<AtomicU64>,
    shutdown: Arc<AtomicBool>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl AnycastRouter {
    pub fn spawn(
        bind_addr: SocketAddr,
        pop_list: Vec<Arc<EdgePop>>,
        dns: Arc<DnsEngine>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(bind_addr)?;
        let listen_addr = listener.local_addr()?;

        let mut map = HashMap::new();
        let mut initial_ids = Vec::new();
        for p in pop_list {
            if p.is_healthy() {
                initial_ids.push(p.pop_id.clone());
            }
            map.insert(p.pop_id.clone(), p);
        }
        let pops = Arc::new(map);
        let ring = Arc::new(RwLock::new(MaglevRing::new(initial_ids)));
        let routed_total = Arc::new(AtomicU64::new(0));
        let failovers = Arc::new(AtomicU64::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::new();

        // 1) Continuous PoP Health Monitor -> keeps MaglevRing + DNS Anycast in sync
        {
            let pops_h = Arc::clone(&pops);
            let ring_h = Arc::clone(&ring);
            let dns_h = Arc::clone(&dns);
            let sd_h = Arc::clone(&shutdown);
            threads.push(thread::spawn(move || {
                while !sd_h.load(Ordering::Relaxed) {
                    let mut healthy_ids = Vec::new();
                    for (id, pop) in pops_h.iter() {
                        let ok = pop.is_healthy();
                        dns_h.set_pop_health(id, ok);
                        if ok {
                            healthy_ids.push(id.clone());
                        }
                    }
                    ring_h.write().unwrap().set_backends(healthy_ids);
                    thread::sleep(Duration::from_millis(25));
                }
            }));
        }

        // 2) TCP Anycast Accept & Maglev Steering Loop (zero-sleep blocking accept)
        {
            let pops_a = Arc::clone(&pops);
            let ring_a = Arc::clone(&ring);
            let routed_a = Arc::clone(&routed_total);
            let fail_a = Arc::clone(&failovers);
            let sd_a = Arc::clone(&shutdown);
            threads.push(thread::spawn(move || {
                while !sd_a.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((client, peer)) => {
                            if sd_a.load(Ordering::Relaxed) {
                                break;
                            }
                            let _ = client.set_nonblocking(false);
                            let _ = client.set_nodelay(true);
                            let pops_c = Arc::clone(&pops_a);
                            let ring_c = Arc::clone(&ring_a);
                            let routed_c = Arc::clone(&routed_a);
                            let fail_c = Arc::clone(&fail_a);
                            thread::spawn(move || {
                                proxy_via_maglev(client, peer, &pops_c, &ring_c, &routed_c, &fail_c);
                            });
                        }
                        Err(_) => {
                            if sd_a.load(Ordering::Relaxed) {
                                break;
                            }
                        }
                    }
                }
            }));
        }

        Ok(Self {
            listen_addr,
            pops,
            ring,
            routed_total,
            failovers,
            shutdown,
            threads,
        })
    }

    pub fn active_backends(&self) -> Vec<String> {
        self.ring.read().unwrap().backends().to_vec()
    }

    pub fn stats(&self) -> (u64, u64) {
        (
            self.routed_total.load(Ordering::Relaxed),
            self.failovers.load(Ordering::Relaxed),
        )
    }

    pub fn force_refresh(&self) {
        let healthy_ids: Vec<String> = self
            .pops
            .iter()
            .filter(|(_, p)| p.is_healthy())
            .map(|(id, _)| id.clone())
            .collect();
        self.ring.write().unwrap().set_backends(healthy_ids);
    }

    pub fn stop(self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect_timeout(&self.listen_addr, Duration::from_millis(50));
        for t in self.threads {
            let _ = t.join();
        }
    }
}

fn proxy_via_maglev(
    mut client: TcpStream,
    peer: SocketAddr,
    pops: &HashMap<String, Arc<EdgePop>>,
    ring: &RwLock<MaglevRing>,
    routed_total: &AtomicU64,
    failovers: &AtomicU64,
) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(3)));

    // Peek initial bytes to support optional deterministic routing header
    // (`X-Flow-Key` / `X-Force-PoP`) while keeping streaming transparent.
    let mut first_buf = [0u8; 4096];
    let n = match client.read(&mut first_buf) {
        Ok(0) | Err(_) => return,
        Ok(n) => n,
    };

    let head_preview = String::from_utf8_lossy(&first_buf[..n]);
    let mut forced_pop: Option<String> = None;
    let mut flow_key = peer.to_string();
    for line in head_preview.split("\r\n").take(24) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("x-force-pop") {
                forced_pop = Some(v.trim().to_string());
            } else if k.trim().eq_ignore_ascii_case("x-flow-key") {
                flow_key = v.trim().to_string();
            }
        }
    }

    // Select target PoP via Maglev consistent hash (or forced header if healthy)
    let chosen_id = if let Some(ref fid) = forced_pop {
        if pops.get(fid).is_some_and(|p| p.is_healthy()) {
            Some(fid.clone())
        } else {
            failovers.fetch_add(1, Ordering::Relaxed);
            ring.read().unwrap().lookup(flow_key.as_bytes()).map(|s| s.to_string())
        }
    } else {
        ring.read().unwrap().lookup(flow_key.as_bytes()).map(|s| s.to_string())
    };

    // Fallback check in case the chosen PoP flipped unhealthy milliseconds ago
    let target_pop = chosen_id
        .and_then(|id| pops.get(&id).cloned())
        .filter(|p| p.is_healthy())
        .or_else(|| {
            failovers.fetch_add(1, Ordering::Relaxed);
            pops.values().find(|p| p.is_healthy()).cloned()
        });

    let Some(pop) = target_pop else {
        let resp = b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: 32\r\nConnection: close\r\n\r\n{\"error\":\"no_healthy_edge_pops\"}";
        let _ = client.write_all(resp);
        return;
    };

    let Ok(mut upstream) = TcpStream::connect_timeout(&pop.http_addr, Duration::from_secs(2)) else {
        let resp = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = client.write_all(resp);
        return;
    };
    let _ = upstream.set_nodelay(true);
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = upstream.set_write_timeout(Some(Duration::from_secs(5)));

    routed_total.fetch_add(1, Ordering::Relaxed);

    if upstream.write_all(&first_buf[..n]).is_err() {
        return;
    }

    // If a Content-Length body extends beyond `first_buf[..n]`, forward the
    // exact remaining bytes without waiting for a read timeout!
    if let Some(hend) = aegis_waf::find_header_end(&first_buf[..n]) {
        let head_str = String::from_utf8_lossy(&first_buf[..hend]);
        let mut content_len: usize = 0;
        for line in head_str.split("\r\n").skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }
        let body_have = n.saturating_sub(hend);
        let mut remaining = content_len.saturating_sub(body_have);
        let mut b = [0u8; 8192];
        while remaining > 0 {
            let to_read = remaining.min(b.len());
            match client.read(&mut b[..to_read]) {
                Ok(0) | Err(_) => break,
                Ok(k) => {
                    if upstream.write_all(&b[..k]).is_err() {
                        return;
                    }
                    remaining -= k;
                }
            }
        }
    }
    let _ = upstream.flush();

    let mut rbuf = [0u8; 8192];
    loop {
        match upstream.read(&mut rbuf) {
            Ok(0) => break,
            Ok(k) => {
                if client.write_all(&rbuf[..k]).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let _ = client.flush();
}
