//! `aegis-bench`: Full Micro-Kernel (x86_64 ASM vs Scalar) and End-to-End Local
//! Edge Cluster Benchmark Suite ($0 spend, 100% loopback).

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aegis_asm::{
    active_backend, ascii_tolower, ascii_tolower_scalar, chacha20_xor, chacha20_xor_scalar,
    crc32c, crc32c_scalar, find_crlf, find_crlf_scalar, rdtsc_serialized, scan_bitmap_ranges,
    scan_bitmap_ranges_scalar, waf_first_trigger, waf_first_trigger_scalar, wc_mac_m127,
    wc_mac_m127_scalar,
};
use aegis_edge::cluster::{AegisCluster, ClusterConfig};
use aegis_edge::http_client::http_request;
use aegis_kv::EdgeKvStore;
use aegis_tunnel::MaglevRing;
use aegis_workers::{compile_script, WorkerRequest, WorkerRuntime, DEFAULT_EDGE_WORKER_SCRIPT};

fn bench_throughput<F: FnMut()>(label: &str, bytes_per_iter: usize, iters: usize, mut f: F) -> (f64, f64) {
    // Warmup
    for _ in 0..(iters / 20).max(10) {
        f();
    }
    let c0 = rdtsc_serialized();
    let t0 = Instant::now();
    for _ in 0..iters {
        f();
    }
    let dt = t0.elapsed();
    let c1 = rdtsc_serialized();
    let total_bytes = (bytes_per_iter as f64) * (iters as f64);
    let gb_s = total_bytes / dt.as_secs_f64() / 1e9;
    let ns_op = dt.as_nanos() as f64 / iters as f64;
    let cyc_op = if c1 > c0 { (c1 - c0) as f64 / iters as f64 } else { 0.0 };
    println!(
        "  {:<36} | {:8.2} GB/s | {:8.1} ns/op | {:7.0} cyc/op",
        label, gb_s, ns_op, cyc_op
    );
    (gb_s, ns_op)
}

fn main() {
    println!("================================================================================");
    println!("  REDEEMEDAEGIS // FUTURE-PROOF INFRASTRUCTURE BENCHMARK SUITE ($0 LOOPBACK)");
    println!("  Active Kernel Backend: {}", active_backend());
    println!("================================================================================\n");

    println!("[1/4] x86_64 Inline Assembly Kernels vs Scalar Reference (16 KiB buffers)");
    println!("  ------------------------------------------------------------------------------");

    // 1. AVX2 WAF Trigger Scanner (11 injection triggers in 32B SIMD vectors)
    let mut benign_http = vec![b'a'; 16 * 1024];
    benign_http[16 * 1024 - 1] = b'z';
    let (waf_asm, _) = bench_throughput("AVX2 WAF 11-Trigger Scan (asm)", benign_http.len(), 40_000, || {
        black_box(waf_first_trigger(black_box(&benign_http)));
    });
    let (waf_ref, _) = bench_throughput("WAF 11-Trigger Scan (scalar)", benign_http.len(), 20_000, || {
        black_box(waf_first_trigger_scalar(black_box(&benign_http)));
    });
    println!("    -> Speedup: {:.2}x\n", waf_asm / waf_ref.max(1e-9));

    // 2. AVX2 HTTP CRLF Scanner
    let mut http_buf = vec![b'X'; 16 * 1024];
    http_buf[16 * 1024 - 2] = b'\r';
    http_buf[16 * 1024 - 1] = b'\n';
    let (crlf_asm, _) = bench_throughput("AVX2 HTTP CRLF Scan (asm)", http_buf.len(), 40_000, || {
        black_box(find_crlf(black_box(&http_buf)));
    });
    let (crlf_ref, _) = bench_throughput("HTTP CRLF Scan (scalar)", http_buf.len(), 20_000, || {
        black_box(find_crlf_scalar(black_box(&http_buf)));
    });
    println!("    -> Speedup: {:.2}x\n", crlf_asm / crlf_ref.max(1e-9));

    // 3. AVX2 Branchless ASCII Lowercase
    let mut low_buf = vec![b'A'; 16 * 1024];
    let (low_asm, _) = bench_throughput("AVX2 ASCII tolower (asm)", low_buf.len(), 40_000, || {
        ascii_tolower(black_box(&mut low_buf));
    });
    let (low_ref, _) = bench_throughput("ASCII tolower (scalar)", low_buf.len(), 20_000, || {
        ascii_tolower_scalar(black_box(&mut low_buf));
    });
    println!("    -> Speedup: {:.2}x\n", low_asm / low_ref.max(1e-9));

    // 4. x86_64 MUL/ADC/SHLD Mersenne Prime F_{2^127-1} Wegman-Carter MAC
    let wc_r = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x7F];
    let wc_pad = [0xA5u8; 16];
    let wc_msg = vec![0x5Au8; 4096];
    let (wc_asm, _) = bench_throughput("x86_64 M127 Wegman-Carter MAC (asm)", wc_msg.len(), 30_000, || {
        black_box(wc_mac_m127(&wc_r, &wc_pad, black_box(&wc_msg)));
    });
    let (wc_ref, _) = bench_throughput("M127 Wegman-Carter MAC (scalar)", wc_msg.len(), 15_000, || {
        black_box(wc_mac_m127_scalar(&wc_r, &wc_pad, black_box(&wc_msg)));
    });
    println!("    -> Speedup: {:.2}x\n", wc_asm / wc_ref.max(1e-9));

    // 5. SSE4.2 Hardware CRC32C
    let (crc_asm, _) = bench_throughput("SSE4.2 Hardware CRC32C (asm)", benign_http.len(), 40_000, || {
        black_box(crc32c(black_box(&benign_http)));
    });
    let (crc_ref, _) = bench_throughput("Bitwise CRC32C (scalar)", benign_http.len(), 1_000, || {
        black_box(crc32c_scalar(black_box(&benign_http)));
    });
    println!("    -> Speedup: {:.2}x\n", crc_asm / crc_ref.max(1e-9));

    // 6. AVX2 2x-ChaCha20 Stream Kernel
    let key = [0x33u8; 32];
    let nonce = [0x77u8; 12];
    let mut enc_buf = vec![0xABu8; 16 * 1024];
    let (cc_asm, _) = bench_throughput("AVX2 2x-ChaCha20 (asm)", enc_buf.len(), 10_000, || {
        chacha20_xor(&key, 1, &nonce, black_box(&mut enc_buf));
    });
    let (cc_ref, _) = bench_throughput("ChaCha20 (scalar)", enc_buf.len(), 5_000, || {
        chacha20_xor_scalar(&key, 1, &nonce, black_box(&mut enc_buf));
    });
    println!("    -> Speedup: {:.2}x\n", cc_asm / cc_ref.max(1e-9));

    // 7. BSF 2048-bit Bitmap Range Scanner
    let bits = [0xFFFF_00FF_FFFF_000Fu64; 32];
    let (_, bsf_asm_ns) = bench_throughput("x86_64 BSF Bitmap Scan (asm)", 256, 200_000, || {
        black_box(scan_bitmap_ranges(black_box(&bits), 10_000, 16, 2048));
    });
    let (_, bsf_ref_ns) = bench_throughput("Bitmap Scan (scalar)", 256, 50_000, || {
        black_box(scan_bitmap_ranges_scalar(black_box(&bits), 10_000, 16, 2048));
    });
    println!("    -> Speedup: {:.2}x\n", bsf_ref_ns / bsf_asm_ns.max(1e-9));

    // [2/4] Maglev Consistent Hashing M=65537
    println!("[2/4] Maglev Consistent Hash Ring (M = 65537, 10 PoPs)");
    let backends: Vec<String> = (0..10).map(|i| format!("pop-{i:02}")).collect();
    let t_build = Instant::now();
    let ring = MaglevRing::new(backends);
    let build_us = t_build.elapsed().as_micros();
    let keys: Vec<Vec<u8>> = (0..1024).map(|i| format!("203.0.113.{}:{i}", i & 255).into_bytes()).collect();
    let iters = 1_000_000usize;
    let t0 = Instant::now();
    for i in 0..iters {
        black_box(ring.lookup(&keys[i & 1023]));
    }
    let dt = t0.elapsed();
    let mops = iters as f64 / dt.as_secs_f64() / 1e6;
    println!(
        "  Table build (65537 slots): {} us | Lookup rate: {:.2} M lookups/sec ({:.1} ns/lookup)\n",
        build_us,
        mops,
        dt.as_nanos() as f64 / iters as f64
    );

    // [3/4] Sandboxed Aegis-Workers Edge Compute VM
    println!("[3/4] Sandboxed Aegis-Workers Bytecode VM (with live Edge KV read)");
    let kv = Arc::new(EdgeKvStore::new());
    kv.put("edge:banner", b"bench".to_vec(), None);
    let worker = compile_script("bench-worker", DEFAULT_EDGE_WORKER_SCRIPT).unwrap();
    let rt = WorkerRuntime::new(kv);
    let wreq = WorkerRequest {
        method: "GET".into(),
        path: "/edge/hello".into(),
        query: String::new(),
        client_ip: "127.0.0.1".into(),
        headers: vec![],
    };
    let witers = 100_000usize;
    let t0 = Instant::now();
    for _ in 0..witers {
        black_box(rt.execute(&worker, &wreq).unwrap());
    }
    let wdt = t0.elapsed();
    println!(
        "  Executions/sec: {:.0} ops/sec ({:.2} us/exec, gas-metered + KV lookup)\n",
        witers as f64 / wdt.as_secs_f64(),
        wdt.as_micros() as f64 / witers as f64
    );

    // [4/4] Live Multi-PoP Loopback Cluster Benchmark (TCP + Anycast + WAF + Cache + Noise_IK Tunnel)
    println!("[4/4] Live End-to-End 3-PoP Cluster on 127.0.0.1 (Maglev + WAF + Cache + PQ-PSK Tunnel)");
    let mut cfg = ClusterConfig::ephemeral();
    cfg.shield_cfg.per_ip_rps = 50_000;
    cfg.shield_cfg.per_ip_burst = 50_000;
    cfg.shield_cfg.per_subnet24_rps = 50_000;
    cfg.shield_cfg.per_subnet24_burst = 50_000;
    cfg.shield_cfg.global_rps = 100_000;
    cfg.shield_cfg.global_burst = 100_000;
    cfg.shield_cfg.l4_ban_threshold_per_sec = 100_000;
    let cluster = AegisCluster::start(cfg).expect("start cluster");
    let edge = cluster.edge_addr;

    // Warm edge cache on one PoP
    let _ = http_request(edge, "GET", "/api/catalog", &[("X-Force-PoP", "iad-01")], &[]).unwrap();

    let measure_live = |name: &str, path: &str, hdrs: &[(&str, &str)], n: usize| {
        let mut lats = Vec::with_capacity(n);
        let t_all = Instant::now();
        for _ in 0..n {
            let t1 = Instant::now();
            let r = http_request(edge, "GET", path, hdrs, &[]).unwrap();
            black_box(r.status);
            lats.push(t1.elapsed().as_micros() as u64);
        }
        let tot = t_all.elapsed();
        lats.sort_unstable();
        let p50 = lats[lats.len() / 2];
        let p99 = lats[((lats.len() - 1) * 99) / 100];
        println!(
            "  {:<38} | {:6.0} req/s | p50 {:4} us | p99 {:4} us",
            name,
            n as f64 / tot.as_secs_f64(),
            p50,
            p99
        );
    };

    measure_live("Edge Cache HIT (full TCP+Maglev+WAF)", "/api/catalog", &[("X-Force-PoP", "iad-01")], 200);
    measure_live("Aegis-Workers Isolate (/edge/hello)", "/edge/hello", &[("X-Force-PoP", "iad-01")], 200);
    measure_live("Hidden Origin Tunnel (Noise_IK+PQ-PSK)", "/api/dynamic", &[("X-Force-PoP", "iad-01")], 200);
    measure_live("AVX2 WAF Block (SQLi attack reject)", "/u?id=1%20UNION%20SELECT%201", &[("X-Force-PoP", "lhr-01"), ("X-Aegis-Client-IP", "198.51.100.9")], 100);

    std::thread::sleep(Duration::from_millis(20));
    cluster.stop();
    println!("\n================================================================================");
    println!("  Benchmark complete. Zero cloud spend ($0.00).");
    println!("================================================================================");
}
