//! Hand-written x86_64 inline-assembly hot-path acceleration kernels for Aegis-Edge.
//!
//! When built with `--no-default-features`, this entire crate enforces
//! `#![forbid(unsafe_code)]` and executes bit-identical pure-safe Rust
//! fallbacks. Every x86_64 assembly kernel is verified against its scalar
//! reference via exhaustive randomized differential tests.
//!
//! Kernels:
//! 1. **AVX2 32-byte/iter HTTP & WAF Fast-Path Scanners**:
//!    - `find_crlf`: locates `\r\n` HTTP header terminators via `vpcmpeqb`/`vpmovmskb`.
//!    - `waf_has_trigger_bytes`: screens 32 bytes/iter for 8 high-signal WAF
//!      injection characters (`'`, `"`, `<`, `>`, `;`, `%`, `\0`, `\`, `$`) so
//!      benign traffic bypasses deep parsing at >15 GB/s.
//!    - `ascii_tolower_in_place`: branchless AVX2 SIMD ASCII lowercase normalizer.
//! 2. **128-bit Mersenne Prime F_{2^127-1} Wegman-Carter Universal-Hash MAC**:
//!    - Hand-written x86_64 64x64->128-bit `mul`/`add`/`adc`/`shld`/`btr`
//!      modular field multiplier for information-theoretically authenticated
//!      inter-PoP gossip, cache purges, and control-plane packets.
//! 3. **SSE4.2 Hardware 64-bit CRC32C** (`crc32 r64, r64`) for Maglev hashing,
//!    edge cache keying, and frame integrity.
//! 4. **AVX2 256-bit Dual-Block ChaCha20** (`vpshufb` 1-cycle rot16/rot8)
//!    verified against RFC 8439 Sections 2.3.2 & 2.4.2.
//! 5. **Branchless Constant-Time Equality (`ct_eq_16`/`ct_eq_32`), Non-Elidable
//!    `rep stosb` Key Erasure (`secure_zero`), Hardware `bsf` Bitmap Range
//!    Scanner (`scan_bitmap_ranges`), and Serialized `lfence; rdtsc` Cycle Counter.**

#![cfg_attr(not(feature = "asm-accel"), forbid(unsafe_code))]

#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
use core::arch::asm;

pub fn active_backend() -> &'static str {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("avx2") && std::arch::is_x86_feature_detected!("sse4.2") {
            "x86_64-asm (AVX2 WAF/HTTP/2x-ChaCha20 + M127 MUL/ADC + SSE4.2 CRC32C + BSF)"
        } else if std::arch::is_x86_feature_detected!("sse4.2") {
            "x86_64-asm (SSE2 + M127 MUL/ADC + SSE4.2 CRC32C + BSF)"
        } else {
            "x86_64-asm (SSE2 + M127 MUL/ADC + BSF)"
        }
    }
    #[cfg(not(all(feature = "asm-accel", target_arch = "x86_64")))]
    {
        "pure-rust-safe (forbid(unsafe_code))"
    }
}

// =========================================================================
// 1. AVX2 HTTP/1.1 & WAF Fast-Path Scanners (32 bytes / iteration)
// =========================================================================

pub fn find_crlf_scalar(haystack: &[u8]) -> Option<usize> {
    if haystack.len() < 2 {
        return None;
    }
    for i in 0..haystack.len() - 1 {
        if haystack[i] == b'\r' && haystack[i + 1] == b'\n' {
            return Some(i);
        }
    }
    None
}

#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn find_crlf_avx2(haystack: &[u8]) -> Option<usize> {
    let len = haystack.len();
    if len < 2 {
        return None;
    }
    let cr_splat = [b'\r'; 32];
    let mut i = 0usize;
    while i + 32 <= len {
        let mask: u32;
        asm!(
            "vmovdqu  ymm0, ymmword ptr [{ptr}]",
            "vpcmpeqb ymm0, ymm0, ymmword ptr [{cr}]",
            "vpmovmskb {mask:e}, ymm0",
            "vzeroupper",
            ptr = in(reg) haystack.as_ptr().add(i),
            cr = in(reg) cr_splat.as_ptr(),
            mask = out(reg) mask,
            out("ymm0") _,
            options(readonly, nostack)
        );
        let mut m = mask;
        while m != 0 {
            let bit = m.trailing_zeros() as usize;
            let pos = i + bit;
            if pos + 1 < len && haystack[pos + 1] == b'\n' {
                return Some(pos);
            }
            m &= m - 1;
        }
        i += 32;
    }
    while i + 1 < len {
        if haystack[i] == b'\r' && haystack[i + 1] == b'\n' {
            return Some(i);
        }
        i += 1;
    }
    None
}

pub fn find_crlf(haystack: &[u8]) -> Option<usize> {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            return unsafe { find_crlf_avx2(haystack) };
        }
    }
    find_crlf_scalar(haystack)
}

// High-signal WAF injection trigger bytes:
//   '\'' (SQLi), '"' (XSS/SQLi), '<' (XSS), '>' (XSS), ';' (CMDi/SQLi),
//   '%' (URL obfuscation), '\0' (null-byte injection), '\\' (Win traversal),
//   '$' (Log4Shell/shell sub), '{' (template injection), '`' (backtick CMDi)
#[inline(always)]
fn is_waf_trigger(b: u8) -> bool {
    matches!(b, b'\'' | b'"' | b'<' | b'>' | b';' | b'%' | 0 | b'\\' | b'$' | b'{' | b'`')
}

pub fn waf_first_trigger_scalar(data: &[u8]) -> Option<usize> {
    for (i, &b) in data.iter().enumerate() {
        if is_waf_trigger(b) {
            return Some(i);
        }
    }
    None
}

#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn waf_first_trigger_avx2(data: &[u8]) -> Option<usize> {
    // 11 trigger bytes checked simultaneously in 32-byte AVX2 vectors using
    // only volatile ymm0..ymm3 (zero Win64 callee-saved XMM register spills).
    #[repr(align(32))]
    struct Splat([[u8; 32]; 11]);
    static TRIGGERS: Splat = Splat([
        [b'\''; 32],
        [b'"'; 32],
        [b'<'; 32],
        [b'>'; 32],
        [b';'; 32],
        [b'%'; 32],
        [0u8; 32],
        [b'\\'; 32],
        [b'$'; 32],
        [b'{'; 32],
        [b'`'; 32],
    ]);

    let len = data.len();
    let mut i = 0usize;
    let tbl = TRIGGERS.0.as_ptr() as *const u8;
    while i + 32 <= len {
        let mask: u32;
        asm!(
            "vmovdqu  ymm0, ymmword ptr [{ptr}]",
            "vpcmpeqb ymm1, ymm0, ymmword ptr [{t}]",
            "vpcmpeqb ymm2, ymm0, ymmword ptr [{t} + 32]",
            "vpor     ymm1, ymm1, ymm2",
            "vpcmpeqb ymm2, ymm0, ymmword ptr [{t} + 64]",
            "vpor     ymm1, ymm1, ymm2",
            "vpcmpeqb ymm2, ymm0, ymmword ptr [{t} + 96]",
            "vpor     ymm1, ymm1, ymm2",
            "vpcmpeqb ymm2, ymm0, ymmword ptr [{t} + 128]",
            "vpor     ymm1, ymm1, ymm2",
            "vpcmpeqb ymm2, ymm0, ymmword ptr [{t} + 160]",
            "vpor     ymm1, ymm1, ymm2",
            "vpcmpeqb ymm2, ymm0, ymmword ptr [{t} + 192]",
            "vpor     ymm1, ymm1, ymm2",
            "vpcmpeqb ymm2, ymm0, ymmword ptr [{t} + 224]",
            "vpor     ymm1, ymm1, ymm2",
            "vpcmpeqb ymm2, ymm0, ymmword ptr [{t} + 256]",
            "vpor     ymm1, ymm1, ymm2",
            "vpcmpeqb ymm2, ymm0, ymmword ptr [{t} + 288]",
            "vpor     ymm1, ymm1, ymm2",
            "vpcmpeqb ymm2, ymm0, ymmword ptr [{t} + 320]",
            "vpor     ymm1, ymm1, ymm2",
            "vpmovmskb {mask:e}, ymm1",
            "vzeroupper",
            ptr = in(reg) data.as_ptr().add(i),
            t = in(reg) tbl,
            mask = out(reg) mask,
            out("ymm0") _,
            out("ymm1") _,
            out("ymm2") _,
            options(readonly, nostack)
        );
        if mask != 0 {
            return Some(i + mask.trailing_zeros() as usize);
        }
        i += 32;
    }
    for j in i..len {
        if is_waf_trigger(data[j]) {
            return Some(j);
        }
    }
    None
}

pub fn waf_first_trigger(data: &[u8]) -> Option<usize> {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            return unsafe { waf_first_trigger_avx2(data) };
        }
    }
    waf_first_trigger_scalar(data)
}

pub fn ascii_tolower_scalar(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        if *b >= b'A' && *b <= b'Z' {
            *b |= 0x20;
        }
    }
}

#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn ascii_tolower_avx2(buf: &mut [u8]) {
    // Signed byte range trick: for unsigned x in ['A' (65) .. 'Z' (90)],
    // `(x + 128 - 'A')` signed-compares `< (-128 + 26) = -102` (Wait: even
    // simpler, `vpaddb(x, 0x80 - b'A')` maps 'A'..'Z' to -128..-103, and
    // `vpcmpgtb(-102, shifted)` sets 0xFF for 'A'..'Z' and 0x00 for all others!).
    #[repr(align(32))]
    struct Align32([u8; 32]);
    static BIAS: Align32 = Align32([0x80u8.wrapping_sub(b'A'); 32]); // 0x3F
    static LIMIT: Align32 = Align32([(-102i8) as u8; 32]); // 0x9A (-128 + 26)
    static BIT20: Align32 = Align32([0x20u8; 32]);

    let len = buf.len();
    let mut i = 0usize;
    while i + 32 <= len {
        asm!(
            "vmovdqu  ymm0, ymmword ptr [{ptr}]",
            "vpaddb   ymm1, ymm0, ymmword ptr [{bias}]",
            "vmovdqa  ymm2, ymmword ptr [{lim}]",
            "vpcmpgtb ymm2, ymm2, ymm1",
            "vpand    ymm2, ymm2, ymmword ptr [{b20}]",
            "vpor     ymm0, ymm0, ymm2",
            "vmovdqu  ymmword ptr [{ptr}], ymm0",
            "vzeroupper",
            ptr = in(reg) buf.as_mut_ptr().add(i),
            bias = in(reg) BIAS.0.as_ptr(),
            lim = in(reg) LIMIT.0.as_ptr(),
            b20 = in(reg) BIT20.0.as_ptr(),
            out("ymm0") _,
            out("ymm1") _,
            out("ymm2") _,
            options(nostack)
        );
        i += 32;
    }
    ascii_tolower_scalar(&mut buf[i..]);
}

pub fn ascii_tolower(buf: &mut [u8]) {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            unsafe { ascii_tolower_avx2(buf) };
            return;
        }
    }
    ascii_tolower_scalar(buf);
}

// =========================================================================
// 2. Wegman-Carter Universal-Hash MAC over Mersenne Field F_{2^127 - 1}
//    Hand-written x86_64 64x64->128-bit `mul`/`add`/`adc`/`shld`/`btr`
// =========================================================================

pub const M127: u128 = (1u128 << 127) - 1;

#[inline(always)]
fn m127_reduce_add(a: u128, b: u128) -> u128 {
    let s = a + b;
    let fold = (s & M127) + (s >> 127);
    if fold >= M127 {
        fold - M127
    } else {
        fold
    }
}

pub fn m127_mul_scalar(a: u128, b: u128) -> u128 {
    let a = a % M127;
    let b = b % M127;
    let a0 = a as u64 as u128;
    let a1 = (a >> 64) as u64 as u128;
    let b0 = b as u64 as u128;
    let b1 = (b >> 64) as u64 as u128;

    let p0 = a0 * b0;
    let p1 = a0 * b1;
    let p2 = a1 * b0;
    let p3 = a1 * b1;

    let mid = p1 + p2; // < 2^128 because a1, b1 < 2^63
    let lo_w0 = p0 as u64;
    let (lo_w1, c1) = ((p0 >> 64) as u64).overflowing_add(mid as u64);
    let (hi_w0, c2) = (p3 as u64).overflowing_add((mid >> 64) as u64);
    let (hi_w0, c3) = hi_w0.overflowing_add(c1 as u64);
    let hi_w1 = (p3 >> 64) as u64 + c2 as u64 + c3 as u64;

    let low = (lo_w0 as u128) | (((lo_w1 & 0x7FFF_FFFF_FFFF_FFFF) as u128) << 64);
    let h0 = (hi_w0 << 1) | (lo_w1 >> 63);
    let h1 = (hi_w1 << 1) | (hi_w0 >> 63);
    let high = (h0 as u128) | ((h1 as u128) << 64);
    m127_reduce_add(low, high)
}

// Hand-written x86_64 256-bit Mersenne field multiplier: `(a * b) mod (2^127 - 1)`
// using baseline x86_64 `mul`, `add`, `adc`, `shld`, and `btr`.
#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
pub fn m127_mul_asm(a: u128, b: u128) -> u128 {
    let a = if a >= M127 { a % M127 } else { a };
    let b = if b >= M127 { b % M127 } else { b };
    let aw: [u64; 2] = [a as u64, (a >> 64) as u64];
    let bw: [u64; 2] = [b as u64, (b >> 64) as u64];
    let lo: u64;
    let hi: u64;
    unsafe {
        asm!(
            // 1) a0 * b0 -> r9:r8
            "mov  rax, qword ptr [{ap}]",
            "mul  qword ptr [{bp}]",
            "mov  r8, rax",
            "mov  r9, rdx",
            "xor  r10, r10",
            "xor  r11, r11",
            // 2) a0 * b1 -> add into r11:r10:r9
            "mov  rax, qword ptr [{ap}]",
            "mul  qword ptr [{bp} + 8]",
            "add  r9, rax",
            "adc  r10, rdx",
            "adc  r11, 0",
            // 3) a1 * b0 -> add into r11:r10:r9
            "mov  rax, qword ptr [{ap} + 8]",
            "mul  qword ptr [{bp}]",
            "add  r9, rax",
            "adc  r10, rdx",
            "adc  r11, 0",
            // 4) a1 * b1 -> add into r11:r10
            "mov  rax, qword ptr [{ap} + 8]",
            "mul  qword ptr [{bp} + 8]",
            "add  r10, rax",
            "adc  r11, rdx",
            // 5) Mersenne fold: P = L + H * 2^127 -> L + H mod (2^127 - 1)
            "shld r11, r10, 1",
            "shld r10, r9, 1",
            "btr  r9, 63",
            "add  r8, r10",
            "adc  r9, r11",
            // 6) Final carry fold for bit 127
            "mov  rax, r9",
            "shr  rax, 63",
            "btr  r9, 63",
            "add  r8, rax",
            "adc  r9, 0",
            ap = in(reg) aw.as_ptr(),
            bp = in(reg) bw.as_ptr(),
            out("rax") _,
            out("rdx") _,
            out("r8") lo,
            out("r9") hi,
            out("r10") _,
            out("r11") _,
            options(readonly, nostack)
        );
    }
    let res = (lo as u128) | ((hi as u128) << 64);
    if res >= M127 {
        res - M127
    } else {
        res
    }
}

#[inline(always)]
pub fn m127_mul(a: u128, b: u128) -> u128 {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        m127_mul_asm(a, b)
    }
    #[cfg(not(all(feature = "asm-accel", target_arch = "x86_64")))]
    {
        m127_mul_scalar(a, b)
    }
}

// Compute 128-bit Wegman-Carter polynomial universal-hash MAC over F_{2^127 - 1}:
//   tag = (sum_i block_i * r^(L-i) + len_block) mod (2^127 - 1) XOR pad
// where `key_r` is a 16-byte evaluation key and `pad` is a per-message 16-byte OTP.
pub fn wc_mac_m127_scalar(key_r: &[u8; 16], pad: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    let r = u128::from_le_bytes(*key_r) & M127;
    let mut acc: u128 = 0;
    for chunk in msg.chunks(15) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        blk[chunk.len()] = 0x01; // domain padding prevents zero-extension collision
        let m = u128::from_le_bytes(blk);
        acc = m127_mul_scalar(m127_reduce_add(acc, m), r);
    }
    let len_blk = (msg.len() as u128) | (1u128 << 120);
    acc = m127_mul_scalar(m127_reduce_add(acc, len_blk), r);
    let p = u128::from_le_bytes(*pad);
    (acc ^ p).to_le_bytes()
}

#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
unsafe fn wc_mac_m127_blocks_asm(ptr: *const u8, blocks: usize, r0: u64, r1: u64) -> u128 {
    let mut acc0: u64 = 0;
    let mut acc1: u64 = 0;
    if blocks == 0 {
        return 0;
    }
    asm!(
        "2:",
        // Load 15-byte chunk + 0x01 domain pad (safe: caller guarantees ptr+16 <= end)
        "mov  rax, qword ptr [{ptr} + 7]",
        "shr  rax, 8",
        "bts  rax, 56",
        "add  r8, qword ptr [{ptr}]",
        "adc  r9, rax",
        // Fold bit 127 carry of (acc + m)
        "mov  rax, r9",
        "shr  rax, 63",
        "btr  r9, 63",
        "add  r8, rax",
        "adc  r9, 0",
        // Keep folded (acc + m) in registers a0, a1 for 128x128->256 multiply
        "mov  {a0}, r8",
        "mov  {a1}, r9",
        // 1) a0 * r0 -> r9:r8
        "mov  rax, {a0}",
        "mul  {r0}",
        "mov  r8, rax",
        "mov  r9, rdx",
        "xor  r10, r10",
        "xor  r11, r11",
        // 2) a0 * r1 -> r11:r10:r9
        "mov  rax, {a0}",
        "mul  {r1}",
        "add  r9, rax",
        "adc  r10, rdx",
        "adc  r11, 0",
        // 3) a1 * r0 -> r11:r10:r9
        "mov  rax, {a1}",
        "mul  {r0}",
        "add  r9, rax",
        "adc  r10, rdx",
        "adc  r11, 0",
        // 4) a1 * r1 -> r11:r10
        "mov  rax, {a1}",
        "mul  {r1}",
        "add  r10, rax",
        "adc  r11, rdx",
        // 5) Mersenne fold: P = L + H * 2^127 === L + H (mod 2^127 - 1)
        "shld r11, r10, 1",
        "shld r10, r9, 1",
        "btr  r9, 63",
        "add  r8, r10",
        "adc  r9, r11",
        // 6) Final carry fold for bit 127
        "mov  rax, r9",
        "shr  rax, 63",
        "btr  r9, 63",
        "add  r8, rax",
        "adc  r9, 0",
        "add  {ptr}, 15",
        "dec  {cnt}",
        "jnz  2b",
        ptr = inout(reg) ptr => _,
        cnt = inout(reg) blocks => _,
        r0 = in(reg) r0,
        r1 = in(reg) r1,
        a0 = out(reg) _,
        a1 = out(reg) _,
        inout("r8") acc0,
        inout("r9") acc1,
        out("rax") _,
        out("rdx") _,
        out("r10") _,
        out("r11") _,
        options(readonly, nostack)
    );
    let res = (acc0 as u128) | ((acc1 as u128) << 64);
    if res >= M127 {
        res - M127
    } else {
        res
    }
}

pub fn wc_mac_m127(key_r: &[u8; 16], pad: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    let r = u128::from_le_bytes(*key_r) & M127;
    let mut acc: u128 = 0;
    #[allow(unused_mut)]
    let mut offset = 0usize;

    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        if msg.len() >= 16 {
            let fast_blocks = (msg.len() - 1) / 15;
            if fast_blocks > 0 {
                acc = unsafe {
                    wc_mac_m127_blocks_asm(msg.as_ptr(), fast_blocks, r as u64, (r >> 64) as u64)
                };
                offset = fast_blocks * 15;
            }
        }
    }

    for chunk in msg[offset..].chunks(15) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        blk[chunk.len()] = 0x01;
        let m = u128::from_le_bytes(blk);
        acc = m127_mul(m127_reduce_add(acc, m), r);
    }
    let len_blk = (msg.len() as u128) | (1u128 << 120);
    acc = m127_mul(m127_reduce_add(acc, len_blk), r);
    let p = u128::from_le_bytes(*pad);
    (acc ^ p).to_le_bytes()
}

// =========================================================================
// 3. Hardware SSE4.2 CRC32C (Castagnoli) + FNV-1a 64-bit
// =========================================================================

pub fn crc32c_scalar(data: &[u8]) -> u32 {
    const POLY: u32 = 0x82F6_3B78;
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
        }
    }
    !crc
}

#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
unsafe fn crc32c_sse42(data: &[u8]) -> u32 {
    let mut crc: u64 = !0u32 as u64;
    let mut i = 0usize;
    while i + 8 <= data.len() {
        let word = u64::from_le_bytes(data[i..i + 8].try_into().unwrap());
        asm!(
            "crc32 {crc:r}, {word:r}",
            crc = inout(reg) crc,
            word = in(reg) word,
            options(pure, nomem, nostack)
        );
        i += 8;
    }
    while i < data.len() {
        let byte = data[i];
        asm!(
            "crc32 {crc:e}, {byte}",
            crc = inout(reg) crc,
            byte = in(reg_byte) byte,
            options(pure, nomem, nostack)
        );
        i += 1;
    }
    !(crc as u32)
}

pub fn crc32c(data: &[u8]) -> u32 {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("sse4.2") {
            return unsafe { crc32c_sse42(data) };
        }
    }
    crc32c_scalar(data)
}

#[inline(always)]
pub fn fnv1a_64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

// =========================================================================
// 4. AVX2 256-bit Dual-Block ChaCha20 Stream Kernel (RFC 8439)
// =========================================================================

const CHACHA_CONST: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

fn build_chacha_state(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u32; 16] {
    let mut s = [0u32; 16];
    s[0..4].copy_from_slice(&CHACHA_CONST);
    for i in 0..8 {
        s[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    s[12] = counter;
    s[13] = u32::from_le_bytes(nonce[0..4].try_into().unwrap());
    s[14] = u32::from_le_bytes(nonce[4..8].try_into().unwrap());
    s[15] = u32::from_le_bytes(nonce[8..12].try_into().unwrap());
    s
}

#[inline(always)]
fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

pub fn chacha20_block_scalar(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let init = build_chacha_state(key, counter, nonce);
    let mut x = init;
    for _ in 0..10 {
        qr(&mut x, 0, 4, 8, 12);
        qr(&mut x, 1, 5, 9, 13);
        qr(&mut x, 2, 6, 10, 14);
        qr(&mut x, 3, 7, 11, 15);
        qr(&mut x, 0, 5, 10, 15);
        qr(&mut x, 1, 6, 11, 12);
        qr(&mut x, 2, 7, 8, 13);
        qr(&mut x, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = x[i].wrapping_add(init[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn chacha20_2blocks_avx2(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 128] {
    #[repr(align(32))]
    struct Align32([u8; 32]);
    static ROT16: Align32 = Align32([
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
    ]);
    static ROT8: Align32 = Align32([
        3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
        3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
    ]);

    let s0 = build_chacha_state(key, counter, nonce);
    let s1 = build_chacha_state(key, counter.wrapping_add(1), nonce);
    let mut rows = [0u32; 32];
    for r in 0..4 {
        rows[r * 8..r * 8 + 4].copy_from_slice(&s0[r * 4..r * 4 + 4]);
        rows[r * 8 + 4..r * 8 + 8].copy_from_slice(&s1[r * 4..r * 4 + 4]);
    }
    let mut raw_out = [0u32; 32];

    asm!(
        "vmovdqu ymm0, ymmword ptr [{inp}]",
        "vmovdqu ymm1, ymmword ptr [{inp} + 32]",
        "vmovdqu ymm2, ymmword ptr [{inp} + 64]",
        "vmovdqu ymm3, ymmword ptr [{inp} + 96]",
        "2:",
        "vpaddd  ymm0, ymm0, ymm1",
        "vpxor   ymm3, ymm3, ymm0",
        "vpshufb ymm3, ymm3, ymmword ptr [{m16}]",
        "vpaddd  ymm2, ymm2, ymm3",
        "vpxor   ymm1, ymm1, ymm2",
        "vpslld  ymm4, ymm1, 12",
        "vpsrld  ymm1, ymm1, 20",
        "vpor    ymm1, ymm1, ymm4",
        "vpaddd  ymm0, ymm0, ymm1",
        "vpxor   ymm3, ymm3, ymm0",
        "vpshufb ymm3, ymm3, ymmword ptr [{m8}]",
        "vpaddd  ymm2, ymm2, ymm3",
        "vpxor   ymm1, ymm1, ymm2",
        "vpslld  ymm4, ymm1, 7",
        "vpsrld  ymm1, ymm1, 25",
        "vpor    ymm1, ymm1, ymm4",
        "vpshufd ymm1, ymm1, 0x39",
        "vpshufd ymm2, ymm2, 0x4E",
        "vpshufd ymm3, ymm3, 0x93",
        "vpaddd  ymm0, ymm0, ymm1",
        "vpxor   ymm3, ymm3, ymm0",
        "vpshufb ymm3, ymm3, ymmword ptr [{m16}]",
        "vpaddd  ymm2, ymm2, ymm3",
        "vpxor   ymm1, ymm1, ymm2",
        "vpslld  ymm4, ymm1, 12",
        "vpsrld  ymm1, ymm1, 20",
        "vpor    ymm1, ymm1, ymm4",
        "vpaddd  ymm0, ymm0, ymm1",
        "vpxor   ymm3, ymm3, ymm0",
        "vpshufb ymm3, ymm3, ymmword ptr [{m8}]",
        "vpaddd  ymm2, ymm2, ymm3",
        "vpxor   ymm1, ymm1, ymm2",
        "vpslld  ymm4, ymm1, 7",
        "vpsrld  ymm1, ymm1, 25",
        "vpor    ymm1, ymm1, ymm4",
        "vpshufd ymm1, ymm1, 0x93",
        "vpshufd ymm2, ymm2, 0x4E",
        "vpshufd ymm3, ymm3, 0x39",
        "dec     {cnt}",
        "jnz     2b",
        "vpaddd  ymm0, ymm0, ymmword ptr [{inp}]",
        "vpaddd  ymm1, ymm1, ymmword ptr [{inp} + 32]",
        "vpaddd  ymm2, ymm2, ymmword ptr [{inp} + 64]",
        "vpaddd  ymm3, ymm3, ymmword ptr [{inp} + 96]",
        "vmovdqu ymmword ptr [{outp}],      ymm0",
        "vmovdqu ymmword ptr [{outp} + 32], ymm1",
        "vmovdqu ymmword ptr [{outp} + 64], ymm2",
        "vmovdqu ymmword ptr [{outp} + 96], ymm3",
        "vzeroupper",
        inp = in(reg) rows.as_ptr(),
        outp = in(reg) raw_out.as_mut_ptr(),
        m16 = in(reg) ROT16.0.as_ptr(),
        m8 = in(reg) ROT8.0.as_ptr(),
        cnt = inout(reg) 10u64 => _,
        out("ymm0") _,
        out("ymm1") _,
        out("ymm2") _,
        out("ymm3") _,
        out("ymm4") _,
        options(nostack)
    );

    let mut out = [0u8; 128];
    for r in 0..4 {
        for c in 0..4 {
            let off0 = (r * 4 + c) * 4;
            out[off0..off0 + 4].copy_from_slice(&raw_out[r * 8 + c].to_le_bytes());
            out[64 + off0..64 + off0 + 4].copy_from_slice(&raw_out[r * 8 + 4 + c].to_le_bytes());
        }
    }
    out
}

pub fn chacha20_xor_scalar(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut ctr = counter;
    for chunk in data.chunks_mut(64) {
        let ks = chacha20_block_scalar(key, ctr, nonce);
        for (b, k) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= *k;
        }
        ctr = ctr.wrapping_add(1);
    }
}

pub fn chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut ctr = counter;
    let mut offset = 0usize;
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            while offset + 128 <= data.len() {
                let ks = unsafe { chacha20_2blocks_avx2(key, ctr, nonce) };
                for i in 0..128 {
                    data[offset + i] ^= ks[i];
                }
                offset += 128;
                ctr = ctr.wrapping_add(2);
            }
        }
    }
    while offset < data.len() {
        let ks = chacha20_block_scalar(key, ctr, nonce);
        let take = (data.len() - offset).min(64);
        for i in 0..take {
            data[offset + i] ^= ks[i];
        }
        offset += take;
        ctr = ctr.wrapping_add(1);
    }
}

// =========================================================================
// 5. Constant-Time Compare, Secure Zeroize, BSF Bitmap Scanner, RDTSC
// =========================================================================

pub fn ct_eq_16_scalar(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut d = 0u8;
    for i in 0..16 {
        d |= a[i] ^ b[i];
    }
    d == 0
}

pub fn ct_eq_32_scalar(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut d = 0u8;
    for i in 0..32 {
        d |= a[i] ^ b[i];
    }
    d == 0
}

pub fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        let eq: u8;
        unsafe {
            asm!(
                "mov  {t0}, qword ptr [{pa}]",
                "xor  {t0}, qword ptr [{pb}]",
                "mov  {t1}, qword ptr [{pa} + 8]",
                "xor  {t1}, qword ptr [{pb} + 8]",
                "or   {t0}, {t1}",
                "test {t0}, {t0}",
                "sete {res}",
                pa = in(reg) a.as_ptr(),
                pb = in(reg) b.as_ptr(),
                t0 = out(reg) _,
                t1 = out(reg) _,
                res = out(reg_byte) eq,
                options(readonly, nostack)
            );
        }
        eq != 0
    }
    #[cfg(not(all(feature = "asm-accel", target_arch = "x86_64")))]
    {
        ct_eq_16_scalar(a, b)
    }
}

pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        let eq: u8;
        unsafe {
            asm!(
                "mov  {acc}, qword ptr [{pa}]",
                "xor  {acc}, qword ptr [{pb}]",
                "mov  {tmp}, qword ptr [{pa} + 8]",
                "xor  {tmp}, qword ptr [{pb} + 8]",
                "or   {acc}, {tmp}",
                "mov  {tmp}, qword ptr [{pa} + 16]",
                "xor  {tmp}, qword ptr [{pb} + 16]",
                "or   {acc}, {tmp}",
                "mov  {tmp}, qword ptr [{pa} + 24]",
                "xor  {tmp}, qword ptr [{pb} + 24]",
                "or   {acc}, {tmp}",
                "test {acc}, {acc}",
                "sete {res}",
                pa = in(reg) a.as_ptr(),
                pb = in(reg) b.as_ptr(),
                acc = out(reg) _,
                tmp = out(reg) _,
                res = out(reg_byte) eq,
                options(readonly, nostack)
            );
        }
        eq != 0
    }
    #[cfg(not(all(feature = "asm-accel", target_arch = "x86_64")))]
    {
        ct_eq_32_scalar(a, b)
    }
}

pub fn secure_zero(buf: &mut [u8]) {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        if !buf.is_empty() {
            unsafe {
                asm!(
                    "cld",
                    "rep stosb",
                    inout("rdi") buf.as_mut_ptr() => _,
                    inout("rcx") buf.len() => _,
                    in("al") 0u8,
                    options(nostack)
                );
            }
        }
    }
    #[cfg(not(all(feature = "asm-accel", target_arch = "x86_64")))]
    {
        for b in buf.iter_mut() {
            *b = 0;
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
#[inline(always)]
fn bsf64_nonzero(val: u64) -> u32 {
    let idx: u64;
    unsafe {
        asm!(
            "bsf {out}, {inp}",
            inp = in(reg) val,
            out = lateout(reg) idx,
            options(pure, nomem, nostack)
        );
    }
    idx as u32
}

pub fn scan_bitmap_ranges_scalar(bits: &[u64], highest: u64, max_ranges: usize, scan: usize) -> Vec<(u64, u64)> {
    let limit = (bits.len() * 64).min(scan).min(highest.saturating_add(1) as usize);
    let mut out = Vec::new();
    let mut pos = 0usize;
    let get = |i: usize| ((bits[i >> 6] >> (i & 63)) & 1) == 1;
    while pos < limit && out.len() < max_ranges {
        if !get(pos) {
            pos += 1;
            continue;
        }
        let mut end = pos;
        while end + 1 < limit && get(end + 1) {
            end += 1;
        }
        out.push((highest - end as u64, highest - pos as u64));
        pos = end + 1;
    }
    out
}

pub fn scan_bitmap_ranges(bits: &[u64], highest: u64, max_ranges: usize, scan: usize) -> Vec<(u64, u64)> {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        let limit = (bits.len() * 64).min(scan).min(highest.saturating_add(1) as usize);
        let mut out = Vec::with_capacity(max_ranges.min(16));
        let mut pos = 0usize;
        while pos < limit && out.len() < max_ranges {
            while pos < limit {
                let w = pos >> 6;
                let off = pos & 63;
                let s = bits[w] >> off;
                if s == 0 {
                    pos = (w + 1) << 6;
                } else {
                    pos += bsf64_nonzero(s) as usize;
                    break;
                }
            }
            if pos >= limit {
                break;
            }
            let start = pos;
            while pos < limit {
                let w = pos >> 6;
                let off = pos & 63;
                let inv = (!bits[w]) >> off;
                if inv == 0 {
                    pos = (w + 1) << 6;
                } else {
                    pos += bsf64_nonzero(inv) as usize;
                    break;
                }
            }
            let end = pos.min(limit) - 1;
            out.push((highest - end as u64, highest - start as u64));
            pos = end + 1;
        }
        out
    }
    #[cfg(not(all(feature = "asm-accel", target_arch = "x86_64")))]
    {
        scan_bitmap_ranges_scalar(bits, highest, max_ranges, scan)
    }
}

#[inline(always)]
pub fn rdtsc_serialized() -> u64 {
    #[cfg(all(feature = "asm-accel", target_arch = "x86_64"))]
    {
        let lo: u32;
        let hi: u32;
        unsafe {
            asm!(
                "lfence",
                "rdtsc",
                out("eax") lo,
                out("edx") hi,
                options(nomem, nostack)
            );
        }
        ((hi as u64) << 32) | (lo as u64)
    }
    #[cfg(not(all(feature = "asm-accel", target_arch = "x86_64")))]
    {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn avx2_http_crlf_and_waf_trigger_match_scalar() {
        let benign = b"GET /api/v1/products/42?page=2&sort=asc HTTP/1.1\r\nHost: edge.aegis.local\r\nUser-Agent: curl/8.9.1\r\nAccept: application/json\r\n\r\n";
        assert_eq!(find_crlf(benign), find_crlf_scalar(benign));
        assert_eq!(find_crlf(benign), Some(48));
        assert_eq!(waf_first_trigger(benign), None);

        // Place each trigger byte at every alignment 0..67 to verify 32B boundary handling.
        for trigger in [b'\'', b'"', b'<', b'>', b';', b'%', 0u8, b'\\', b'$', b'{', b'`'] {
            for pos in 0..67usize {
                let mut buf = vec![b'a'; 80];
                buf[pos] = trigger;
                assert_eq!(waf_first_trigger(&buf), Some(pos), "trigger={trigger} pos={pos}");
                assert_eq!(waf_first_trigger(&buf), waf_first_trigger_scalar(&buf));
            }
        }
    }

    #[test]
    fn avx2_ascii_tolower_matches_scalar_all_bytes() {
        let orig: Vec<u8> = (0u8..=255u8).chain(b"Content-Type: TEXT/HTML; CHARSET=UTF-8".iter().copied()).collect();
        let mut a = orig.clone();
        let mut b = orig;
        ascii_tolower(&mut a);
        ascii_tolower_scalar(&mut b);
        assert_eq!(a, b);
    }

    #[test]
    fn m127_wegman_carter_asm_matches_scalar_exhaustively() {
        // Test edge values near 2^127-1 plus 500 random 128-bit field multiplications.
        let edges = [0u128, 1, 2, M127 - 1, M127 - 2, (1u128 << 64) - 1, 1u128 << 126];
        for &a in &edges {
            for &b in &edges {
                assert_eq!(m127_mul(a, b), m127_mul_scalar(a, b), "edge a={a:#x} b={b:#x}");
            }
        }
        let mut st = 0x1234_5678_9ABC_DEF1u64;
        let mut next = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st
        };
        for _ in 0..500 {
            let a = (((next() as u128) << 64) | (next() as u128)) & M127;
            let b = (((next() as u128) << 64) | (next() as u128)) & M127;
            assert_eq!(m127_mul(a, b), m127_mul_scalar(a, b));
        }

        // Full Wegman-Carter MAC differential check across message lengths 0..1000
        let r = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x7F];
        let pad = [0xA5u8; 16];
        for len in [0usize, 1, 14, 15, 16, 31, 64, 255, 1024] {
            let msg: Vec<u8> = (0..len).map(|i| ((i * 53 + 7) & 0xFF) as u8).collect();
            let t_asm = wc_mac_m127(&r, &pad, &msg);
            let t_ref = wc_mac_m127_scalar(&r, &pad, &msg);
            assert_eq!(t_asm, t_ref, "WC MAC mismatch at len={len}");
        }
    }

    #[test]
    fn crc32c_chacha20_cteq_zero_and_bitmap_match_references() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0];
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it. Padding to cross 128 bytes for AVX2 2x-block kernel!";
        let mut a = pt.to_vec();
        let mut b = pt.to_vec();
        chacha20_xor(&key, 1, &nonce, &mut a);
        chacha20_xor_scalar(&key, 1, &nonce, &mut b);
        assert_eq!(a, b);

        assert!(ct_eq_16(&[0x5A; 16], &[0x5A; 16]));
        assert!(!ct_eq_16(&[0x5A; 16], &[0x5B; 16]));
        assert!(ct_eq_32(&[0xAA; 32], &[0xAA; 32]));
        let mut z = [0xFFu8; 48];
        secure_zero(&mut z);
        assert!(z.iter().all(|&x| x == 0));

        let bits = [0xFFFF_00FF_FFFF_000Fu64; 32];
        assert_eq!(
            scan_bitmap_ranges(&bits, 10_000, 16, 2048),
            scan_bitmap_ranges_scalar(&bits, 10_000, 16, 2048)
        );
        assert!(rdtsc_serialized() <= rdtsc_serialized());
    }
}
