//! Production Hidden-Origin & Edge Streaming Request Handlers for RedeemedAegis.
//!
//! Supports:
//! 1. **`forward_to_upstream_http`**: Reverse-proxies decrypted `newnet`/AGT2
//!    tunnel requests to any real local/private HTTP/1.1 backend (FastAPI, Node,
//!    Rust, Go, Nginx, etc.).
//! 2. **`serve_static_dir`**: Serves a static site directly from a local folder
//!    (e.g., `site/guerrillacite/`, `site/guerrillalawfare/`) with strict
//!    path-traversal canonicalization, MIME types, `ETag`, `Cache-Control`, AND
//!    Cloudflare Pages-compatible `_headers` security header rules!
//! 3. **`stream_static_file_http`**: Direct zero-RAM chunked file streamer on
//!    `aegis-pop` for gigabyte-scale downloads (`downloads.guerrillacite.com`
//!    1.42 GB `.exe` installers & `latest.json`) with HTTP `Range` / `206 Partial
//!    Content`, `416`, `304 If-None-Match`, `HEAD`, and `Content-Disposition`!
//! 4. **`OriginVhostRouter`**: Host-header multi-vhost dispatcher inside a single
//!    `aegis-origin` process.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use aegis_asm::find_crlf;
use aegis_kv::compute_etag;
use aegis_tunnel::{TunnelHttpRequest, TunnelHttpResponse};
use aegis_waf::{find_header_end, HttpRequest};

/// Parse `http://host:port` or `host:port` into `(SocketAddr, host_header)`.
pub fn parse_upstream_target(spec: &str) -> Result<(SocketAddr, String), String> {
    let stripped = spec
        .trim()
        .strip_prefix("http://")
        .unwrap_or(spec.trim())
        .trim_end_matches('/');
    let host_port = if stripped.contains(':') {
        stripped.to_string()
    } else {
        format!("{stripped}:80")
    };
    let addr = host_port
        .to_socket_addrs()
        .map_err(|e| format!("resolve upstream '{host_port}': {e}"))?
        .next()
        .ok_or_else(|| format!("no socket address for '{host_port}'"))?;
    Ok((addr, host_port))
}

/// Normalize an HTTP `Host` header (strip `:port`, trailing dot, lowercase).
pub fn normalize_host_header(host: &str) -> String {
    let h = host.trim();
    let without_port = if h.starts_with('[') {
        h
    } else {
        h.split(':').next().unwrap_or(h)
    };
    without_port.trim_end_matches('.').to_ascii_lowercase()
}

/// Forward a decrypted tunnel HTTP request to a real upstream HTTP/1.1 backend.
pub fn forward_to_upstream_http(
    upstream_addr: SocketAddr,
    default_host: &str,
    req: TunnelHttpRequest,
    timeout: Duration,
) -> TunnelHttpResponse {
    let mut stream = match TcpStream::connect_timeout(&upstream_addr, timeout) {
        Ok(s) => s,
        Err(_) => {
            return TunnelHttpResponse {
                req_id: req.req_id,
                status: 502,
                headers: vec![
                    ("Content-Type".into(), "application/json".into()),
                    ("Cache-Control".into(), "no-store".into()),
                ],
                body: b"{\"error\":\"bad_gateway\"}".to_vec(),
            };
        }
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut wire = format!("{} {} HTTP/1.1\r\n", req.method, req.target);
    let mut has_host = false;
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("connection") || k.eq_ignore_ascii_case("content-length") {
            continue;
        }
        if k.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        wire.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_host {
        wire.push_str(&format!("Host: {default_host}\r\n"));
    }
    if !req.body.is_empty() {
        wire.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
    }
    wire.push_str("Connection: close\r\n\r\n");

    if stream.write_all(wire.as_bytes()).is_err()
        || (!req.body.is_empty() && stream.write_all(&req.body).is_err())
        || stream.flush().is_err()
    {
        return TunnelHttpResponse {
            req_id: req.req_id,
            status: 502,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: b"{\"error\":\"upstream_write_failed\"}".to_vec(),
        };
    }

    let mut raw = Vec::with_capacity(8192);
    let mut tmp = [0u8; 8192];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&tmp[..n]);
                if raw.len() > 16 * 1024 * 1024 {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    let Some(hend) = find_header_end(&raw) else {
        return TunnelHttpResponse {
            req_id: req.req_id,
            status: 502,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: b"{\"error\":\"invalid_upstream_response\"}".to_vec(),
        };
    };

    let head = String::from_utf8_lossy(&raw[..hend - 4]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("HTTP/1.1 502 Bad Gateway");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(502);

    let mut headers = Vec::new();
    let mut is_chunked = false;
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kn = k.trim();
            let kv = v.trim();
            if kn.eq_ignore_ascii_case("transfer-encoding")
                && kv.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
                continue;
            }
            if kn.eq_ignore_ascii_case("connection") {
                continue;
            }
            if kn.eq_ignore_ascii_case("content-length") {
                content_len = kv.parse().ok();
                continue;
            }
            headers.push((kn.to_string(), kv.to_string()));
        }
    }

    let body_raw = &raw[hend..];
    let body = if status == 204 || status == 304 || req.method == "HEAD" {
        Vec::new()
    } else if is_chunked {
        decode_chunked_response(body_raw)
    } else if let Some(cl) = content_len {
        body_raw[..cl.min(body_raw.len())].to_vec()
    } else {
        body_raw.to_vec()
    };

    TunnelHttpResponse {
        req_id: req.req_id,
        status,
        headers,
        body,
    }
}

fn decode_chunked_response(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(rel) = find_crlf(&data[pos..]) else {
            break;
        };
        let sz_s = String::from_utf8_lossy(&data[pos..pos + rel]);
        let sz_hex = sz_s.split(';').next().unwrap_or("").trim();
        let Ok(len) = usize::from_str_radix(sz_hex, 16) else {
            break;
        };
        pos += rel + 2;
        if len == 0 || pos + len > data.len() {
            break;
        }
        out.extend_from_slice(&data[pos..pos + len]);
        pos += len + 2;
    }
    out
}

pub fn mime_for_path(p: &Path) -> &'static str {
    match p
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("xml") => "application/xml",
        Some("txt" | "md") => "text/plain; charset=utf-8",
        Some("pdf") => "application/pdf",
        Some("exe") => "application/vnd.microsoft.portable-executable",
        Some("msi") => "application/x-msi",
        Some("zip") => "application/zip",
        Some("gz") => "application/gzip",
        Some("wasm") => "application/wasm",
        _ => "application/octet-stream",
    }
}

fn is_download_attachment_ext(p: &Path) -> bool {
    matches!(
        p.extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("exe" | "msi" | "zip" | "dmg" | "pkg" | "deb" | "rpm")
    )
}

/// Cloudflare Pages-compatible `_headers` rule block.
#[derive(Clone, Debug)]
pub struct HeaderRule {
    pub pattern: String,
    pub headers: Vec<(String, String)>,
}

/// Parse a `_headers` file (Cloudflare Pages / Netlify format) inside `root`.
pub fn load_headers_file(root: &Path) -> Vec<HeaderRule> {
    let path = root.join("_headers");
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut rules: Vec<HeaderRule> = Vec::new();
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let is_indented = raw.starts_with(' ') || raw.starts_with('\t');
        if !is_indented {
            rules.push(HeaderRule {
                pattern: trimmed.to_string(),
                headers: Vec::new(),
            });
        } else if let Some(rule) = rules.last_mut() {
            if let Some((k, v)) = trimmed.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if !key.is_empty()
                    && !key.contains('\r')
                    && !key.contains('\n')
                    && !val.contains('\r')
                    && !val.contains('\n')
                {
                    rule.headers.push((key.to_string(), val.to_string()));
                }
            }
        }
    }
    rules
}

fn header_pattern_matches(pattern: &str, req_path: &str) -> bool {
    if pattern == "/*" || pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return req_path.starts_with(prefix);
    }
    req_path == pattern
}

fn normalize_req_path_for_rules(req_path: &str) -> String {
    let mut out = String::with_capacity(req_path.len().max(1));
    let mut prev_slash = false;
    for ch in req_path.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    if !out.starts_with('/') {
        out.insert(0, '/');
    }
    out
}

pub fn matching_headers_for_path(rules: &[HeaderRule], req_path: &str) -> Vec<(String, String)> {
    let norm = normalize_req_path_for_rules(req_path);
    let mut out = Vec::new();
    for rule in rules {
        if header_pattern_matches(&rule.pattern, &norm) {
            for (k, v) in &rule.headers {
                out.push((k.clone(), v.clone()));
            }
        }
    }
    out
}

fn merge_headers(base: &mut Vec<(String, String)>, extra: &[(String, String)]) {
    for (k, v) in extra {
        if let Some(slot) = base.iter_mut().find(|(bk, _)| bk.eq_ignore_ascii_case(k)) {
            slot.1 = v.clone();
        } else {
            base.push((k.clone(), v.clone()));
        }
    }
}

fn is_hidden_filename(name: &str) -> bool {
    let base = name.split(':').next().unwrap_or(name).trim_end_matches(['.', ' ']);
    base.eq_ignore_ascii_case("_headers")
        || base.eq_ignore_ascii_case("_redirects")
        || (base.starts_with('.') && !base.eq_ignore_ascii_case(".well-known"))
}

fn is_hidden_static_rel(rel: &str) -> bool {
    for seg in rel.split('/') {
        if seg.is_empty() {
            continue;
        }
        if is_hidden_filename(seg) {
            return true;
        }
    }
    false
}

/// Resolve a request path inside `root` with strict canonical path-traversal,
/// case-insensitive hidden-file, percent-encoded traversal, and NTFS ADS confinement.
pub fn resolve_confined_static_file(root: &Path, raw_target: &str) -> Result<PathBuf, u16> {
    let raw_path = raw_target.split('?').next().unwrap_or("/");
    let rel = raw_path.trim_start_matches('/');
    let low = rel.to_ascii_lowercase();
    // Reject traversal, Windows backslashes, NTFS Alternate Data Streams (`:`), null bytes,
    // and encoded traversal/separator sequences.
    if rel.contains("..")
        || rel.contains('\\')
        || rel.contains('\0')
        || rel.contains(':')
        || low.contains("%2e")
        || low.contains("%2f")
        || low.contains("%5c")
        || low.contains("%00")
    {
        return Err(403);
    }
    if is_hidden_static_rel(rel) {
        return Err(404);
    }

    let canon_root = fs::canonicalize(root).map_err(|_| 500u16)?;
    let mut candidate = if rel.is_empty() {
        canon_root.join("index.html")
    } else {
        let p = canon_root.join(rel);
        if p.is_dir() {
            p.join("index.html")
        } else {
            p
        }
    };
    if !candidate.exists() && !rel.contains('.') {
        let with_html = canon_root.join(format!("{rel}.html"));
        if with_html.exists() {
            candidate = with_html;
        }
    }

    let canon_file = fs::canonicalize(&candidate).map_err(|_| 404u16)?;
    if !canon_file.starts_with(&canon_root) {
        return Err(403);
    }
    if canon_file
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(is_hidden_filename)
    {
        return Err(404);
    }
    if !canon_file.is_file() {
        return Err(404);
    }
    Ok(canon_file)
}

/// Serve a static directory safely from behind the encrypted `newnet`/AGT2 tunnel
/// with canonical path-traversal confinement and automatic `_headers` support!
pub fn serve_static_dir(root: &Path, req: TunnelHttpRequest) -> TunnelHttpResponse {
    if req.method != "GET" && req.method != "HEAD" {
        return TunnelHttpResponse {
            req_id: req.req_id,
            status: 405,
            headers: vec![("Allow".into(), "GET, HEAD".into())],
            body: Vec::new(),
        };
    }

    let raw_path = req.target.split('?').next().unwrap_or("/");
    let canon_file = match resolve_confined_static_file(root, &req.target) {
        Ok(p) => p,
        Err(403) => {
            return TunnelHttpResponse {
                req_id: req.req_id,
                status: 403,
                headers: vec![("Content-Type".into(), "text/plain".into())],
                body: b"forbidden".to_vec(),
            };
        }
        Err(500) => {
            return TunnelHttpResponse {
                req_id: req.req_id,
                status: 500,
                headers: vec![("Content-Type".into(), "text/plain".into())],
                body: b"static root missing".to_vec(),
            };
        }
        Err(_) => {
            // If a confined custom `404.html` exists in `root`, serve it with status 404
            // and matching `_headers` security headers so static 404 semantics stay identical
            // across edge layers (eliminates SPA catch-all 200 & two-layer 404 drift).
            if let Ok(not_found_path) = resolve_confined_static_file(root, "/404.html") {
                if let Ok(bytes) = fs::read(&not_found_path) {
                    let mut headers = vec![
                        ("Content-Type".into(), "text/html; charset=utf-8".into()),
                        ("Cache-Control".into(), "public, max-age=15".into()),
                    ];
                    let rules = load_headers_file(root);
                    let file_hdrs = matching_headers_for_path(&rules, "/404.html");
                    merge_headers(&mut headers, &file_hdrs);
                    return TunnelHttpResponse {
                        req_id: req.req_id,
                        status: 404,
                        headers,
                        body: if req.method == "HEAD" { Vec::new() } else { bytes },
                    };
                }
            }
            return TunnelHttpResponse {
                req_id: req.req_id,
                status: 404,
                headers: vec![
                    ("Content-Type".into(), "text/plain".into()),
                    ("Cache-Control".into(), "public, max-age=15".into()),
                ],
                body: b"404 Not Found".to_vec(),
            };
        }
    };

    match fs::read(&canon_file) {
        Ok(bytes) => {
            let etag = compute_etag(&bytes);
            let mime = mime_for_path(&canon_file);
            let cc = if mime.starts_with("text/html") {
                "public, max-age=60, stale-while-revalidate=300"
            } else {
                "public, max-age=86400"
            };
            let mut headers = vec![
                ("Content-Type".into(), mime.into()),
                ("Cache-Control".into(), cc.into()),
                ("ETag".into(), etag),
            ];
            if is_download_attachment_ext(&canon_file) {
                if let Some(fname) = canon_file.file_name().and_then(|s| s.to_str()) {
                    let safe: String = fname
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                        .collect();
                    if !safe.is_empty() {
                        headers.push((
                            "Content-Disposition".into(),
                            format!("attachment; filename=\"{safe}\""),
                        ));
                    }
                }
            }
            let rules = load_headers_file(root);
            let file_hdrs = matching_headers_for_path(&rules, raw_path);
            merge_headers(&mut headers, &file_hdrs);

            TunnelHttpResponse {
                req_id: req.req_id,
                status: 200,
                headers,
                body: if req.method == "HEAD" { Vec::new() } else { bytes },
            }
        }
        Err(_) => TunnelHttpResponse {
            req_id: req.req_id,
            status: 500,
            headers: vec![("Content-Type".into(), "text/plain".into())],
            body: b"read error".to_vec(),
        },
    }
}

/// Parse a single HTTP `Range: bytes=start-end` header against `total_len`.
/// Returns `Ok(Some((start, end_inclusive)))`, `Ok(None)` if no Range header,
/// or `Err(())` if unsatisfiable (416).
pub fn parse_single_byte_range(range_hdr: &str, total_len: u64) -> Result<(u64, u64), ()> {
    if total_len == 0 {
        return Err(());
    }
    let spec = range_hdr.trim().strip_prefix("bytes=").ok_or(())?.trim();
    // Only handle single byte-range (ignore multi-range by taking first invalid -> 416)
    if spec.contains(',') {
        return Err(());
    }
    let (start_s, end_s) = spec.split_once('-').ok_or(())?;
    let start_s = start_s.trim();
    let end_s = end_s.trim();
    if start_s.is_empty() {
        // Suffix range: bytes=-N
        let suffix: u64 = end_s.parse().map_err(|_| ())?;
        if suffix == 0 {
            return Err(());
        }
        let start = total_len.saturating_sub(suffix);
        Ok((start, total_len - 1))
    } else {
        let start: u64 = start_s.parse().map_err(|_| ())?;
        if start >= total_len {
            return Err(());
        }
        let end = if end_s.is_empty() {
            total_len - 1
        } else {
            let parsed_end: u64 = end_s.parse().map_err(|_| ())?;
            if parsed_end < start {
                return Err(());
            }
            parsed_end.min(total_len - 1)
        };
        Ok((start, end))
    }
}

/// Direct zero-RAM chunked file streamer for `aegis-pop` (e.g. `downloads.guerrillacite.com`
/// serving 1.42 GB `.exe` installers & `latest.json` with HTTP `Range`/`206`, `HEAD`,
/// `304 If-None-Match`, `Content-Disposition`, and `_headers`).
#[allow(clippy::too_many_arguments)]
pub fn stream_static_file_http<W: Write>(
    stream: &mut W,
    root: &Path,
    req: &HttpRequest,
    pop_id: &str,
    region: &str,
    node_id: &str,
    is_tls: bool,
    keep_alive: bool,
    download_attachments: bool,
    extra_headers: &[(String, String)],
    expose_debug_headers: bool,
) -> u16 {
    let debug_hdrs = if expose_debug_headers {
        format!(
            "X-Aegis-PoP: {pop_id} ({region})\r\nX-Aegis-NodeId: {node_id}\r\nX-Aegis-Cache: DIRECT-STREAM\r\n"
        )
    } else {
        String::new()
    };
    let write_simple = |stream: &mut W,
                        status: u16,
                        reason: &str,
                        hdrs: &[(&str, &str)],
                        body: &[u8]|
     -> u16 {
        let conn = if keep_alive {
            "Connection: keep-alive\r\nKeep-Alive: timeout=5, max=256\r\n"
        } else {
            "Connection: close\r\n"
        };
        let hsts = if is_tls {
            "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n"
        } else {
            ""
        };
        let mut head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\n{debug_hdrs}{hsts}{conn}",
            body.len()
        );
        for (k, v) in hdrs {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        let _ = stream.write_all(head.as_bytes());
        if !body.is_empty() && req.method != "HEAD" {
            let _ = stream.write_all(body);
        }
        let _ = stream.flush();
        status
    };

    if req.method != "GET" && req.method != "HEAD" {
        return write_simple(
            stream,
            405,
            "Method Not Allowed",
            &[("Allow", "GET, HEAD"), ("Content-Type", "text/plain")],
            b"Method Not Allowed",
        );
    }

    let canon_file = match resolve_confined_static_file(root, &req.raw_target) {
        Ok(p) => p,
        Err(403) => {
            return write_simple(
                stream,
                403,
                "Forbidden",
                &[("Content-Type", "text/plain")],
                b"403 Forbidden",
            );
        }
        Err(500) => {
            return write_simple(
                stream,
                500,
                "Internal Server Error",
                &[("Content-Type", "text/plain")],
                b"static root missing",
            );
        }
        Err(_) => {
            return write_simple(
                stream,
                404,
                "Not Found",
                &[
                    ("Content-Type", "text/plain"),
                    ("Cache-Control", "public, max-age=15"),
                ],
                b"404 Not Found",
            );
        }
    };

    let Ok(mut file) = File::open(&canon_file) else {
        return write_simple(
            stream,
            500,
            "Internal Server Error",
            &[("Content-Type", "text/plain")],
            b"read error",
        );
    };
    let Ok(meta) = file.metadata() else {
        return write_simple(
            stream,
            500,
            "Internal Server Error",
            &[("Content-Type", "text/plain")],
            b"stat error",
        );
    };
    let total_len = meta.len();
    let mtime_secs = meta
        .modified()
        .ok()
        .and_then(|m| m.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let etag = format!("\"{total_len:x}-{mtime_secs:x}\"");

    if let Some(inm) = req.header("if-none-match") {
        if inm.trim() == etag {
            return write_simple(stream, 304, "Not Modified", &[("ETag", &etag)], &[]);
        }
    }

    let (status, reason, start, send_len, content_range) =
        if let Some(range_hdr) = req.header("range") {
            match parse_single_byte_range(range_hdr, total_len) {
                Ok((s, e)) => (
                    206u16,
                    "Partial Content",
                    s,
                    e - s + 1,
                    Some(format!("bytes {s}-{e}/{total_len}")),
                ),
                Err(()) => {
                    let cr = format!("bytes */{total_len}");
                    return write_simple(
                        stream,
                        416,
                        "Range Not Satisfiable",
                        &[("Content-Range", &cr), ("Content-Type", "text/plain")],
                        b"Range Not Satisfiable",
                    );
                }
            }
        } else {
            (200u16, "OK", 0u64, total_len, None)
        };

    let mime = mime_for_path(&canon_file);
    let cc = if canon_file
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("latest.json"))
    {
        "public, max-age=60"
    } else if mime.starts_with("text/html") {
        "public, max-age=60, stale-while-revalidate=300"
    } else {
        "public, max-age=86400"
    };

    let mut headers = vec![
        ("Content-Type".into(), mime.into()),
        ("Cache-Control".into(), cc.into()),
        ("Accept-Ranges".into(), "bytes".into()),
        ("ETag".into(), etag),
        ("X-Content-Type-Options".into(), "nosniff".into()),
    ];
    if let Some(cr) = content_range {
        headers.push(("Content-Range".into(), cr));
    }
    if download_attachments && is_download_attachment_ext(&canon_file) {
        if let Some(fname) = canon_file.file_name().and_then(|s| s.to_str()) {
            let safe: String = fname
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                .collect();
            if !safe.is_empty() {
                headers.push((
                    "Content-Disposition".into(),
                    format!("attachment; filename=\"{safe}\""),
                ));
            }
        }
    }
    let rules = load_headers_file(root);
    let file_hdrs = matching_headers_for_path(&rules, &req.path);
    merge_headers(&mut headers, &file_hdrs);
    merge_headers(&mut headers, extra_headers);

    let has_hsts = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("strict-transport-security"));
    let hsts = if is_tls && !has_hsts {
        "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n"
    } else {
        ""
    };
    let conn = if keep_alive {
        "Connection: keep-alive\r\nKeep-Alive: timeout=5, max=256\r\n"
    } else {
        "Connection: close\r\n"
    };

    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {send_len}\r\n{debug_hdrs}{hsts}{conn}"
    );
    for (k, v) in &headers {
        if k.eq_ignore_ascii_case("content-length") || k.eq_ignore_ascii_case("connection") {
            continue;
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");

    if stream.write_all(head.as_bytes()).is_err() {
        return status;
    }

    if req.method != "HEAD" && send_len > 0 {
        if start > 0 && file.seek(SeekFrom::Start(start)).is_err() {
            return status;
        }
        let mut remaining = send_len;
        let mut chunk = vec![0u8; 64 * 1024];
        while remaining > 0 {
            let to_read = (remaining as usize).min(chunk.len());
            match file.read(&mut chunk[..to_read]) {
                Ok(0) => break,
                Ok(n) => {
                    if stream.write_all(&chunk[..n]).is_err() {
                        break;
                    }
                    remaining -= n as u64;
                }
                Err(_) => break,
            }
        }
    }
    let _ = stream.flush();
    status
}

/// Target for an `aegis-origin` virtual host route.
#[derive(Clone, Debug)]
pub enum OriginRouteTarget {
    StaticDir(PathBuf),
    UpstreamHttp {
        addr: SocketAddr,
        host: String,
        timeout: Duration,
    },
}

/// Multi-vhost router inside a single `aegis-origin` process.
pub struct OriginVhostRouter {
    routes: HashMap<String, OriginRouteTarget>,
    default: Option<OriginRouteTarget>,
}

impl OriginVhostRouter {
    pub fn new(default: Option<OriginRouteTarget>) -> Self {
        Self {
            routes: HashMap::new(),
            default,
        }
    }

    pub fn add_route(&mut self, host: &str, target: OriginRouteTarget) {
        self.routes.insert(normalize_host_header(host), target);
    }

    pub fn handle(&self, req: TunnelHttpRequest) -> TunnelHttpResponse {
        let host = req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| normalize_host_header(v))
            .unwrap_or_default();
        let target = self.routes.get(&host).or(self.default.as_ref());
        match target {
            Some(OriginRouteTarget::StaticDir(root)) => serve_static_dir(root, req),
            Some(OriginRouteTarget::UpstreamHttp {
                addr,
                host: up_host,
                timeout,
            }) => forward_to_upstream_http(*addr, up_host, req, *timeout),
            None => TunnelHttpResponse {
                req_id: req.req_id,
                status: 404,
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: format!("{{\"error\":\"unknown_origin_vhost\",\"host\":\"{host}\"}}").into_bytes(),
            },
        }
    }
}
