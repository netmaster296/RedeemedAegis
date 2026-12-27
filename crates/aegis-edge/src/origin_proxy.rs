//! Production Hidden-Origin Request Handlers for `aegis-origin` (Cloudflared Competitor).
//!
//! Supports BOTH:
//! 1. **`forward_to_upstream_http`**: Reverse-proxies decrypted `newnet`/AGT2
//!    tunnel requests to any real local/private HTTP/1.1 backend (Node, Python,
//!    Rust, Go, Nginx, Next.js, Django, etc.).
//! 2. **`serve_static_dir`**: Serves a static site directly from a local folder
//!    (e.g., Hugo/Astro/Vite/HTML build output for `guerrillacite.com`) with
//!    strict path-traversal canonicalization, MIME types, `ETag`, and `Cache-Control`.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

use aegis_asm::find_crlf;
use aegis_kv::compute_etag;
use aegis_tunnel::{TunnelHttpRequest, TunnelHttpResponse};
use aegis_waf::find_header_end;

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

/// Forward a decrypted tunnel HTTP request to a real upstream HTTP/1.1 backend.
pub fn forward_to_upstream_http(
    upstream_addr: SocketAddr,
    default_host: &str,
    req: TunnelHttpRequest,
    timeout: Duration,
) -> TunnelHttpResponse {
    let mut stream = match TcpStream::connect_timeout(&upstream_addr, timeout) {
        Ok(s) => s,
        Err(e) => {
            return TunnelHttpResponse {
                req_id: req.req_id,
                status: 502,
                headers: vec![
                    ("Content-Type".into(), "application/json".into()),
                    ("Cache-Control".into(), "no-store".into()),
                ],
                body: format!("{{\"error\":\"upstream_unreachable\",\"detail\":\"{e}\"}}").into_bytes(),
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
                if raw.len() > 8 * 1024 * 1024 {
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
    let body = if is_chunked {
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

fn mime_for_path(p: &Path) -> &'static str {
    match p
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("xml") => "application/xml",
        Some("txt" | "md") => "text/plain; charset=utf-8",
        Some("pdf") => "application/pdf",
        _ => "application/octet-stream",
    }
}

/// Serve a static directory safely from behind the encrypted `newnet`/AGT2 tunnel
/// with canonical path-traversal confinement!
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
    let rel = raw_path.trim_start_matches('/');
    // Strict defense against path traversal before filesystem resolution
    if rel.contains("..") || rel.contains('\\') || rel.contains('\0') {
        return TunnelHttpResponse {
            req_id: req.req_id,
            status: 403,
            headers: vec![("Content-Type".into(), "text/plain".into())],
            body: b"forbidden".to_vec(),
        };
    }

    let Ok(canon_root) = fs::canonicalize(root) else {
        return TunnelHttpResponse {
            req_id: req.req_id,
            status: 500,
            headers: vec![("Content-Type".into(), "text/plain".into())],
            body: b"static root missing".to_vec(),
        };
    };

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

    let Ok(canon_file) = fs::canonicalize(&candidate) else {
        return TunnelHttpResponse {
            req_id: req.req_id,
            status: 404,
            headers: vec![
                ("Content-Type".into(), "text/plain".into()),
                ("Cache-Control".into(), "public, max-age=15".into()),
            ],
            body: b"404 Not Found".to_vec(),
        };
    };

    // Enforce strict confinement inside `canon_root` (blocks symlink escape!)
    if !canon_file.starts_with(&canon_root) {
        return TunnelHttpResponse {
            req_id: req.req_id,
            status: 403,
            headers: vec![("Content-Type".into(), "text/plain".into())],
            body: b"forbidden".to_vec(),
        };
    }

    match fs::read(&canon_file) {
        Ok(bytes) => {
            let etag = compute_etag(&bytes);
            let mime = mime_for_path(&canon_file);
            let cc = if mime.starts_with("text/html") {
                "public, max-age=60, stale-while-revalidate=300"
            } else {
                "public, max-age=86400"
            };
            TunnelHttpResponse {
                req_id: req.req_id,
                status: 200,
                headers: vec![
                    ("Content-Type".into(), mime.into()),
                    ("Cache-Control".into(), cc.into()),
                    ("ETag".into(), etag),
                ],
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
