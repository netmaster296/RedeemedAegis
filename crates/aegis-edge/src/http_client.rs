//! Minimal zero-dependency synchronous HTTP/1.1 client for local testing,
//! benchmarks, `aegis-ctl`, and dashboard attack simulation.

#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct SimpleHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl SimpleHttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

pub fn send_raw_http(addr: SocketAddr, raw_request: &[u8], timeout: Duration) -> Result<SimpleHttpResponse, String> {
    let mut stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    stream.write_all(raw_request).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;

    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let mut header_end = None;
    let mut expected_len: Option<usize> = None;

    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    if let Some(pos) = aegis_waf::find_header_end(&buf) {
                        header_end = Some(pos);
                        let head_str = String::from_utf8_lossy(&buf[..pos]);
                        for line in head_str.split("\r\n").skip(1) {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    expected_len = v.trim().parse::<usize>().ok();
                                }
                            }
                        }
                    }
                }
                if let (Some(hend), Some(cl)) = (header_end, expected_len) {
                    if buf.len() >= hend + cl {
                        break;
                    }
                }
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(e) => return Err(e.to_string()),
        }
    }

    let Some(hend) = header_end else {
        return Err(format!("incomplete HTTP response ({} bytes)", buf.len()));
    };
    let head = String::from_utf8_lossy(&buf[..hend - 4]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or("missing status line")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("invalid status code")?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    let body = if let Some(cl) = expected_len {
        let end = (hend + cl).min(buf.len());
        buf[hend..end].to_vec()
    } else {
        buf[hend..].to_vec()
    };
    Ok(SimpleHttpResponse {
        status,
        headers,
        body,
    })
}

pub fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Result<SimpleHttpResponse, String> {
    let mut raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: edge.aegis.local\r\nUser-Agent: aegis-client/0.1\r\nAccept: */*\r\nConnection: close\r\n"
    );
    let mut has_ua = false;
    let mut has_host = false;
    for (k, _) in extra_headers {
        if k.eq_ignore_ascii_case("user-agent") {
            has_ua = true;
        }
        if k.eq_ignore_ascii_case("host") {
            has_host = true;
        }
    }
    if has_ua || has_host {
        raw = format!("{method} {path} HTTP/1.1\r\nConnection: close\r\n");
        if !has_host {
            raw.push_str("Host: edge.aegis.local\r\n");
        }
        if !has_ua {
            raw.push_str("User-Agent: aegis-client/0.1\r\n");
        }
    }
    for (k, v) in extra_headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    raw.push_str("\r\n");
    let mut bytes = raw.into_bytes();
    bytes.extend_from_slice(body);
    send_raw_http(addr, &bytes, Duration::from_secs(5))
}
