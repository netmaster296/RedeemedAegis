//! Native TLS 1.3 (`rustls`) Termination, Hot-Reloadable PEM Certificates,
//! Zero-Spend Self-Signed Dev Cert Generation (`rcgen`), and `:80` ACME HTTP-01
//! Challenge + HTTPS Redirect Listener.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs;
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use aegis_waf::{parse_http_request, ParseError};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;

/// Thread-safe, hot-reloadable `rustls` TLS 1.3 + TLS 1.2 ServerConfig holder.
pub struct TlsManager {
    config: RwLock<Arc<ServerConfig>>,
}

impl TlsManager {
    pub fn from_pem_bytes(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, String> {
        let cfg = build_server_config(cert_pem, key_pem)?;
        Ok(Self {
            config: RwLock::new(Arc::new(cfg)),
        })
    }

    pub fn from_pem_files(cert_path: &Path, key_path: &Path) -> Result<Self, String> {
        let cert_pem =
            fs::read(cert_path).map_err(|e| format!("read cert {}: {e}", cert_path.display()))?;
        let key_pem =
            fs::read(key_path).map_err(|e| format!("read key {}: {e}", key_path.display()))?;
        Self::from_pem_bytes(&cert_pem, &key_pem)
    }

    /// Generate a valid ECDSA/Ed25519 SAN X.509 certificate for `$0` local HTTPS
    /// testing (e.g., `["guerrillacite.com", "www.guerrillacite.com", "localhost", "127.0.0.1"]`).
    pub fn generate_self_signed(domains: &[String]) -> Result<(Self, String, String), String> {
        let mut names = domains.to_vec();
        if !names.iter().any(|n| n == "localhost") {
            names.push("localhost".into());
        }
        if !names.iter().any(|n| n == "127.0.0.1") {
            names.push("127.0.0.1".into());
        }
        let ck = rcgen::generate_simple_self_signed(names)
            .map_err(|e| format!("rcgen self-signed cert failed: {e}"))?;
        let cert_pem = ck.cert.pem();
        let key_pem = ck.key_pair.serialize_pem();
        let mgr = Self::from_pem_bytes(cert_pem.as_bytes(), key_pem.as_bytes())?;
        Ok((mgr, cert_pem, key_pem))
    }

    /// Zero-downtime certificate reload (e.g., after `certbot renew`).
    pub fn reload_from_pem_files(&self, cert_path: &Path, key_path: &Path) -> Result<(), String> {
        let cert_pem =
            fs::read(cert_path).map_err(|e| format!("read cert {}: {e}", cert_path.display()))?;
        let key_pem =
            fs::read(key_path).map_err(|e| format!("read key {}: {e}", key_path.display()))?;
        let next = build_server_config(&cert_pem, &key_pem)?;
        *self.config.write().unwrap() = Arc::new(next);
        Ok(())
    }

    pub fn current_config(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.config.read().unwrap())
    }
}

fn build_server_config(cert_pem: &[u8], key_pem: &[u8]) -> Result<ServerConfig, String> {
    let mut cert_reader = BufReader::new(cert_pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse cert PEM: {e}"))?;
    if certs.is_empty() {
        return Err("no certificates found in cert PEM".into());
    }

    let mut key_reader = BufReader::new(key_pem);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| format!("parse private key PEM: {e}"))?
        .ok_or_else(|| "no private key found in key PEM".to_string())?;

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("rustls versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("rustls cert/key mismatch: {e}"))?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

/// Port `:80` ACME HTTP-01 Challenge Responder + Automatic `301` HTTPS Redirector.
///
/// Serves `GET /.well-known/acme-challenge/<token>` from either `acme_webroot`
/// (compatible with `certbot certonly --webroot` / `acme.sh`) or an in-memory
/// challenge map, and redirects all other HTTP traffic cleanly to `https://`.
pub struct AcmeHttpRedirectServer {
    pub listen_addr: SocketAddr,
    challenges: Arc<RwLock<HashMap<String, String>>>,
    shutdown: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl AcmeHttpRedirectServer {
    pub fn spawn(
        bind_addr: SocketAddr,
        https_port: u16,
        acme_webroot: Option<PathBuf>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(bind_addr)?;
        let listen_addr = listener.local_addr()?;
        let challenges: Arc<RwLock<HashMap<String, String>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let shutdown = Arc::new(AtomicBool::new(false));

        let ch_c = Arc::clone(&challenges);
        let sd_c = Arc::clone(&shutdown);
        let thread = thread::spawn(move || {
            while !sd_c.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        if sd_c.load(Ordering::Relaxed) {
                            break;
                        }
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                        let ch = Arc::clone(&ch_c);
                        let wr = acme_webroot.clone();
                        thread::spawn(move || {
                            handle_acme_or_redirect(&mut stream, https_port, &ch, wr.as_deref());
                        });
                    }
                    Err(_) => {
                        if sd_c.load(Ordering::Relaxed) {
                            break;
                        }
                    }
                }
            }
        });

        Ok(Self {
            listen_addr,
            challenges,
            shutdown,
            thread: Some(thread),
        })
    }

    pub fn set_challenge_token(&self, token: impl Into<String>, key_authorization: impl Into<String>) {
        self.challenges
            .write()
            .unwrap()
            .insert(token.into(), key_authorization.into());
    }

    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect_timeout(&self.listen_addr, Duration::from_millis(50));
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn is_safe_acme_token(tok: &str) -> bool {
    !tok.is_empty()
        && tok.len() <= 128
        && tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn handle_acme_or_redirect(
    stream: &mut TcpStream,
    https_port: u16,
    challenges: &RwLock<HashMap<String, String>>,
    webroot: Option<&Path>,
) {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let req = loop {
        match parse_http_request(&buf) {
            Ok((r, _)) => break r,
            Err(ParseError::Incomplete) => match stream.read(&mut tmp) {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.len() > 16_384 {
                        return;
                    }
                }
            },
            Err(_) => {
                let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                return;
            }
        }
    };

    if let Some(tok) = req.path.strip_prefix("/.well-known/acme-challenge/") {
        if is_safe_acme_token(tok) {
            if let Some(val) = challenges.read().unwrap().get(tok).cloned() {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{val}",
                    val.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                return;
            }
            if let Some(root) = webroot {
                let p = root.join(".well-known").join("acme-challenge").join(tok);
                if let Ok(bytes) = fs::read(&p) {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bytes.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(&bytes);
                    let _ = stream.flush();
                    return;
                }
            }
        }
        let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = stream.flush();
        return;
    }

    // Redirect all other HTTP traffic cleanly to HTTPS
    let raw_host = req.host().unwrap_or("localhost");
    let host_only = raw_host.split(':').next().unwrap_or(raw_host);
    let safe_host: String = host_only
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .collect();
    let target = if req.raw_target.starts_with('/') {
        req.raw_target.replace(['\r', '\n'], "")
    } else {
        "/".to_string()
    };
    let location = if https_port == 443 {
        format!("https://{safe_host}{target}")
    } else {
        format!("https://{safe_host}:{https_port}{target}")
    };
    let resp = format!(
        "HTTP/1.1 301 Moved Permanently\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}
