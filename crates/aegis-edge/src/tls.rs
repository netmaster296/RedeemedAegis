//! Native TLS 1.3 (`rustls`) Termination, Hot-Reloadable PEM Certificates,
//! Zero-Spend Self-Signed Dev Cert Generation (`rcgen`), and `:80` ACME HTTP-01
//! Challenge + HTTPS Redirect Listener.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs;
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use aegis_waf::{parse_http_request, ParseError};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;

#[derive(Debug)]
struct SniCertResolver {
    default_cert: RwLock<Arc<CertifiedKey>>,
    exact: RwLock<HashMap<String, Arc<CertifiedKey>>>,
    wildcards: RwLock<HashMap<String, Arc<CertifiedKey>>>,
}

impl SniCertResolver {
    fn new(default_cert: Arc<CertifiedKey>) -> Self {
        Self {
            default_cert: RwLock::new(default_cert),
            exact: RwLock::new(HashMap::new()),
            wildcards: RwLock::new(HashMap::new()),
        }
    }

    fn set_default(&self, cert: Arc<CertifiedKey>) {
        *self.default_cert.write().unwrap() = cert;
    }

    fn register(&self, hostnames: &[String], cert: Arc<CertifiedKey>) {
        let mut exact = self.exact.write().unwrap();
        let mut wild = self.wildcards.write().unwrap();
        for raw in hostnames {
            let h = raw.trim().trim_end_matches('.').to_ascii_lowercase();
            if h.is_empty() {
                continue;
            }
            if let Some(parent) = h.strip_prefix("*.") {
                wild.insert(parent.to_string(), Arc::clone(&cert));
            } else {
                exact.insert(h, Arc::clone(&cert));
            }
        }
    }
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(sni) = client_hello.server_name() {
            let norm = sni.trim().trim_end_matches('.').to_ascii_lowercase();
            if let Some(ck) = self.exact.read().unwrap().get(&norm) {
                return Some(Arc::clone(ck));
            }
            if let Some((_, parent)) = norm.split_once('.') {
                if let Some(ck) = self.wildcards.read().unwrap().get(parent) {
                    return Some(Arc::clone(ck));
                }
            }
        }
        Some(Arc::clone(&self.default_cert.read().unwrap()))
    }
}

fn load_certified_key(cert_pem: &[u8], key_pem: &[u8]) -> Result<Arc<CertifiedKey>, String> {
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
    let provider = rustls::crypto::ring::default_provider();
    let signing_key = provider
        .key_provider
        .load_private_key(key)
        .map_err(|e| format!("load private key: {e}"))?;
    let ck = CertifiedKey::new(certs, signing_key);
    ck.keys_match()
        .map_err(|e| format!("TLS cert/key mismatch: {e}"))?;
    Ok(Arc::new(ck))
}

/// Thread-safe, hot-reloadable multi-domain SNI `rustls` TLS 1.3 + TLS 1.2 ServerConfig holder.
pub struct TlsManager {
    resolver: Arc<SniCertResolver>,
    config: Arc<ServerConfig>,
}

impl TlsManager {
    pub fn from_pem_bytes(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, String> {
        let default_ck = load_certified_key(cert_pem, key_pem)?;
        let resolver = Arc::new(SniCertResolver::new(default_ck));
        let cfg = build_server_config_with_resolver(Arc::clone(&resolver))?;
        Ok(Self {
            resolver,
            config: Arc::new(cfg),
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

    /// Register or hot-reload an SNI certificate for one or more hostnames (exact or `*.domain`).
    pub fn add_sni_cert_from_pem_bytes(
        &self,
        hostnames: &[String],
        cert_pem: &[u8],
        key_pem: &[u8],
    ) -> Result<(), String> {
        let ck = load_certified_key(cert_pem, key_pem)?;
        self.resolver.register(hostnames, ck);
        Ok(())
    }

    /// Load or hot-reload an SNI certificate from disk PEM files for one or more hostnames.
    pub fn add_sni_cert_from_pem_files(
        &self,
        hostnames: &[String],
        cert_path: &Path,
        key_path: &Path,
    ) -> Result<(), String> {
        let cert_pem =
            fs::read(cert_path).map_err(|e| format!("read cert {}: {e}", cert_path.display()))?;
        let key_pem =
            fs::read(key_path).map_err(|e| format!("read key {}: {e}", key_path.display()))?;
        self.add_sni_cert_from_pem_bytes(hostnames, &cert_pem, &key_pem)
    }

    /// Zero-downtime default certificate reload (e.g., after `certbot renew`).
    pub fn reload_from_pem_files(&self, cert_path: &Path, key_path: &Path) -> Result<(), String> {
        let cert_pem =
            fs::read(cert_path).map_err(|e| format!("read cert {}: {e}", cert_path.display()))?;
        let key_pem =
            fs::read(key_path).map_err(|e| format!("read key {}: {e}", key_path.display()))?;
        let next = load_certified_key(&cert_pem, &key_pem)?;
        self.resolver.set_default(next);
        Ok(())
    }

    pub fn current_config(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.config)
    }
}

fn build_server_config_with_resolver(
    resolver: Arc<SniCertResolver>,
) -> Result<ServerConfig, String> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("rustls versions: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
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
        let active_conns = Arc::new(AtomicUsize::new(0));
        const MAX_ACME_CONNS: usize = 256;
        let thread = thread::spawn(move || {
            while !sd_c.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        if sd_c.load(Ordering::Relaxed) {
                            break;
                        }
                        if active_conns.fetch_add(1, Ordering::AcqRel) >= MAX_ACME_CONNS {
                            active_conns.fetch_sub(1, Ordering::AcqRel);
                            let _ = stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            continue;
                        }
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                        let ch = Arc::clone(&ch_c);
                        let wr = acme_webroot.clone();
                        let ac = Arc::clone(&active_conns);
                        thread::spawn(move || {
                            struct Guard(Arc<AtomicUsize>);
                            impl Drop for Guard {
                                fn drop(&mut self) {
                                    self.0.fetch_sub(1, Ordering::AcqRel);
                                }
                            }
                            let _g = Guard(ac);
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

    // Redirect all other HTTP traffic cleanly to HTTPS (reject empty/invalid Host to prevent open redirect!)
    let raw_host = req.host().unwrap_or("");
    let host_only = raw_host.split(':').next().unwrap_or(raw_host);
    let safe_host: String = host_only
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .collect();
    if safe_host.is_empty() || safe_host.starts_with('.') || safe_host.starts_with('-') {
        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = stream.flush();
        return;
    }
    let mut target: String = if req.raw_target.starts_with('/') {
        req.raw_target
            .chars()
            .filter(|&c| (c as u32) >= 0x20 && c != '\x7f' && c != '\\')
            .collect()
    } else {
        "/".to_string()
    };
    while target.starts_with("//") {
        target.remove(0);
    }
    if target.is_empty() {
        target.push('/');
    }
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
