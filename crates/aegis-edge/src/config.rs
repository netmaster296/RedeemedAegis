//! Persistent Site Configuration (`aegis.toml`) & `newnet` Identity Keyfile Manager.
//!
//! Enables deploying RedeemedAegis for real multi-domain production workloads
//! (e.g. `guerrillacite.com`, `billing.guerrillacite.com`, `downloads.guerrillacite.com`,
//! `guerillacite.com`, `guerrillalawfare.legal`, `guerillalawfare.legal`) with
//! persistent cryptographic identities (`NEWNET-CERT1`), multi-cert SNI TLS 1.3,
//! per-host routing/redirects/large-file streaming, DNS zones, custom WAF rules,
//! and outbound-only `aegis-origin` connectors.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use aegis_asm::secure_zero;
use aegis_dns::{DnsEngine, DnsRecord, RData};
use aegis_tunnel::NewnetIdentity;
use aegis_waf::{CustomRule, WafMode};
use rand::RngCore;

/// Strip `#` comments outside of double-quoted strings so URLs or headers
/// containing `#` (e.g. `https://guerrillacite.com/#download`) parse intact.
fn strip_toml_comment(raw: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in raw.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return raw[..idx].trim(),
            _ => {}
        }
    }
    raw.trim()
}

fn unquote_toml_val(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        // Only unescape `\"` so Windows paths like `C:\temp\new\cert.pem` stay intact.
        inner.replace("\\\"", "\"")
    } else {
        s.to_string()
    }
}

fn parse_csv_list(val: &str) -> Vec<String> {
    val.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Write sensitive private key material with mode `0600` on Unix so secrets
/// are never world-readable even momentarily at creation time.
fn write_private_file(path: &Path, content: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("write private file {}: {e}", path.display()))?;
        f.write_all(content)
            .map_err(|e| format!("write private file {}: {e}", path.display()))?;
        return Ok(());
    }
    #[cfg(not(unix))]
    {
        fs::write(path, content)
            .map_err(|e| format!("write private file {}: {e}", path.display()))
    }
}

/// Load a persistent 32-byte `newnet` identity secret from `path`, or generate
/// and save a fresh cryptographic identity if the file does not exist.
pub fn load_or_create_identity(service_name: &str, path: &Path) -> Result<NewnetIdentity, String> {
    if path.exists() {
        let text = fs::read_to_string(path)
            .map_err(|e| format!("read keyfile {}: {e}", path.display()))?;
        let hex_line = text
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'))
            .ok_or_else(|| format!("empty keyfile {}", path.display()))?;
        let bytes = hex::decode(hex_line)
            .map_err(|e| format!("invalid hex in {}: {e}", path.display()))?;
        if bytes.len() != 32 {
            return Err(format!(
                "keyfile {} must be 32 bytes (64 hex chars)",
                path.display()
            ));
        }
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&bytes);
        let id = NewnetIdentity::from_secret(service_name, secret);
        secure_zero(&mut secret);
        Ok(id)
    } else {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
            }
        }
        let mut secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut secret);
        let id = NewnetIdentity::from_secret(service_name, secret);
        let content = format!(
            "# RedeemedAegis newnet Identity Keyfile (KEEP PRIVATE!)\n\
             # service = {service_name}\n\
             # node_id = {}\n\
             # x25519_pub = {}\n\
             {}\n",
            id.node_id,
            hex::encode(id.x25519_pub()),
            hex::encode(secret)
        );
        secure_zero(&mut secret);
        write_private_file(path, content.as_bytes())?;
        Ok(id)
    }
}

pub fn decode_hex_32(hex_str: &str, label: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(hex_str.trim()).map_err(|e| format!("invalid {label} hex: {e}"))?;
    if raw.len() != 32 {
        return Err(format!("{label} must be 32 bytes (64 hex chars)"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

#[derive(Clone, Debug)]
pub struct DnsRecordSpec {
    pub name: String,
    pub rtype: String,
    pub ttl: u32,
    pub value: String,
}

#[derive(Clone, Debug)]
pub struct SniCertSpec {
    pub hostnames: Vec<String>,
    pub cert_pem: String,
    pub key_pem: String,
}

/// Strictly parse and validate a loopback-only HTTP streaming upstream URL
/// (`http://127.0.0.1:<port>` or `http://[::1]:<port>`).
///
/// SSRF Guard: rejects non-loopback hosts, DNS hostnames, `https://`, userinfo
/// (`@`), paths (`/`), queries (`?`), fragments (`#`), percent-encoding,
/// control/whitespace characters, leading-zero/`+` ports, and port `0`.
pub fn parse_loopback_http_stream_url(raw: &str) -> Result<SocketAddr, String> {
    if raw.is_empty() || raw.bytes().any(|b| !(0x21..=0x7E).contains(&b)) {
        return Err("upstream_http_stream contains empty, whitespace, control, or non-ASCII bytes".into());
    }
    let rest = raw
        .strip_prefix("http://")
        .ok_or_else(|| "upstream_http_stream must start with lowercase 'http://'".to_string())?;
    if rest.contains(['/', '?', '#', '@', '\\', '%']) {
        return Err(
            "upstream_http_stream must not contain path, query, fragment, userinfo, or escapes"
                .into(),
        );
    }
    let (ip, port_str) = if let Some(p) = rest.strip_prefix("127.0.0.1:") {
        (IpAddr::V4(Ipv4Addr::LOCALHOST), p)
    } else if let Some(p) = rest.strip_prefix("[::1]:") {
        (IpAddr::V6(Ipv6Addr::LOCALHOST), p)
    } else {
        return Err(
            "upstream_http_stream must target loopback 'http://127.0.0.1:<port>' or 'http://[::1]:<port>'"
                .into(),
        );
    };
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("upstream_http_stream port must be a canonical integer in 1..=65535".into());
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| "upstream_http_stream port out of range 1..=65535".to_string())?;
    if port == 0 {
        return Err("upstream_http_stream port must be in 1..=65535".into());
    }
    Ok(SocketAddr::new(ip, port))
}

/// Per-Host virtual routing rule on `aegis-pop`.
#[derive(Clone, Debug)]
pub struct VhostSpec {
    pub host: String,
    pub aliases: Vec<String>,
    /// Route to a specific connected `aegis-origin` ID (or `None` for Maglev pool).
    pub origin: Option<String>,
    /// Direct zero-RAM streaming static/downloads directory on `aegis-pop`.
    pub static_dir: Option<String>,
    /// Direct zero-RAM 64 KiB streaming loopback HTTP upstream (`http://127.0.0.1:<port>` or `http://[::1]:<port>`).
    pub upstream_http_stream: Option<String>,
    /// Permanent HTTP redirect target base (e.g. `https://example.com`).
    pub redirect: Option<String>,
    pub redirect_status: u16,
    pub preserve_path: bool,
    pub cache: bool,
    pub waf_bypass_paths: Vec<String>,
    pub download_attachments: bool,
    pub headers: Vec<(String, String)>,
}

impl VhostSpec {
    pub fn new(host: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            aliases: Vec::new(),
            origin: None,
            static_dir: None,
            upstream_http_stream: None,
            redirect: None,
            redirect_status: 301,
            preserve_path: true,
            cache: true,
            waf_bypass_paths: Vec::new(),
            download_attachments: true,
            headers: Vec::new(),
        }
    }

    /// Validate security invariants on this vhost rule (SSRF guard + conflict check).
    pub fn validate(&self) -> Result<(), String> {
        if let Some(ref upstream) = self.upstream_http_stream {
            parse_loopback_http_stream_url(upstream)
                .map_err(|e| format!("vhost '{}': {e}", self.host))?;
            if self.static_dir.is_some() {
                return Err(format!(
                    "vhost '{}': static_dir and upstream_http_stream cannot both be set",
                    self.host
                ));
            }
            if self.redirect.is_some() {
                return Err(format!(
                    "vhost '{}': redirect and upstream_http_stream cannot both be set",
                    self.host
                ));
            }
            if self.origin.is_some() {
                return Err(format!(
                    "vhost '{}': origin and upstream_http_stream cannot both be set",
                    self.host
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct PopConfig {
    pub domain: String,
    pub pop_id: String,
    pub region: String,
    pub http_bind: String,
    pub https_bind: String,
    pub tunnel_bind: String,
    pub dns_udp_bind: String,
    pub dns_tcp_bind: String,
    pub dash_bind: String,
    pub cert_pem: String,
    pub key_pem: String,
    pub acme_webroot: String,
    pub auto_self_signed: bool,
    pub sni_certs: Vec<SniCertSpec>,
    pub pop_key_file: String,
    pub pq_psk_hex: String,
    pub gossip_secret_hex: String,
    pub waf_mode: String,
    pub under_attack_mode: bool,
    pub trust_client_ip_headers: bool,
    pub reject_unknown_hosts: Option<bool>,
    pub expose_debug_headers: bool,
    pub enable_doh: bool,
    pub origin_timeout_secs: u64,
    pub enable_default_worker: bool,
    pub per_ip_rps: u64,
    pub per_ip_burst: u64,
    pub challenge_ttl_secs: u64,
    pub challenge_pow_bits: u8,
    pub allowed_origins: HashMap<String, String>, // origin_id -> x25519_pub_hex
    pub vhosts: Vec<VhostSpec>,
    pub dns_records: Vec<DnsRecordSpec>,
    pub dns_blocklist: Vec<String>,
    pub waf_custom_rules: Vec<(String, String)>, // (rule_id, dsl_expr)
}

impl PopConfig {
    pub fn parse_str(input: &str) -> Result<Self, String> {
        let mut cfg = Self {
            domain: "guerrillacite.com".into(),
            pop_id: "pop-us-01".into(),
            region: "us-east".into(),
            http_bind: "0.0.0.0:80".into(),
            https_bind: "0.0.0.0:443".into(),
            tunnel_bind: "0.0.0.0:7443".into(),
            dns_udp_bind: String::new(),
            dns_tcp_bind: String::new(),
            dash_bind: "127.0.0.1:8888".into(),
            cert_pem: String::new(),
            key_pem: String::new(),
            acme_webroot: String::new(),
            auto_self_signed: true,
            sni_certs: Vec::new(),
            pop_key_file: "pop.key".into(),
            pq_psk_hex: String::new(),
            gossip_secret_hex: String::new(),
            waf_mode: "enforce".into(),
            under_attack_mode: false,
            trust_client_ip_headers: false,
            reject_unknown_hosts: None,
            expose_debug_headers: false,
            enable_doh: false,
            origin_timeout_secs: 15,
            enable_default_worker: false,
            per_ip_rps: 200,
            per_ip_burst: 400,
            challenge_ttl_secs: 120,
            challenge_pow_bits: 16,
            allowed_origins: HashMap::new(),
            vhosts: Vec::new(),
            dns_records: Vec::new(),
            dns_blocklist: Vec::new(),
            waf_custom_rules: Vec::new(),
        };

        let mut section = String::new();
        for (lineno, raw_line) in input.lines().enumerate() {
            let line = strip_toml_comment(raw_line);
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_ascii_lowercase();
                if let Some(host) = section.strip_prefix("vhost.") {
                    let h = host.trim().trim_matches('"').to_string();
                    if !h.is_empty() && !cfg.vhosts.iter().any(|v| v.host == h) {
                        cfg.vhosts.push(VhostSpec::new(h));
                    }
                }
                continue;
            }
            let Some((k_raw, v_raw)) = line.split_once('=') else {
                return Err(format!("config parse error on line {}: '{line}'", lineno + 1));
            };
            let key = k_raw.trim();
            let val = unquote_toml_val(v_raw);

            if let Some(host_raw) = section.strip_prefix("vhost.") {
                let host = host_raw.trim().trim_matches('"');
                if let Some(vh) = cfg.vhosts.iter_mut().find(|v| v.host == host) {
                    match key {
                        "aliases" => vh.aliases.extend(parse_csv_list(&val)),
                        "origin" => vh.origin = Some(val),
                        "static_dir" => vh.static_dir = Some(val),
                        "upstream_http_stream" => vh.upstream_http_stream = Some(val),
                        "redirect" => vh.redirect = Some(val),
                        "redirect_status" => vh.redirect_status = val.parse().unwrap_or(301),
                        "preserve_path" => vh.preserve_path = val == "true",
                        "cache" => vh.cache = val == "true",
                        "waf_bypass_paths" => vh.waf_bypass_paths.extend(parse_csv_list(&val)),
                        "download_attachments" => vh.download_attachments = val == "true",
                        "header" => {
                            if let Some((hk, hv)) = val.split_once(':') {
                                vh.headers
                                    .push((hk.trim().to_string(), hv.trim().to_string()));
                            }
                        }
                        _ => {}
                    }
                }
                continue;
            }

            match section.as_str() {
                "site" => match key {
                    "domain" => cfg.domain = val,
                    "pop_id" => cfg.pop_id = val,
                    "region" => cfg.region = val,
                    "trust_client_ip_headers" => cfg.trust_client_ip_headers = val == "true",
                    "reject_unknown_hosts" => cfg.reject_unknown_hosts = Some(val == "true"),
                    "expose_debug_headers" => cfg.expose_debug_headers = val == "true",
                    "enable_doh" => cfg.enable_doh = val == "true",
                    "origin_timeout_secs" => cfg.origin_timeout_secs = val.parse().unwrap_or(15),
                    "enable_default_worker" => cfg.enable_default_worker = val == "true",
                    _ => {}
                },
                "listen" => match key {
                    "http_bind" => cfg.http_bind = val,
                    "https_bind" => cfg.https_bind = val,
                    "tunnel_bind" => cfg.tunnel_bind = val,
                    "dns_udp_bind" => cfg.dns_udp_bind = val,
                    "dns_tcp_bind" => cfg.dns_tcp_bind = val,
                    "dash_bind" => cfg.dash_bind = val,
                    _ => {}
                },
                "tls" => match key {
                    "cert_pem" => cfg.cert_pem = val,
                    "key_pem" => cfg.key_pem = val,
                    "acme_webroot" => cfg.acme_webroot = val,
                    "auto_self_signed" => cfg.auto_self_signed = val == "true",
                    _ => {}
                },
                "tls.sni" => {
                    if key == "cert" {
                        // Format: "host1,host2 | /path/fullchain.pem | /path/privkey.pem"
                        let parts: Vec<&str> = val.split('|').map(str::trim).collect();
                        if parts.len() == 3 {
                            let hostnames = parse_csv_list(parts[0]);
                            if !hostnames.is_empty() {
                                cfg.sni_certs.push(SniCertSpec {
                                    hostnames,
                                    cert_pem: parts[1].to_string(),
                                    key_pem: parts[2].to_string(),
                                });
                            }
                        }
                    }
                }
                "keys" => match key {
                    "pop_key_file" => cfg.pop_key_file = val,
                    "pq_psk_hex" => cfg.pq_psk_hex = val,
                    "gossip_secret_hex" => cfg.gossip_secret_hex = val,
                    _ => {}
                },
                "waf" => match key {
                    "mode" => cfg.waf_mode = val,
                    "rule" => {
                        if let Some((rid, expr)) = val.split_once('|') {
                            cfg.waf_custom_rules
                                .push((rid.trim().to_string(), expr.trim().to_string()));
                        }
                    }
                    _ => {}
                },
                "ddos" => match key {
                    "under_attack_mode" => cfg.under_attack_mode = val == "true",
                    "per_ip_rps" => cfg.per_ip_rps = val.parse().unwrap_or(200),
                    "per_ip_burst" => cfg.per_ip_burst = val.parse().unwrap_or(400),
                    "challenge_ttl_secs" => cfg.challenge_ttl_secs = val.parse().unwrap_or(120),
                    "challenge_pow_bits" => cfg.challenge_pow_bits = val.parse().unwrap_or(16),
                    _ => {}
                },
                "origins" => {
                    cfg.allowed_origins.insert(key.to_string(), val);
                }
                "dns" => match key {
                    "enable_doh" => cfg.enable_doh = val == "true",
                    "record" => {
                        // Format: "name | TYPE | ttl | value"
                        let parts: Vec<&str> = val.split('|').map(str::trim).collect();
                        if parts.len() == 4 {
                            cfg.dns_records.push(DnsRecordSpec {
                                name: parts[0].to_string(),
                                rtype: parts[1].to_ascii_uppercase(),
                                ttl: parts[2].parse().unwrap_or(300),
                                value: parts[3].to_string(),
                            });
                        }
                    }
                    "block" => cfg.dns_blocklist.push(val),
                    _ => {}
                },
                _ => {}
            }
        }
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate all configured vhosts and security constraints fail-closed.
    pub fn validate(&self) -> Result<(), String> {
        for vh in &self.vhosts {
            vh.validate()?;
        }
        Ok(())
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let text =
            fs::read_to_string(path).map_err(|e| format!("read config {}: {e}", path.display()))?;
        Self::parse_str(&text)
    }

    pub fn parsed_waf_mode(&self) -> WafMode {
        match self.waf_mode.to_ascii_lowercase().as_str() {
            "monitor" => WafMode::Monitor,
            "paranoid" => WafMode::Paranoid,
            _ => WafMode::Enforce,
        }
    }

    pub fn parsed_allowed_origins(&self) -> Result<HashMap<String, [u8; 32]>, String> {
        let mut out = HashMap::new();
        for (oid, hex_pub) in &self.allowed_origins {
            out.insert(oid.clone(), decode_hex_32(hex_pub, oid)?);
        }
        Ok(out)
    }

    pub fn parsed_custom_rules(&self) -> Result<Vec<CustomRule>, String> {
        let mut out = Vec::new();
        for (id, expr) in &self.waf_custom_rules {
            out.push(CustomRule::parse(id, expr)?);
        }
        Ok(out)
    }

    pub fn populate_dns(&self, dns: &DnsEngine) -> Result<(), String> {
        for r in &self.dns_records {
            let rdata = match r.rtype.as_str() {
                "A" => {
                    let ip: Ipv4Addr = r
                        .value
                        .parse()
                        .map_err(|_| format!("invalid A record IP '{}'", r.value))?;
                    RData::A(ip)
                }
                "AAAA" => {
                    let ip: Ipv6Addr = r
                        .value
                        .parse()
                        .map_err(|_| format!("invalid AAAA record IP '{}'", r.value))?;
                    RData::AAAA(ip)
                }
                "CNAME" => RData::Cname(r.value.clone()),
                "NS" => RData::Ns(r.value.clone()),
                "TXT" => RData::Txt(r.value.clone()),
                "MX" => {
                    let mut sp = r.value.split_whitespace();
                    let pref: u16 = sp.next().and_then(|s| s.parse().ok()).unwrap_or(10);
                    let ex = sp.next().unwrap_or(&self.domain).to_string();
                    RData::Mx {
                        preference: pref,
                        exchange: ex,
                    }
                }
                "CAA" => {
                    let mut sp = r.value.splitn(3, ' ');
                    let flags: u8 = sp.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                    let tag = sp.next().unwrap_or("issue").to_string();
                    let val = sp
                        .next()
                        .unwrap_or("letsencrypt.org")
                        .trim_matches('"')
                        .to_string();
                    RData::Caa { flags, tag, value: val }
                }
                other => return Err(format!("unsupported DNS record type '{other}'")),
            };
            dns.add_record(DnsRecord {
                name: r.name.clone(),
                ttl: r.ttl,
                rdata,
            });
        }
        for bl in &self.dns_blocklist {
            dns.block_domain(bl);
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct OriginVhostSpec {
    pub host: String,
    pub aliases: Vec<String>,
    pub static_dir: String,
    pub upstream_http: String,
    pub upstream_timeout_secs: u64,
}

#[derive(Clone, Debug)]
pub struct OriginConfig {
    pub origin_id: String,
    pub origin_key_file: String,
    pub edge_tunnel_addrs: Vec<String>,
    pub edge_public_keys_hex: Vec<String>,
    pub pq_psk_hex: String,
    pub upstream_http: String,
    pub static_dir: String,
    pub upstream_timeout_secs: u64,
    pub vhosts: Vec<OriginVhostSpec>,
}

impl OriginConfig {
    pub fn parse_str(input: &str) -> Result<Self, String> {
        let mut cfg = Self {
            origin_id: "origin-main".into(),
            origin_key_file: "origin.key".into(),
            edge_tunnel_addrs: Vec::new(),
            edge_public_keys_hex: Vec::new(),
            pq_psk_hex: String::new(),
            upstream_http: String::new(),
            static_dir: String::new(),
            upstream_timeout_secs: 15,
            vhosts: Vec::new(),
        };
        let mut section = String::new();
        for raw_line in input.lines() {
            let line = strip_toml_comment(raw_line);
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_ascii_lowercase();
                if let Some(host_raw) = section.strip_prefix("vhost.") {
                    let h = host_raw.trim().trim_matches('"').to_string();
                    if !h.is_empty() && !cfg.vhosts.iter().any(|v| v.host == h) {
                        cfg.vhosts.push(OriginVhostSpec {
                            host: h,
                            aliases: Vec::new(),
                            static_dir: String::new(),
                            upstream_http: String::new(),
                            upstream_timeout_secs: cfg.upstream_timeout_secs,
                        });
                    }
                }
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                let val = unquote_toml_val(v);
                if let Some(host_raw) = section.strip_prefix("vhost.") {
                    let host = host_raw.trim().trim_matches('"');
                    if let Some(vh) = cfg.vhosts.iter_mut().find(|v| v.host == host) {
                        match key {
                            "aliases" => vh.aliases.extend(parse_csv_list(&val)),
                            "static_dir" => vh.static_dir = val,
                            "upstream_http" => vh.upstream_http = val,
                            "upstream_timeout_secs" => {
                                vh.upstream_timeout_secs = val.parse().unwrap_or(15)
                            }
                            _ => {}
                        }
                    }
                    continue;
                }
                match key {
                    "origin_id" => cfg.origin_id = val,
                    "origin_key_file" => cfg.origin_key_file = val,
                    "edge_tunnel_addr" => cfg.edge_tunnel_addrs.push(val),
                    "edge_public_key_hex" => cfg.edge_public_keys_hex.push(val),
                    "pq_psk_hex" => cfg.pq_psk_hex = val,
                    "upstream_http" => cfg.upstream_http = val,
                    "static_dir" => cfg.static_dir = val,
                    "upstream_timeout_secs" => cfg.upstream_timeout_secs = val.parse().unwrap_or(15),
                    _ => {}
                }
            }
        }
        Ok(cfg)
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path)
            .map_err(|e| format!("read origin config {}: {e}", path.display()))?;
        Self::parse_str(&text)
    }
}

pub struct GeneratedSiteBundle {
    pub pop_config_path: PathBuf,
    pub origin_config_path: PathBuf,
    pub pop_node_id: String,
    pub origin_node_id: String,
    pub cert_pem_path: PathBuf,
    pub key_pem_path: PathBuf,
}

/// Generate a complete, cryptographically paired production/staging site bundle
/// for `domain` (e.g. `guerrillacite.com`): `pop.key`, `origin.key`, shared
/// `pq_psk`, `gossip_secret`, `aegis-pop.toml`, `aegis-origin.toml`, and initial
/// SAN TLS certificates!
pub fn init_site_bundle(
    domain: &str,
    edge_public_ip: &str,
    upstream_http: &str,
    out_dir: &Path,
) -> Result<GeneratedSiteBundle, String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("mkdir {}: {e}", out_dir.display()))?;
    let pop_key_path = out_dir.join("pop.key");
    let origin_key_path = out_dir.join("origin.key");
    let pop_id = load_or_create_identity("pop-primary", &pop_key_path)?;
    let origin_id = load_or_create_identity("origin-primary", &origin_key_path)?;

    let mut pq_psk = [0u8; 32];
    let mut gossip_secret = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut pq_psk);
    rand::thread_rng().fill_bytes(&mut gossip_secret);
    let pq_hex = hex::encode(pq_psk);
    let gossip_hex = hex::encode(gossip_secret);
    secure_zero(&mut pq_psk);
    secure_zero(&mut gossip_secret);

    let (_, cert_pem, key_pem) = crate::tls::TlsManager::generate_self_signed(&[
        domain.to_string(),
        format!("www.{domain}"),
    ])?;
    let cert_pem_path = out_dir.join("fullchain.pem");
    let key_pem_path = out_dir.join("privkey.pem");
    fs::write(&cert_pem_path, cert_pem).map_err(|e| e.to_string())?;
    write_private_file(&key_pem_path, key_pem.as_bytes())?;

    let pop_toml = format!(
        "# RedeemedAegis Production Edge PoP Configuration for {domain}\n\
         # Replace fullchain.pem/privkey.pem with Let's Encrypt certs from certbot --webroot!\n\n\
         [site]\n\
         domain = \"{domain}\"\n\
         pop_id = \"pop-primary\"\n\
         region = \"us-east\"\n\
         trust_client_ip_headers = false\n\
         expose_debug_headers = false\n\
         enable_doh = false\n\
         origin_timeout_secs = 15\n\
         enable_default_worker = false\n\n\
         [listen]\n\
         http_bind = \"0.0.0.0:80\"\n\
         https_bind = \"0.0.0.0:443\"\n\
         tunnel_bind = \"0.0.0.0:7443\"\n\
         # Leave DNS bindings empty unless self-hosting authoritative DNS:\n\
         dns_udp_bind = \"\"\n\
         dns_tcp_bind = \"\"\n\
         dash_bind = \"127.0.0.1:8888\"\n\n\
         [tls]\n\
         cert_pem = \"{}\"\n\
         key_pem = \"{}\"\n\
         acme_webroot = \"/var/www/aegis-acme\"\n\
         auto_self_signed = false\n\n\
         [keys]\n\
         pop_key_file = \"{}\"\n\
         pq_psk_hex = \"{pq_hex}\"\n\
         gossip_secret_hex = \"{gossip_hex}\"\n\n\
         [origins]\n\
         origin-primary = \"{}\"\n\n\
         [waf]\n\
         mode = \"enforce\"\n\
         rule = \"ADMIN-LOCK | http.path starts_with \\\"/admin\\\" and not ip.src in 10.0.0.0/8 -> block\"\n\n\
         [ddos]\n\
         per_ip_rps = 200\n\
         per_ip_burst = 400\n\
         challenge_ttl_secs = 120\n\
         challenge_pow_bits = 16\n\
         under_attack_mode = false\n\n\
         [dns]\n\
         record = \"{domain} | A | 300 | {edge_public_ip}\"\n\
         record = \"www.{domain} | CNAME | 300 | {domain}\"\n\
         record = \"{domain} | CAA | 3600 | 0 issue letsencrypt.org\"\n\
         record = \"{domain} | TXT | 300 | v=redeemedaegis1;domain={domain};dnssec=ed25519\"\n\
         block = \"tracker.evil.local\"\n",
        cert_pem_path.display(),
        key_pem_path.display(),
        pop_key_path.display(),
        hex::encode(origin_id.x25519_pub()),
    );

    let origin_toml = format!(
        "# RedeemedAegis Outbound-Only Hidden Origin Agent (`aegis-origin`) for {domain}\n\
         # Runs next to your real backend — ZERO inbound ports required on the origin server!\n\n\
         [origin]\n\
         origin_id = \"origin-primary\"\n\
         origin_key_file = \"{}\"\n\
         edge_tunnel_addr = \"{edge_public_ip}:7443\"\n\
         edge_public_key_hex = \"{}\"\n\
         pq_psk_hex = \"{pq_hex}\"\n\
         upstream_http = \"{upstream_http}\"\n\
         # Or comment upstream_http and set static_dir = \"./public\" to serve a static site directly!\n",
        origin_key_path.display(),
        hex::encode(pop_id.x25519_pub()),
    );

    let pop_config_path = out_dir.join("aegis-pop.toml");
    let origin_config_path = out_dir.join("aegis-origin.toml");
    fs::write(&pop_config_path, pop_toml).map_err(|e| e.to_string())?;
    fs::write(&origin_config_path, origin_toml).map_err(|e| e.to_string())?;

    Ok(GeneratedSiteBundle {
        pop_config_path,
        origin_config_path,
        pop_node_id: pop_id.node_id,
        origin_node_id: origin_id.node_id,
        cert_pem_path,
        key_pem_path,
    })
}
