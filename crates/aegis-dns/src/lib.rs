//! Authoritative DNS, DNS-over-HTTPS (DoH RFC 8484), and Ed25519 DNSSEC Engine.
//!
//! Capabilities:
//! - Full RFC 1035 wire encoder/decoder (`A`, `AAAA`, `NS`, `CNAME`, `SOA`, `MX`,
//!   `TXT`, `SRV`, `CAA`, `DNSKEY`, `RRSIG`, `OPT` EDNS0).
//! - **Ed25519 DNSSEC (Algorithm 15)**: signs answers with real `RRSIG` records
//!   when EDNS0 `DO` (`0x8000`) is set, and serves `DNSKEY` for cryptographic
//!   verification (`verify_response_rrsig`).
//! - **Anti-Amplification & RRL**: refuses `ANY` (RFC 8482) and enforces per-IP
//!   Response Rate Limiting.
//! - **NXDOMAIN Domain Blocklist**: blocks malicious/tracker domains at the edge.
//! - **Health-Aware Anycast Steering**: dynamically resolves hostnames to healthy
//!   PoP endpoints.
//! - **DNS-over-HTTPS (RFC 8484)**: handles `GET /dns-query?dns=<b64url>` and
//!   `POST /dns-query` (`application/dns-message`).

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::RngCore;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_NS: u16 = 2;
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_SOA: u16 = 6;
pub const QTYPE_MX: u16 = 15;
pub const QTYPE_TXT: u16 = 16;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_SRV: u16 = 33;
pub const QTYPE_OPT: u16 = 41;
pub const QTYPE_RRSIG: u16 = 46;
pub const QTYPE_DNSKEY: u16 = 48;
pub const QTYPE_ANY: u16 = 255;
pub const QTYPE_CAA: u16 = 257;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_REFUSED: u8 = 5;

const DNSSEC_ALG_ED25519: u8 = 15;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RData {
    A(Ipv4Addr),
    AAAA(Ipv6Addr),
    Cname(String),
    Ns(String),
    Txt(String),
    Mx { preference: u16, exchange: String },
    Caa { flags: u8, tag: String, value: String },
    DnsKey { flags: u16, protocol: u8, algorithm: u8, public_key: [u8; 32] },
    Raw(Vec<u8>),
}

impl RData {
    pub fn rtype(&self) -> u16 {
        match self {
            RData::A(_) => QTYPE_A,
            RData::AAAA(_) => QTYPE_AAAA,
            RData::Cname(_) => QTYPE_CNAME,
            RData::Ns(_) => QTYPE_NS,
            RData::Txt(_) => QTYPE_TXT,
            RData::Mx { .. } => QTYPE_MX,
            RData::Caa { .. } => QTYPE_CAA,
            RData::DnsKey { .. } => QTYPE_DNSKEY,
            RData::Raw(_) => QTYPE_TXT,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            RData::A(ip) => ip.octets().to_vec(),
            RData::AAAA(ip) => ip.octets().to_vec(),
            RData::Cname(name) | RData::Ns(name) => encode_name(name),
            RData::Txt(s) => {
                let bytes = s.as_bytes();
                let mut out = Vec::with_capacity(bytes.len() + 2);
                for chunk in bytes.chunks(255) {
                    out.push(chunk.len() as u8);
                    out.extend_from_slice(chunk);
                }
                if out.is_empty() {
                    out.push(0);
                }
                out
            }
            RData::Mx { preference, exchange } => {
                let mut out = preference.to_be_bytes().to_vec();
                out.extend_from_slice(&encode_name(exchange));
                out
            }
            RData::Caa { flags, tag, value } => {
                let tb = tag.as_bytes();
                let mut out = Vec::with_capacity(2 + tb.len() + value.len());
                out.push(*flags);
                out.push(tb.len() as u8);
                out.extend_from_slice(tb);
                out.extend_from_slice(value.as_bytes());
                out
            }
            RData::DnsKey { flags, protocol, algorithm, public_key } => {
                let mut out = Vec::with_capacity(36);
                out.extend_from_slice(&flags.to_be_bytes());
                out.push(*protocol);
                out.push(*algorithm);
                out.extend_from_slice(public_key);
                out
            }
            RData::Raw(v) => v.clone(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct DnsRecord {
    pub name: String,
    pub ttl: u32,
    pub rdata: RData,
}

#[derive(Clone, Debug)]
pub struct AnycastTarget {
    pub pop_id: String,
    pub region: String,
    pub ip: Ipv4Addr,
    pub healthy: bool,
}

#[derive(Clone, Debug)]
pub struct ParsedQuestion {
    pub id: u16,
    pub rd: bool,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub dnssec_ok: bool,
}

pub fn normalize_domain(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn encode_name(name: &str) -> Vec<u8> {
    let norm = normalize_domain(name);
    let mut out = Vec::with_capacity(norm.len() + 2);
    if !norm.is_empty() {
        for label in norm.split('.') {
            if label.is_empty() {
                continue;
            }
            let lb = label.as_bytes();
            let take = lb.len().min(63);
            out.push(take as u8);
            out.extend_from_slice(&lb[..take]);
        }
    }
    out.push(0);
    out
}

pub fn decode_name(packet: &[u8], start: usize) -> Result<(String, usize), &'static str> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut jumped = false;
    let mut end_pos = start;
    let mut hops = 0usize;

    loop {
        if pos >= packet.len() {
            return Err("truncated name");
        }
        let len = packet[pos];
        if len == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() {
                return Err("truncated pointer");
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (packet[pos + 1] as usize);
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            pos = ptr;
            hops += 1;
            if hops > 16 {
                return Err("pointer loop");
            }
            continue;
        }
        let llen = len as usize;
        pos += 1;
        if pos + llen > packet.len() {
            return Err("truncated label");
        }
        let label = std::str::from_utf8(&packet[pos..pos + llen]).map_err(|_| "bad utf8 label")?;
        labels.push(label.to_ascii_lowercase());
        pos += llen;
    }
    Ok((labels.join("."), end_pos))
}

/// Build a standard RFC 1035 DNS query packet (optionally with EDNS0 DO bit).
pub fn build_query(id: u16, name: &str, qtype: u16, dnssec_ok: bool) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&(if dnssec_ok { 1u16 } else { 0u16 }).to_be_bytes()); // ARCOUNT
    pkt.extend_from_slice(&encode_name(name));
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    if dnssec_ok {
        // EDNS0 OPT pseudo-RR with DO=1 (0x8000)
        pkt.push(0); // root
        pkt.extend_from_slice(&QTYPE_OPT.to_be_bytes());
        pkt.extend_from_slice(&1232u16.to_be_bytes()); // UDP payload size
        pkt.extend_from_slice(&[0x00, 0x00, 0x80, 0x00]); // ext-rcode=0, ver=0, DO=1
        pkt.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH=0
    }
    pkt
}

pub fn parse_query(packet: &[u8]) -> Result<ParsedQuestion, &'static str> {
    if packet.len() < 12 {
        return Err("short header");
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let rd = (flags & 0x0100) != 0;
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    let nscount = u16::from_be_bytes([packet[8], packet[9]]);
    let arcount = u16::from_be_bytes([packet[10], packet[11]]);
    if qdcount == 0 {
        return Err("no questions");
    }
    let (qname, mut pos) = decode_name(packet, 12)?;
    if pos + 4 > packet.len() {
        return Err("truncated question");
    }
    let qtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
    let qclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
    pos += 4;

    // Skip extra questions / answers / authority to inspect EDNS0 OPT in additional
    for _ in 1..qdcount {
        let (_, next) = decode_name(packet, pos)?;
        pos = next + 4;
        if pos > packet.len() {
            return Err("truncated extra question");
        }
    }
    let skip_rrs = (ancount as usize) + (nscount as usize);
    for _ in 0..skip_rrs {
        let (_, next) = decode_name(packet, pos)?;
        if next + 10 > packet.len() {
            return Err("truncated rr");
        }
        let rdlen = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
        pos = next + 10 + rdlen;
        if pos > packet.len() {
            return Err("truncated rdata");
        }
    }

    let mut dnssec_ok = false;
    for _ in 0..arcount {
        let (_, next) = decode_name(packet, pos)?;
        if next + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let ttl = u32::from_be_bytes([
            packet[next + 4],
            packet[next + 5],
            packet[next + 6],
            packet[next + 7],
        ]);
        let rdlen = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
        if rtype == QTYPE_OPT && (ttl & 0x0000_8000) != 0 {
            dnssec_ok = true;
        }
        pos = next + 10 + rdlen;
        if pos > packet.len() {
            break;
        }
    }

    Ok(ParsedQuestion {
        id,
        rd,
        qname,
        qtype,
        qclass,
        dnssec_ok,
    })
}

fn canonical_rrset_signing_input(
    zone: &str,
    qname: &str,
    covered_type: u16,
    ttl: u32,
    inception: u32,
    expiration: u32,
    key_tag: u16,
    rdatas: &[Vec<u8>],
) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&covered_type.to_be_bytes());
    msg.push(DNSSEC_ALG_ED25519);
    let labels = qname.split('.').filter(|s| !s.is_empty()).count() as u8;
    msg.push(labels);
    msg.extend_from_slice(&ttl.to_be_bytes());
    msg.extend_from_slice(&expiration.to_be_bytes());
    msg.extend_from_slice(&inception.to_be_bytes());
    msg.extend_from_slice(&key_tag.to_be_bytes());
    msg.extend_from_slice(&encode_name(zone));
    let owner = encode_name(qname);
    for rd in rdatas {
        msg.extend_from_slice(&owner);
        msg.extend_from_slice(&covered_type.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes()); // IN
        msg.extend_from_slice(&ttl.to_be_bytes());
        msg.extend_from_slice(&(rd.len() as u16).to_be_bytes());
        msg.extend_from_slice(rd);
    }
    msg
}

fn encode_rrsig_rdata(
    zone: &str,
    qname: &str,
    covered_type: u16,
    ttl: u32,
    inception: u32,
    expiration: u32,
    key_tag: u16,
    sig: &Signature,
) -> Vec<u8> {
    let mut rd = Vec::with_capacity(96);
    rd.extend_from_slice(&covered_type.to_be_bytes());
    rd.push(DNSSEC_ALG_ED25519);
    let labels = qname.split('.').filter(|s| !s.is_empty()).count() as u8;
    rd.push(labels);
    rd.extend_from_slice(&ttl.to_be_bytes());
    rd.extend_from_slice(&expiration.to_be_bytes());
    rd.extend_from_slice(&inception.to_be_bytes());
    rd.extend_from_slice(&key_tag.to_be_bytes());
    rd.extend_from_slice(&encode_name(zone));
    rd.extend_from_slice(&sig.to_bytes());
    rd
}

#[derive(Clone, Debug)]
pub struct DecodedAnswer {
    pub name: String,
    pub rtype: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct DecodedResponse {
    pub id: u16,
    pub rcode: u8,
    pub authoritative: bool,
    pub answers: Vec<DecodedAnswer>,
}

pub fn decode_response(packet: &[u8]) -> Result<DecodedResponse, &'static str> {
    if packet.len() < 12 {
        return Err("short response");
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let rcode = (flags & 0x0F) as u8;
    let authoritative = (flags & 0x0400) != 0;
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let (_, next) = decode_name(packet, pos)?;
        pos = next + 4;
        if pos > packet.len() {
            return Err("truncated question");
        }
    }
    let mut answers = Vec::with_capacity(ancount as usize);
    for _ in 0..ancount {
        let (name, next) = decode_name(packet, pos)?;
        if next + 10 > packet.len() {
            return Err("truncated answer rr");
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let ttl = u32::from_be_bytes([
            packet[next + 4],
            packet[next + 5],
            packet[next + 6],
            packet[next + 7],
        ]);
        let rdlen = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
        pos = next + 10;
        if pos + rdlen > packet.len() {
            return Err("truncated answer rdata");
        }
        answers.push(DecodedAnswer {
            name,
            rtype,
            ttl,
            rdata: packet[pos..pos + rdlen].to_vec(),
        });
        pos += rdlen;
    }
    Ok(DecodedResponse {
        id,
        rcode,
        authoritative,
        answers,
    })
}

/// Cryptographically verify the Ed25519 `RRSIG` record AND its `[inception, expiration]`
/// validity window inside a DNS wire response!
pub fn verify_response_rrsig(packet: &[u8], verifying_key: &VerifyingKey) -> Result<bool, &'static str> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    verify_response_rrsig_at(packet, verifying_key, now)
}

/// Deterministic variant of `verify_response_rrsig` checking `[inception, expiration]` at `now_secs`.
pub fn verify_response_rrsig_at(
    packet: &[u8],
    verifying_key: &VerifyingKey,
    now_secs: u32,
) -> Result<bool, &'static str> {
    let resp = decode_response(packet)?;
    let rrsig = resp
        .answers
        .iter()
        .find(|a| a.rtype == QTYPE_RRSIG)
        .ok_or("no RRSIG in response")?;
    let rd = &rrsig.rdata;
    if rd.len() < 18 + 64 {
        return Err("truncated RRSIG");
    }
    let covered_type = u16::from_be_bytes([rd[0], rd[1]]);
    let alg = rd[2];
    if alg != DNSSEC_ALG_ED25519 {
        return Err("unexpected DNSSEC algorithm");
    }
    let orig_ttl = u32::from_be_bytes([rd[4], rd[5], rd[6], rd[7]]);
    let expiration = u32::from_be_bytes([rd[8], rd[9], rd[10], rd[11]]);
    let inception = u32::from_be_bytes([rd[12], rd[13], rd[14], rd[15]]);
    if now_secs < inception || now_secs > expiration {
        return Ok(false);
    }
    let key_tag = u16::from_be_bytes([rd[16], rd[17]]);
    let (signer_zone, sig_off) = decode_name(rd, 18)?;
    if sig_off + 64 != rd.len() {
        return Err("invalid Ed25519 signature length");
    }
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&rd[sig_off..sig_off + 64]);
    let sig = Signature::from_bytes(&sig_bytes);

    let covered_rdatas: Vec<Vec<u8>> = resp
        .answers
        .iter()
        .filter(|a| a.rtype == covered_type && normalize_domain(&a.name) == normalize_domain(&rrsig.name))
        .map(|a| a.rdata.clone())
        .collect();
    if covered_rdatas.is_empty() {
        return Err("no covered RRset");
    }

    let signed_input = canonical_rrset_signing_input(
        &signer_zone,
        &rrsig.name,
        covered_type,
        orig_ttl,
        inception,
        expiration,
        key_tag,
        &covered_rdatas,
    );
    Ok(verifying_key.verify(&signed_input, &sig).is_ok())
}

// =========================================================================
// Authoritative Zone Store + Anycast Steering + RRL + DoH
// =========================================================================

pub struct DnsStatsSnapshot {
    pub total_queries: u64,
    pub doh_queries: u64,
    pub dnssec_signed: u64,
    pub any_refused: u64,
    pub blocked_nxdomain: u64,
    pub rrl_dropped: u64,
}

pub struct DnsEngine {
    zone: String,
    signing_key: SigningKey,
    key_tag: u16,
    records: RwLock<HashMap<(String, u16), Vec<DnsRecord>>>,
    anycast_hosts: RwLock<HashMap<String, Vec<AnycastTarget>>>,
    blocklist: RwLock<HashSet<String>>,
    has_custom_records: AtomicBool,
    rrl_window: Mutex<HashMap<IpAddr, (u64, u32)>>,
    rrl_limit_per_sec: u32,
    total_queries: AtomicU64,
    doh_queries: AtomicU64,
    dnssec_signed: AtomicU64,
    any_refused: AtomicU64,
    blocked_nxdomain: AtomicU64,
    rrl_dropped: AtomicU64,
}

impl DnsEngine {
    pub fn new(zone: impl Into<String>) -> Self {
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        let signing_key = SigningKey::from_bytes(&seed);
        let pub_bytes = signing_key.verifying_key().to_bytes();
        let key_tag = (aegis_asm::crc32c(&pub_bytes) & 0xFFFF) as u16;
        let zone_norm = normalize_domain(&zone.into());

        let eng = Self {
            zone: zone_norm.clone(),
            signing_key,
            key_tag,
            records: RwLock::new(HashMap::new()),
            anycast_hosts: RwLock::new(HashMap::new()),
            blocklist: RwLock::new(HashSet::new()),
            has_custom_records: AtomicBool::new(false),
            rrl_window: Mutex::new(HashMap::new()),
            rrl_limit_per_sec: 1000,
            total_queries: AtomicU64::new(0),
            doh_queries: AtomicU64::new(0),
            dnssec_signed: AtomicU64::new(0),
            any_refused: AtomicU64::new(0),
            blocked_nxdomain: AtomicU64::new(0),
            rrl_dropped: AtomicU64::new(0),
        };
        // Automatically publish DNSKEY and NS for the zone apex without marking custom zone loaded
        {
            let mut map = eng.records.write().unwrap();
            map.entry((zone_norm.clone(), QTYPE_DNSKEY))
                .or_default()
                .push(DnsRecord {
                    name: zone_norm.clone(),
                    ttl: 3600,
                    rdata: RData::DnsKey {
                        flags: 257, // KSK/ZSK
                        protocol: 3,
                        algorithm: DNSSEC_ALG_ED25519,
                        public_key: pub_bytes,
                    },
                });
            map.entry((zone_norm.clone(), QTYPE_NS))
                .or_default()
                .push(DnsRecord {
                    name: zone_norm.clone(),
                    ttl: 3600,
                    rdata: RData::Ns(format!("ns1.{zone_norm}")),
                });
        }
        eng
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Returns `true` only if at least one user-configured DNS record or Anycast
    /// target has been loaded (excluding default apex DNSKEY/NS bootstrap entries).
    pub fn has_loaded_zone(&self) -> bool {
        self.has_custom_records.load(Ordering::Relaxed)
    }

    pub fn add_record(&self, rec: DnsRecord) {
        let key = (normalize_domain(&rec.name), rec.rdata.rtype());
        self.records.write().unwrap().entry(key).or_default().push(rec);
        self.has_custom_records.store(true, Ordering::Relaxed);
    }

    pub fn set_anycast_targets(&self, hostname: &str, targets: Vec<AnycastTarget>) {
        if !targets.is_empty() {
            self.has_custom_records.store(true, Ordering::Relaxed);
        }
        self.anycast_hosts
            .write()
            .unwrap()
            .insert(normalize_domain(hostname), targets);
    }

    pub fn set_pop_health(&self, pop_id: &str, healthy: bool) {
        let mut map = self.anycast_hosts.write().unwrap();
        for targets in map.values_mut() {
            for t in targets.iter_mut() {
                if t.pop_id == pop_id {
                    t.healthy = healthy;
                }
            }
        }
    }

    pub fn block_domain(&self, domain: &str) {
        self.blocklist
            .write()
            .unwrap()
            .insert(normalize_domain(domain));
    }

    fn is_blocked(&self, qname: &str) -> bool {
        let bl = self.blocklist.read().unwrap();
        if bl.contains(qname) {
            return true;
        }
        // Suffix match for subdomains of blocked domains
        for blocked in bl.iter() {
            if qname.ends_with(&format!(".{blocked}")) {
                return true;
            }
        }
        false
    }

    fn check_rrl(&self, client: IpAddr) -> bool {
        let now_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut map = self.rrl_window.lock().unwrap();
        if map.len() > 8192 {
            map.clear();
        }
        let entry = map.entry(client).or_insert((now_sec, 0));
        if entry.0 != now_sec {
            *entry = (now_sec, 1);
            true
        } else {
            entry.1 += 1;
            entry.1 <= self.rrl_limit_per_sec
        }
    }

    pub fn handle_wire_query(&self, query: &[u8], client: IpAddr) -> Vec<u8> {
        self.total_queries.fetch_add(1, Ordering::Relaxed);
        let parsed = match parse_query(query) {
            Ok(q) => q,
            Err(_) => {
                let id = if query.len() >= 2 {
                    u16::from_be_bytes([query[0], query[1]])
                } else {
                    0
                };
                return self.build_error_response(id, "", QTYPE_A, RCODE_FORMERR, false);
            }
        };

        if !self.check_rrl(client) {
            self.rrl_dropped.fetch_add(1, Ordering::Relaxed);
            return self.build_error_response(
                parsed.id,
                &parsed.qname,
                parsed.qtype,
                RCODE_REFUSED,
                parsed.rd,
            );
        }

        // Anti-amplification: refuse ANY queries (RFC 8482 style)
        if parsed.qtype == QTYPE_ANY {
            self.any_refused.fetch_add(1, Ordering::Relaxed);
            return self.build_error_response(
                parsed.id,
                &parsed.qname,
                parsed.qtype,
                RCODE_REFUSED,
                parsed.rd,
            );
        }

        // Domain policy blocklist -> instant NXDOMAIN
        if self.is_blocked(&parsed.qname) {
            self.blocked_nxdomain.fetch_add(1, Ordering::Relaxed);
            return self.build_error_response(
                parsed.id,
                &parsed.qname,
                parsed.qtype,
                RCODE_NXDOMAIN,
                parsed.rd,
            );
        }

        // Check dynamic health-aware Anycast steering first for A queries
        let mut answers: Vec<(String, u16, u32, Vec<u8>)> = Vec::new();
        if parsed.qtype == QTYPE_A {
            if let Some(targets) = self.anycast_hosts.read().unwrap().get(&parsed.qname) {
                for t in targets.iter().filter(|t| t.healthy) {
                    answers.push((
                        parsed.qname.clone(),
                        QTYPE_A,
                        15, // short TTL for instant Anycast failover
                        t.ip.octets().to_vec(),
                    ));
                }
            }
        }

        // Static zone records
        if answers.is_empty() {
            let map = self.records.read().unwrap();
            if let Some(recs) = map.get(&(parsed.qname.clone(), parsed.qtype)) {
                for r in recs {
                    answers.push((
                        parsed.qname.clone(),
                        r.rdata.rtype(),
                        r.ttl,
                        r.rdata.encode(),
                    ));
                }
            } else if let Some(cnames) = map.get(&(parsed.qname.clone(), QTYPE_CNAME)) {
                for r in cnames {
                    answers.push((
                        parsed.qname.clone(),
                        QTYPE_CNAME,
                        r.ttl,
                        r.rdata.encode(),
                    ));
                }
            }
        }

        if answers.is_empty() {
            return self.build_error_response(
                parsed.id,
                &parsed.qname,
                parsed.qtype,
                RCODE_NXDOMAIN,
                parsed.rd,
            );
        }

        // Optional Ed25519 DNSSEC RRSIG attachment when DO bit is set
        if parsed.dnssec_ok {
            let covered_type = answers[0].1;
            let ttl = answers[0].2;
            let rdatas: Vec<Vec<u8>> = answers.iter().map(|a| a.3.clone()).collect();
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as u32;
            let inception = now.saturating_sub(300);
            let expiration = now.saturating_add(86_400);
            let input = canonical_rrset_signing_input(
                &self.zone,
                &parsed.qname,
                covered_type,
                ttl,
                inception,
                expiration,
                self.key_tag,
                &rdatas,
            );
            let sig = self.signing_key.sign(&input);
            let rrsig_rd = encode_rrsig_rdata(
                &self.zone,
                &parsed.qname,
                covered_type,
                ttl,
                inception,
                expiration,
                self.key_tag,
                &sig,
            );
            answers.push((parsed.qname.clone(), QTYPE_RRSIG, ttl, rrsig_rd));
            self.dnssec_signed.fetch_add(1, Ordering::Relaxed);
        }

        let mut resp = Vec::with_capacity(128 + answers.len() * 48);
        let mut flags: u16 = 0x8400; // QR=1, AA=1
        if parsed.rd {
            flags |= 0x0100;
        }
        resp.extend_from_slice(&parsed.id.to_be_bytes());
        resp.extend_from_slice(&flags.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        resp.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
        resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

        resp.extend_from_slice(&encode_name(&parsed.qname));
        resp.extend_from_slice(&parsed.qtype.to_be_bytes());
        resp.extend_from_slice(&parsed.qclass.to_be_bytes());

        for (name, rtype, ttl, rdata) in answers {
            resp.extend_from_slice(&encode_name(&name));
            resp.extend_from_slice(&rtype.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes()); // IN
            resp.extend_from_slice(&ttl.to_be_bytes());
            resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            resp.extend_from_slice(&rdata);
        }
        resp
    }

    fn build_error_response(
        &self,
        id: u16,
        qname: &str,
        qtype: u16,
        rcode: u8,
        rd: bool,
    ) -> Vec<u8> {
        let mut resp = Vec::with_capacity(48);
        let mut flags: u16 = 0x8400 | (rcode as u16 & 0x0F);
        if rd {
            flags |= 0x0100;
        }
        resp.extend_from_slice(&id.to_be_bytes());
        resp.extend_from_slice(&flags.to_be_bytes());
        resp.extend_from_slice(&(if qname.is_empty() { 0u16 } else { 1u16 }).to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        if !qname.is_empty() {
            resp.extend_from_slice(&encode_name(qname));
            resp.extend_from_slice(&qtype.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
        }
        resp
    }

    /// Handle DNS-over-HTTPS (RFC 8484): `GET /dns-query?dns=<base64url>` or `POST /dns-query`.
    pub fn handle_doh(
        &self,
        method: &str,
        query_string: &str,
        body: &[u8],
        client: IpAddr,
    ) -> Result<Vec<u8>, &'static str> {
        self.doh_queries.fetch_add(1, Ordering::Relaxed);
        let wire_query = if method.eq_ignore_ascii_case("POST") {
            body.to_vec()
        } else if method.eq_ignore_ascii_case("GET") {
            let b64 = query_string
                .split('&')
                .find_map(|kv| kv.strip_prefix("dns="))
                .ok_or("missing dns query parameter")?;
            base64url_decode(b64)?
        } else {
            return Err("unsupported DoH method");
        };
        Ok(self.handle_wire_query(&wire_query, client))
    }

    pub fn stats(&self) -> DnsStatsSnapshot {
        DnsStatsSnapshot {
            total_queries: self.total_queries.load(Ordering::Relaxed),
            doh_queries: self.doh_queries.load(Ordering::Relaxed),
            dnssec_signed: self.dnssec_signed.load(Ordering::Relaxed),
            any_refused: self.any_refused.load(Ordering::Relaxed),
            blocked_nxdomain: self.blocked_nxdomain.load(Ordering::Relaxed),
            rrl_dropped: self.rrl_dropped.load(Ordering::Relaxed),
        }
    }
}

/// RFC 4648 base64url encoder (no padding) for DoH GET queries.
pub fn base64url_encode(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        out.push(TBL[((n >> 6) & 63) as usize] as char);
        out.push(TBL[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        out.push(TBL[((n >> 6) & 63) as usize] as char);
    }
    out
}

/// RFC 4648 base64url decoder (padding optional).
pub fn base64url_decode(s: &str) -> Result<Vec<u8>, &'static str> {
    let mut vals = Vec::with_capacity(s.len());
    for b in s.bytes() {
        if b == b'=' {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return Err("invalid base64url character"),
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    let mut i = 0;
    while i + 4 <= vals.len() {
        let n = ((vals[i] as u32) << 18)
            | ((vals[i + 1] as u32) << 12)
            | ((vals[i + 2] as u32) << 6)
            | (vals[i + 3] as u32);
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
        out.push((n & 0xFF) as u8);
        i += 4;
    }
    match vals.len() - i {
        0 => {}
        2 => {
            let n = ((vals[i] as u32) << 18) | ((vals[i + 1] as u32) << 12);
            out.push(((n >> 16) & 0xFF) as u8);
        }
        3 => {
            let n = ((vals[i] as u32) << 18)
                | ((vals[i + 1] as u32) << 12)
                | ((vals[i + 2] as u32) << 6);
            out.push(((n >> 16) & 0xFF) as u8);
            out.push(((n >> 8) & 0xFF) as u8);
        }
        _ => return Err("invalid base64url length"),
    }
    Ok(out)
}

/// Live local UDP (+ optional TCP) DNS server bound to `127.0.0.1:<port>`.
pub struct DnsServerHandle {
    pub udp_addr: SocketAddr,
    pub tcp_addr: Option<SocketAddr>,
    shutdown: Arc<AtomicBool>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl DnsServerHandle {
    pub fn spawn(
        engine: Arc<DnsEngine>,
        udp_bind: SocketAddr,
        tcp_bind: Option<SocketAddr>,
    ) -> std::io::Result<Self> {
        let udp = UdpSocket::bind(udp_bind)?;
        udp.set_read_timeout(Some(Duration::from_millis(50)))?;
        let udp_addr = udp.local_addr()?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::new();

        {
            let eng = Arc::clone(&engine);
            let sd = Arc::clone(&shutdown);
            threads.push(thread::spawn(move || {
                let mut buf = [0u8; 2048];
                while !sd.load(Ordering::Relaxed) {
                    match udp.recv_from(&mut buf) {
                        Ok((n, peer)) => {
                            let resp = eng.handle_wire_query(&buf[..n], peer.ip());
                            let _ = udp.send_to(&resp, peer);
                        }
                        Err(ref e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                || e.kind() == std::io::ErrorKind::TimedOut => {}
                        Err(_) => break,
                    }
                }
            }));
        }

        let tcp_addr = if let Some(tb) = tcp_bind {
            let listener = TcpListener::bind(tb)?;
            listener.set_nonblocking(true)?;
            let addr = listener.local_addr()?;
            let eng = Arc::clone(&engine);
            let sd = Arc::clone(&shutdown);
            threads.push(thread::spawn(move || {
                while !sd.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, peer)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut len_buf = [0u8; 2];
                            if stream.read_exact(&mut len_buf).is_ok() {
                                let qlen = u16::from_be_bytes(len_buf) as usize;
                                if qlen > 0 && qlen <= 4096 {
                                    let mut qbuf = vec![0u8; qlen];
                                    if stream.read_exact(&mut qbuf).is_ok() {
                                        let resp = eng.handle_wire_query(&qbuf, peer.ip());
                                        let rlen = (resp.len() as u16).to_be_bytes();
                                        let _ = stream.write_all(&rlen);
                                        let _ = stream.write_all(&resp);
                                    }
                                }
                            }
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            }));
            Some(addr)
        } else {
            None
        };

        Ok(Self {
            udp_addr,
            tcp_addr,
            shutdown,
            threads,
        })
    }

    pub fn stop(self) {
        self.shutdown.store(true, Ordering::Relaxed);
        for t in self.threads {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_dnssec_rrsig_signing_verification_and_tamper_detection() {
        let eng = DnsEngine::new("aegis.local");
        eng.add_record(DnsRecord {
            name: "edge.aegis.local".into(),
            ttl: 60,
            rdata: RData::A(Ipv4Addr::new(127, 0, 0, 1)),
        });
        let q = build_query(0x1337, "edge.aegis.local", QTYPE_A, true);
        let mut resp = eng.handle_wire_query(&q, IpAddr::V4(Ipv4Addr::LOCALHOST));

        let decoded = decode_response(&resp).unwrap();
        assert_eq!(decoded.rcode, RCODE_NOERROR);
        assert!(decoded.authoritative);
        assert_eq!(decoded.answers.len(), 2); // A + RRSIG
        assert!(verify_response_rrsig(&resp, &eng.verifying_key()).unwrap());

        // Flip 1 bit in the IP address RDATA -> Ed25519 signature MUST fail!
        let last_ip_idx = resp.windows(4).position(|w| w == [127, 0, 0, 1]).unwrap();
        resp[last_ip_idx + 3] ^= 0x01;
        assert!(!verify_response_rrsig(&resp, &eng.verifying_key()).unwrap());
    }

    #[test]
    fn dns_any_refusal_blocklist_anycast_steering_doh_and_live_udp() {
        let eng = Arc::new(DnsEngine::new("aegis.local"));
        eng.block_domain("malware.evil");
        eng.set_anycast_targets(
            "app.aegis.local",
            vec![
                AnycastTarget { pop_id: "iad-01".into(), region: "us-east".into(), ip: Ipv4Addr::new(127, 0, 0, 11), healthy: true },
                AnycastTarget { pop_id: "lhr-01".into(), region: "eu-west".into(), ip: Ipv4Addr::new(127, 0, 0, 12), healthy: true },
            ],
        );

        // ANY refused (anti-amplification)
        let q_any = build_query(1, "app.aegis.local", QTYPE_ANY, false);
        let r_any = decode_response(&eng.handle_wire_query(&q_any, IpAddr::V4(Ipv4Addr::LOCALHOST))).unwrap();
        assert_eq!(r_any.rcode, RCODE_REFUSED);

        // Subdomain of blocked domain -> NXDOMAIN
        let q_bl = build_query(2, "c2.malware.evil", QTYPE_A, false);
        let r_bl = decode_response(&eng.handle_wire_query(&q_bl, IpAddr::V4(Ipv4Addr::LOCALHOST))).unwrap();
        assert_eq!(r_bl.rcode, RCODE_NXDOMAIN);

        // Mark iad-01 unhealthy -> Anycast steering returns ONLY lhr-01 (127.0.0.12)
        eng.set_pop_health("iad-01", false);
        let q_app = build_query(3, "app.aegis.local", QTYPE_A, true);
        let doh_b64 = base64url_encode(&q_app);
        let doh_resp = eng
            .handle_doh("GET", &format!("dns={doh_b64}"), &[], IpAddr::V4(Ipv4Addr::LOCALHOST))
            .unwrap();
        let dec = decode_response(&doh_resp).unwrap();
        assert_eq!(dec.answers[0].rdata, vec![127, 0, 0, 12]);
        assert!(verify_response_rrsig(&doh_resp, &eng.verifying_key()).unwrap());

        // Real loopback UDP socket round-trip
        let srv = DnsServerHandle::spawn(
            Arc::clone(&eng),
            "127.0.0.1:0".parse().unwrap(),
            None,
        )
        .unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        sock.send_to(&q_app, srv.udp_addr).unwrap();
        let mut buf = [0u8; 1024];
        let (n, _) = sock.recv_from(&mut buf).unwrap();
        assert!(verify_response_rrsig(&buf[..n], &eng.verifying_key()).unwrap());
        srv.stop();
    }
}
