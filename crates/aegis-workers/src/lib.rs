//! Sandboxed Serverless Edge Compute VM & AegisScript Compiler.
//!
//! Runs untrusted edge scripts at microsecond latency with strict deterministic
//! resource isolation:
//! - **Instruction Gas Limit**: every VM instruction deducts 1 gas (default cap
//!   `10_000`), guaranteeing immediate termination of infinite loops.
//! - **Memory Budget**: caps total string/variable heap allocation (default `64 KiB`).
//! - **Rich Edge Host API**:
//!   - `req.method`, `req.path`, `req.query`, `req.ip`, `req.header("...")`
//!   - `kv.get(key)`, `kv.put(key, val)` (live `aegis-kv` integration!)
//!   - `res.set_header(k, v)`, `respond(status, body)`, `rewrite(path)`
//!   - `crc32c(s)`, `hmac_verify(msg, hex_sig, secret)` (constant-time via `ct_eq_32`!)
//!
//! Example AegisScript:
//! ```text
//! res.set_header("X-Powered-By", "Aegis-Workers/0.1");
//! if req.path == "/edge/hello" {
//!     let hits = kv.get("worker:hits");
//!     respond(200, "Hello from Aegis Edge Isolate! hits=" + hits);
//! }
//! ```

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::Arc;

use aegis_asm::{crc32c, ct_eq_32};
use aegis_kv::EdgeKvStore;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const DEFAULT_GAS_LIMIT: u64 = 10_000;
pub const DEFAULT_MEMORY_LIMIT: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Str(String),
    Int(i64),
    Bool(bool),
}

impl Value {
    pub fn as_str(&self) -> String {
        match self {
            Value::Str(s) => s.clone(),
            Value::Int(i) => i.to_string(),
            Value::Bool(b) => b.to_string(),
        }
    }

    pub fn as_bool(&self) -> bool {
        match self {
            Value::Bool(b) => *b,
            Value::Int(i) => *i != 0,
            Value::Str(s) => !s.is_empty(),
        }
    }

    pub fn as_int(&self) -> i64 {
        match self {
            Value::Int(i) => *i,
            Value::Str(s) => s.parse().unwrap_or(0),
            Value::Bool(b) => i64::from(*b),
        }
    }

    fn approx_bytes(&self) -> usize {
        match self {
            Value::Str(s) => 24 + s.len(),
            Value::Int(_) | Value::Bool(_) => 16,
        }
    }
}

#[derive(Clone, Debug)]
pub enum Op {
    Push(Value),
    LoadVar(String),
    StoreVar(String),
    Concat,
    AddInt,
    Eq,
    Neq,
    Not,
    Contains,
    StartsWith,
    Jump(usize),
    JumpIfFalse(usize),
    CallHost { name: String, argc: usize },
    Pop,
    Halt,
}

#[derive(Clone, Debug)]
pub struct CompiledWorker {
    pub name: String,
    pub ops: Vec<Op>,
}

#[derive(Clone, Debug)]
pub struct WorkerRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub client_ip: String,
    pub headers: Vec<(String, String)>,
}

#[derive(Clone, Debug)]
pub enum WorkerOutcome {
    /// Short-circuit at edge: return this response directly without calling origin.
    Respond {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        gas_used: u64,
    },
    /// Continue to cache/origin, optionally with rewritten path & extra response headers.
    PassThrough {
        rewritten_path: Option<String>,
        add_response_headers: Vec<(String, String)>,
        gas_used: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VmError {
    CompileError(String),
    GasExhausted { limit: u64 },
    MemoryLimitExceeded { limit: usize },
    StackUnderflow,
    UnknownHostFunction(String),
}

impl std::fmt::Display for VmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

// =========================================================================
// Tokenizer + Recursive-Descent Compiler (AegisScript -> Bytecode)
// =========================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Str(String),
    Int(i64),
    LParen,
    RParen,
    LBrace,
    RBrace,
    Comma,
    Semi,
    Eq,
    EqEq,
    NotEq,
    Plus,
    Bang,
}

fn tokenize(src: &str) -> Result<Vec<Tok>, VmError> {
    let mut toks = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comments // ...
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        match b {
            b'(' => { toks.push(Tok::LParen); i += 1; }
            b')' => { toks.push(Tok::RParen); i += 1; }
            b'{' => { toks.push(Tok::LBrace); i += 1; }
            b'}' => { toks.push(Tok::RBrace); i += 1; }
            b',' => { toks.push(Tok::Comma); i += 1; }
            b';' => { toks.push(Tok::Semi); i += 1; }
            b'+' => { toks.push(Tok::Plus); i += 1; }
            b'=' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    toks.push(Tok::EqEq);
                    i += 2;
                } else {
                    toks.push(Tok::Eq);
                    i += 1;
                }
            }
            b'!' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    toks.push(Tok::NotEq);
                    i += 2;
                } else {
                    toks.push(Tok::Bang);
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                let mut s = String::new();
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                        match bytes[i] {
                            b'n' => s.push('\n'),
                            b't' => s.push('\t'),
                            b'"' => s.push('"'),
                            b'\\' => s.push('\\'),
                            other => s.push(other as char),
                        }
                    } else {
                        s.push(bytes[i] as char);
                    }
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(VmError::CompileError("unterminated string".into()));
                }
                i += 1;
                toks.push(Tok::Str(s));
            }
            b'0'..=b'9' => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let n: i64 = src[start..i]
                    .parse()
                    .map_err(|_| VmError::CompileError("invalid int".into()))?;
                toks.push(Tok::Int(n));
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
                {
                    i += 1;
                }
                toks.push(Tok::Ident(src[start..i].to_string()));
            }
            other => {
                return Err(VmError::CompileError(format!(
                    "unexpected char '{}'",
                    other as char
                )));
            }
        }
    }
    Ok(toks)
}

struct Compiler {
    toks: Vec<Tok>,
    pos: usize,
    ops: Vec<Op>,
}

impl Compiler {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn expect(&mut self, expected: Tok) -> Result<(), VmError> {
        let got = self.next();
        if got.as_ref() == Some(&expected) {
            Ok(())
        } else {
            Err(VmError::CompileError(format!(
                "expected {expected:?}, got {got:?}"
            )))
        }
    }

    fn compile_block(&mut self) -> Result<(), VmError> {
        while let Some(t) = self.peek() {
            if *t == Tok::RBrace {
                break;
            }
            self.compile_stmt()?;
        }
        Ok(())
    }

    fn compile_stmt(&mut self) -> Result<(), VmError> {
        match self.peek() {
            Some(Tok::Ident(kw)) if kw == "let" => {
                self.next();
                let name = match self.next() {
                    Some(Tok::Ident(s)) => s,
                    other => return Err(VmError::CompileError(format!("expected var name, got {other:?}"))),
                };
                self.expect(Tok::Eq)?;
                self.compile_expr()?;
                self.expect(Tok::Semi)?;
                self.ops.push(Op::StoreVar(name));
                Ok(())
            }
            Some(Tok::Ident(kw)) if kw == "if" => {
                self.next();
                self.compile_expr()?;
                let jfalse_idx = self.ops.len();
                self.ops.push(Op::JumpIfFalse(0));
                self.expect(Tok::LBrace)?;
                self.compile_block()?;
                self.expect(Tok::RBrace)?;
                if matches!(self.peek(), Some(Tok::Ident(k)) if k == "else") {
                    self.next();
                    let jend_idx = self.ops.len();
                    self.ops.push(Op::Jump(0));
                    let else_start = self.ops.len();
                    self.ops[jfalse_idx] = Op::JumpIfFalse(else_start);
                    self.expect(Tok::LBrace)?;
                    self.compile_block()?;
                    self.expect(Tok::RBrace)?;
                    let end = self.ops.len();
                    self.ops[jend_idx] = Op::Jump(end);
                } else {
                    let end = self.ops.len();
                    self.ops[jfalse_idx] = Op::JumpIfFalse(end);
                }
                Ok(())
            }
            Some(Tok::Ident(kw)) if kw == "while" => {
                self.next();
                let loop_start = self.ops.len();
                self.compile_expr()?;
                let jfalse_idx = self.ops.len();
                self.ops.push(Op::JumpIfFalse(0));
                self.expect(Tok::LBrace)?;
                self.compile_block()?;
                self.expect(Tok::RBrace)?;
                self.ops.push(Op::Jump(loop_start));
                let loop_end = self.ops.len();
                self.ops[jfalse_idx] = Op::JumpIfFalse(loop_end);
                Ok(())
            }
            _ => {
                self.compile_expr()?;
                self.expect(Tok::Semi)?;
                self.ops.push(Op::Pop);
                Ok(())
            }
        }
    }

    fn compile_expr(&mut self) -> Result<(), VmError> {
        self.compile_comparison()
    }

    fn compile_comparison(&mut self) -> Result<(), VmError> {
        self.compile_additive()?;
        loop {
            match self.peek() {
                Some(Tok::EqEq) => {
                    self.next();
                    self.compile_additive()?;
                    self.ops.push(Op::Eq);
                }
                Some(Tok::NotEq) => {
                    self.next();
                    self.compile_additive()?;
                    self.ops.push(Op::Neq);
                }
                Some(Tok::Ident(op)) if op == "contains" => {
                    self.next();
                    self.compile_additive()?;
                    self.ops.push(Op::Contains);
                }
                Some(Tok::Ident(op)) if op == "starts_with" => {
                    self.next();
                    self.compile_additive()?;
                    self.ops.push(Op::StartsWith);
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn compile_additive(&mut self) -> Result<(), VmError> {
        self.compile_unary()?;
        while matches!(self.peek(), Some(Tok::Plus)) {
            self.next();
            self.compile_unary()?;
            self.ops.push(Op::Concat);
        }
        Ok(())
    }

    fn compile_unary(&mut self) -> Result<(), VmError> {
        if matches!(self.peek(), Some(Tok::Bang))
            || matches!(self.peek(), Some(Tok::Ident(k)) if k == "not")
        {
            self.next();
            self.compile_unary()?;
            self.ops.push(Op::Not);
            return Ok(());
        }
        self.compile_primary()
    }

    fn compile_primary(&mut self) -> Result<(), VmError> {
        match self.next() {
            Some(Tok::Str(s)) => {
                self.ops.push(Op::Push(Value::Str(s)));
                Ok(())
            }
            Some(Tok::Int(n)) => {
                self.ops.push(Op::Push(Value::Int(n)));
                Ok(())
            }
            Some(Tok::Ident(id)) => {
                if id == "true" {
                    self.ops.push(Op::Push(Value::Bool(true)));
                    return Ok(());
                }
                if id == "false" {
                    self.ops.push(Op::Push(Value::Bool(false)));
                    return Ok(());
                }
                if matches!(self.peek(), Some(Tok::LParen)) {
                    self.next();
                    let mut argc = 0usize;
                    if !matches!(self.peek(), Some(Tok::RParen)) {
                        loop {
                            self.compile_expr()?;
                            argc += 1;
                            if matches!(self.peek(), Some(Tok::Comma)) {
                                self.next();
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect(Tok::RParen)?;
                    self.ops.push(Op::CallHost { name: id, argc });
                    Ok(())
                } else {
                    self.ops.push(Op::LoadVar(id));
                    Ok(())
                }
            }
            Some(Tok::LParen) => {
                self.compile_expr()?;
                self.expect(Tok::RParen)?;
                Ok(())
            }
            other => Err(VmError::CompileError(format!(
                "unexpected token in expr: {other:?}"
            ))),
        }
    }
}

pub fn compile_script(name: impl Into<String>, source: &str) -> Result<CompiledWorker, VmError> {
    let toks = tokenize(source)?;
    let mut comp = Compiler {
        toks,
        pos: 0,
        ops: Vec::new(),
    };
    comp.compile_block()?;
    comp.ops.push(Op::Halt);
    Ok(CompiledWorker {
        name: name.into(),
        ops: comp.ops,
    })
}

// =========================================================================
// Sandboxed Gas-Metered Edge VM Runtime
// =========================================================================

pub struct WorkerRuntime {
    pub gas_limit: u64,
    pub memory_limit: usize,
    kv: Arc<EdgeKvStore>,
}

impl WorkerRuntime {
    pub fn new(kv: Arc<EdgeKvStore>) -> Self {
        Self {
            gas_limit: DEFAULT_GAS_LIMIT,
            memory_limit: DEFAULT_MEMORY_LIMIT,
            kv,
        }
    }

    pub fn with_limits(kv: Arc<EdgeKvStore>, gas_limit: u64, memory_limit: usize) -> Self {
        Self {
            gas_limit,
            memory_limit,
            kv,
        }
    }

    pub fn execute(
        &self,
        worker: &CompiledWorker,
        req: &WorkerRequest,
    ) -> Result<WorkerOutcome, VmError> {
        let mut stack: Vec<Value> = Vec::with_capacity(32);
        let mut vars: HashMap<String, Value> = HashMap::new();
        let mut add_headers: Vec<(String, String)> = Vec::new();
        let mut rewritten_path: Option<String> = None;
        let mut ip: usize = 0;
        let mut gas: u64 = 0;
        let mut mem_used: usize = 0;

        while ip < worker.ops.len() {
            gas += 1;
            if gas > self.gas_limit {
                return Err(VmError::GasExhausted {
                    limit: self.gas_limit,
                });
            }
            match &worker.ops[ip] {
                Op::Push(v) => {
                    mem_used += v.approx_bytes();
                    if mem_used > self.memory_limit {
                        return Err(VmError::MemoryLimitExceeded {
                            limit: self.memory_limit,
                        });
                    }
                    stack.push(v.clone());
                    ip += 1;
                }
                Op::LoadVar(name) => {
                    let val = match name.as_str() {
                        "req.method" => Value::Str(req.method.clone()),
                        "req.path" => Value::Str(req.path.clone()),
                        "req.query" => Value::Str(req.query.clone()),
                        "req.ip" => Value::Str(req.client_ip.clone()),
                        other => vars
                            .get(other)
                            .cloned()
                            .unwrap_or_else(|| Value::Str(String::new())),
                    };
                    stack.push(val);
                    ip += 1;
                }
                Op::StoreVar(name) => {
                    let v = stack.pop().ok_or(VmError::StackUnderflow)?;
                    mem_used += v.approx_bytes();
                    if mem_used > self.memory_limit {
                        return Err(VmError::MemoryLimitExceeded {
                            limit: self.memory_limit,
                        });
                    }
                    vars.insert(name.clone(), v);
                    ip += 1;
                }
                Op::Concat => {
                    let b = stack.pop().ok_or(VmError::StackUnderflow)?;
                    let a = stack.pop().ok_or(VmError::StackUnderflow)?;
                    let out = match (&a, &b) {
                        (Value::Int(x), Value::Int(y)) => Value::Int(x.saturating_add(*y)),
                        _ => {
                            let s = format!("{}{}", a.as_str(), b.as_str());
                            mem_used += s.len();
                            if mem_used > self.memory_limit {
                                return Err(VmError::MemoryLimitExceeded {
                                    limit: self.memory_limit,
                                });
                            }
                            Value::Str(s)
                        }
                    };
                    stack.push(out);
                    ip += 1;
                }
                Op::AddInt => {
                    let b = stack.pop().ok_or(VmError::StackUnderflow)?;
                    let a = stack.pop().ok_or(VmError::StackUnderflow)?;
                    stack.push(Value::Int(a.as_int().saturating_add(b.as_int())));
                    ip += 1;
                }
                Op::Eq => {
                    let b = stack.pop().ok_or(VmError::StackUnderflow)?;
                    let a = stack.pop().ok_or(VmError::StackUnderflow)?;
                    stack.push(Value::Bool(a.as_str() == b.as_str()));
                    ip += 1;
                }
                Op::Neq => {
                    let b = stack.pop().ok_or(VmError::StackUnderflow)?;
                    let a = stack.pop().ok_or(VmError::StackUnderflow)?;
                    stack.push(Value::Bool(a.as_str() != b.as_str()));
                    ip += 1;
                }
                Op::Not => {
                    let a = stack.pop().ok_or(VmError::StackUnderflow)?;
                    stack.push(Value::Bool(!a.as_bool()));
                    ip += 1;
                }
                Op::Contains => {
                    let needle = stack.pop().ok_or(VmError::StackUnderflow)?;
                    let hay = stack.pop().ok_or(VmError::StackUnderflow)?;
                    stack.push(Value::Bool(hay.as_str().contains(&needle.as_str())));
                    ip += 1;
                }
                Op::StartsWith => {
                    let pfx = stack.pop().ok_or(VmError::StackUnderflow)?;
                    let s = stack.pop().ok_or(VmError::StackUnderflow)?;
                    stack.push(Value::Bool(s.as_str().starts_with(&pfx.as_str())));
                    ip += 1;
                }
                Op::Jump(target) => {
                    ip = *target;
                }
                Op::JumpIfFalse(target) => {
                    let cond = stack.pop().ok_or(VmError::StackUnderflow)?;
                    if !cond.as_bool() {
                        ip = *target;
                    } else {
                        ip += 1;
                    }
                }
                Op::CallHost { name, argc } => {
                    if stack.len() < *argc {
                        return Err(VmError::StackUnderflow);
                    }
                    let split_at = stack.len() - *argc;
                    let args: Vec<Value> = stack.drain(split_at..).collect();
                    match name.as_str() {
                        "req.header" => {
                            let hname = args.first().map(|v| v.as_str().to_ascii_lowercase()).unwrap_or_default();
                            let found = req
                                .headers
                                .iter()
                                .find(|(k, _)| k.eq_ignore_ascii_case(&hname))
                                .map(|(_, v)| v.clone())
                                .unwrap_or_default();
                            stack.push(Value::Str(found));
                        }
                        "kv.get" => {
                            let key = args.first().map(|v| v.as_str()).unwrap_or_default();
                            let val = self
                                .kv
                                .get(&key)
                                .map(|e| String::from_utf8_lossy(&e.value).into_owned())
                                .unwrap_or_default();
                            stack.push(Value::Str(val));
                        }
                        "kv.put" => {
                            let key = args.first().map(|v| v.as_str()).unwrap_or_default();
                            let val = args.get(1).map(|v| v.as_str()).unwrap_or_default();
                            let ver = self.kv.put(key, val.into_bytes(), None);
                            stack.push(Value::Int(ver as i64));
                        }
                        "res.set_header" => {
                            let k = args.first().map(|v| v.as_str()).unwrap_or_default();
                            let v = args.get(1).map(|v| v.as_str()).unwrap_or_default();
                            add_headers.push((k, v));
                            stack.push(Value::Bool(true));
                        }
                        "rewrite" => {
                            let p = args.first().map(|v| v.as_str()).unwrap_or_default();
                            rewritten_path = Some(p);
                            stack.push(Value::Bool(true));
                        }
                        "respond" => {
                            let status = args.first().map(|v| v.as_int() as u16).unwrap_or(200);
                            let body = args.get(1).map(|v| v.as_str()).unwrap_or_default();
                            return Ok(WorkerOutcome::Respond {
                                status,
                                headers: add_headers,
                                body: body.into_bytes(),
                                gas_used: gas,
                            });
                        }
                        "crc32c" => {
                            let s = args.first().map(|v| v.as_str()).unwrap_or_default();
                            stack.push(Value::Str(format!("{:08x}", crc32c(s.as_bytes()))));
                        }
                        "hmac_verify" => {
                            let msg = args.first().map(|v| v.as_str()).unwrap_or_default();
                            let sig_hex = args.get(1).map(|v| v.as_str()).unwrap_or_default();
                            let secret = args.get(2).map(|v| v.as_str()).unwrap_or_default();
                            let ok = match hex::decode(&sig_hex) {
                                Ok(raw) if raw.len() == 32 => {
                                    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes())
                                        .expect("hmac");
                                    mac.update(msg.as_bytes());
                                    let expected: [u8; 32] = mac.finalize().into_bytes().into();
                                    let got: [u8; 32] = raw.try_into().unwrap();
                                    ct_eq_32(&expected, &got)
                                }
                                _ => false,
                            };
                            stack.push(Value::Bool(ok));
                        }
                        other => return Err(VmError::UnknownHostFunction(other.to_string())),
                    }
                    ip += 1;
                }
                Op::Pop => {
                    let _ = stack.pop();
                    ip += 1;
                }
                Op::Halt => break,
            }
        }

        Ok(WorkerOutcome::PassThrough {
            rewritten_path,
            add_response_headers: add_headers,
            gas_used: gas,
        })
    }
}

/// Built-in default Edge Worker script showcasing zero-origin edge compute,
/// Edge KV feature flags, and constant-time HMAC auth.
pub const DEFAULT_EDGE_WORKER_SCRIPT: &str = r#"
// Aegis-Workers Default Edge Isolate Script
res.set_header("X-Aegis-Worker", "isolate-v1");
res.set_header("X-Content-Type-Options", "nosniff");
res.set_header("X-Frame-Options", "DENY");

if req.path == "/edge/hello" {
    let banner = kv.get("edge:banner");
    let tag = crc32c(req.ip + req.path);
    respond(200, "{\"engine\":\"aegis-workers\",\"banner\":\"" + banner + "\",\"client_ip\":\"" + req.ip + "\",\"crc32c\":\"" + tag + "\"}");
}

if req.path == "/edge/canary" {
    let target = kv.get("canary:target");
    if target == "v2" {
        rewrite("/api/v2/catalog");
        res.set_header("X-Canary-Route", "v2");
    } else {
        res.set_header("X-Canary-Route", "v1");
    }
}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_kv_short_circuit_and_canary_rewrite() {
        let kv = Arc::new(EdgeKvStore::new());
        kv.put("edge:banner", b"hypersecure-edge".to_vec(), None);
        kv.put("canary:target", b"v2".to_vec(), None);

        let compiled = compile_script("default", DEFAULT_EDGE_WORKER_SCRIPT).unwrap();
        let rt = WorkerRuntime::new(Arc::clone(&kv));

        let r1 = rt
            .execute(
                &compiled,
                &WorkerRequest {
                    method: "GET".into(),
                    path: "/edge/hello".into(),
                    query: String::new(),
                    client_ip: "127.0.0.1".into(),
                    headers: vec![],
                },
            )
            .unwrap();
        match r1 {
            WorkerOutcome::Respond { status, body, gas_used, .. } => {
                assert_eq!(status, 200);
                let s = String::from_utf8(body).unwrap();
                assert!(s.contains("hypersecure-edge"));
                assert!(gas_used < 50);
            }
            other => panic!("expected Respond, got {other:?}"),
        }

        let r2 = rt
            .execute(
                &compiled,
                &WorkerRequest {
                    method: "GET".into(),
                    path: "/edge/canary".into(),
                    query: String::new(),
                    client_ip: "127.0.0.1".into(),
                    headers: vec![],
                },
            )
            .unwrap();
        match r2 {
            WorkerOutcome::PassThrough { rewritten_path, add_response_headers, .. } => {
                assert_eq!(rewritten_path.as_deref(), Some("/api/v2/catalog"));
                assert!(add_response_headers.iter().any(|(k, v)| k == "X-Canary-Route" && v == "v2"));
            }
            other => panic!("expected PassThrough, got {other:?}"),
        }
    }

    #[test]
    fn worker_vm_halts_infinite_loop_via_gas_limit_and_verifies_hmac() {
        let kv = Arc::new(EdgeKvStore::new());
        let rt = WorkerRuntime::with_limits(kv, 500, DEFAULT_MEMORY_LIMIT);

        let evil = compile_script("dos", r#"while "a" == "a" { let x = "spin"; }"#).unwrap();
        let req = WorkerRequest {
            method: "GET".into(),
            path: "/".into(),
            query: String::new(),
            client_ip: "127.0.0.1".into(),
            headers: vec![],
        };
        assert_eq!(
            rt.execute(&evil, &req).unwrap_err(),
            VmError::GasExhausted { limit: 500 }
        );

        // Constant-time HMAC auth gatekeeper inside a worker
        let mut mac = <HmacSha256 as Mac>::new_from_slice(b"topsecret").unwrap();
        mac.update(b"/vault");
        let valid_sig = hex::encode(mac.finalize().into_bytes());

        let auth_script = compile_script(
            "hmac-gate",
            r#"
            let sig = req.header("x-sig");
            if not hmac_verify(req.path, sig, "topsecret") {
                respond(401, "unauthorized");
            }
            "#,
        )
        .unwrap();

        let denied = rt
            .execute(
                &auth_script,
                &WorkerRequest {
                    method: "GET".into(),
                    path: "/vault".into(),
                    query: String::new(),
                    client_ip: "127.0.0.1".into(),
                    headers: vec![("x-sig".into(), "00".repeat(32))],
                },
            )
            .unwrap();
        assert!(matches!(denied, WorkerOutcome::Respond { status: 401, .. }));

        let allowed = rt
            .execute(
                &auth_script,
                &WorkerRequest {
                    method: "GET".into(),
                    path: "/vault".into(),
                    query: String::new(),
                    client_ip: "127.0.0.1".into(),
                    headers: vec![("x-sig".into(), valid_sig)],
                },
            )
            .unwrap();
        assert!(matches!(allowed, WorkerOutcome::PassThrough { .. }));
    }
}
