//! Gate 3 (Rust, v0.5): Unified proof-carrying execution vault.
//!
//! Features:
//! - Asymmetric Ed25519 receipt signing & verification (verifier holds private key; vault trusts only pubkey)
//! - Compact Cedar policy evaluator (`forbid` always overrides `permit`, checks verdict/amount/key/confirmed)
//! - Optional Wasmtime WIT Component execution check inside `execute --wasm <component.wasm>`
//! - Multi-domain enforcement: `refund-settlement-v1`, `mcp-firewall-v1`, `file-cleanup-v1`
//! - Atomic ledger writes + rollback + SHA-256 hash-chained `audit.jsonl`

mod extras;
mod jepa;
mod play;
mod server;
mod tjep;
mod traces;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::{Command, ExitCode};

// --- Minimal FIPS 180-4 SHA-256 (hash-chained audit log) ---
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub(crate) fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (msg.len() as u64) * 8;
    msg.push(0x80);
    while (msg.len() % 64) != 56 { msg.push(0); }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        h = [
            h[0].wrapping_add(a), h[1].wrapping_add(b), h[2].wrapping_add(c), h[3].wrapping_add(d),
            h[4].wrapping_add(e), h[5].wrapping_add(f), h[6].wrapping_add(g), h[7].wrapping_add(hh),
        ];
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() { out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes()); }
    out
}

pub(crate) fn to_hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }
pub(crate) fn sha256_hex(data: &[u8]) -> String { to_hex(&sha256_bytes(data)) }

fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let clean = s.trim();
    if clean.len() % 2 != 0 { return Err("hex string has odd length".into()); }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).map_err(|e| format!("invalid hex: {e}")))
        .collect()
}

pub(crate) fn const_time_eq(a: &str, b: &str) -> bool {
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    if ab.len() != bb.len() { return false; }
    ab.iter().zip(bb).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// --- Tiny JSON parser (strings, u64, bool, string arrays, objects) ---
#[derive(Debug, Clone)]
pub(crate) enum Json { Str(String), Num(u64), Arr(Vec<Json>), Obj(BTreeMap<String, Json>) }

impl Json {
    fn as_str(&self) -> Result<&str, String> {
        match self { Json::Str(s) => Ok(s), _ => Err("expected JSON string".into()) }
    }
    fn as_num(&self) -> Result<u64, String> {
        match self { Json::Num(n) => Ok(*n), _ => Err("expected JSON integer".into()) }
    }
    fn as_str_set(&self) -> Result<BTreeSet<String>, String> {
        match self {
            Json::Arr(xs) => xs.iter().map(|v| v.as_str().map(str::to_owned)).collect(),
            _ => Err("expected JSON string array".into()),
        }
    }
    fn as_obj(&self) -> Result<&BTreeMap<String, Json>, String> {
        match self { Json::Obj(m) => Ok(m), _ => Err("expected JSON object".into()) }
    }
}

struct Parser<'a> { s: &'a [u8], i: usize }
impl<'a> Parser<'a> {
    fn ws(&mut self) { while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() { self.i += 1; } }
    fn expect(&mut self, b: u8) -> Result<(), String> {
        self.ws();
        if self.s.get(self.i) == Some(&b) { self.i += 1; Ok(()) } else { Err(format!("expected '{}' at {}", b as char, self.i)) }
    }
    fn parse_str(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = Vec::new();
        while self.i < self.s.len() {
            let b = self.s[self.i]; self.i += 1;
            if b == b'"' {
                return String::from_utf8(out).map_err(|_| "invalid UTF-8 in JSON string".into());
            }
            if b == b'\\' {
                let esc = *self.s.get(self.i).ok_or("unterminated escape")?; self.i += 1;
                out.push(match esc { b'"' => b'"', b'\\' => b'\\', b'/' => b'/', b'n' => b'\n', b'r' => b'\r', b't' => b'\t', _ => return Err("unsupported escape".into()) });
            } else { out.push(b); }
        }
        Err("unterminated string".into())
    }
    fn parse_num(&mut self) -> Result<u64, String> {
        self.ws();
        let start = self.i;
        while self.i < self.s.len() && self.s[self.i].is_ascii_digit() { self.i += 1; }
        std::str::from_utf8(&self.s[start..self.i]).map_err(|e| e.to_string())?.parse::<u64>().map_err(|e| e.to_string())
    }
    fn parse_val(&mut self) -> Result<Json, String> {
        self.ws();
        match self.s.get(self.i).copied() {
            Some(b'"') => Ok(Json::Str(self.parse_str()?)),
            Some(b'0'..=b'9') => Ok(Json::Num(self.parse_num()?)),
            Some(b't') if self.s[self.i..].starts_with(b"true") => { self.i += 4; Ok(Json::Str("true".into())) }
            Some(b'f') if self.s[self.i..].starts_with(b"false") => { self.i += 5; Ok(Json::Str("false".into())) }
            Some(b'[') => {
                self.i += 1; self.ws();
                let mut xs = Vec::new();
                if self.s.get(self.i) == Some(&b']') { self.i += 1; return Ok(Json::Arr(xs)); }
                loop {
                    xs.push(self.parse_val()?); self.ws();
                    match self.s.get(self.i).copied() {
                        Some(b',') => { self.i += 1; }
                        Some(b']') => { self.i += 1; break; }
                        _ => return Err("expected ',' or ']'".into()),
                    }
                }
                Ok(Json::Arr(xs))
            }
            Some(b'{') => {
                self.i += 1; self.ws();
                let mut m = BTreeMap::new();
                if self.s.get(self.i) == Some(&b'}') { self.i += 1; return Ok(Json::Obj(m)); }
                loop {
                    let k = self.parse_str()?; self.expect(b':')?;
                    let v = self.parse_val()?; m.insert(k, v); self.ws();
                    match self.s.get(self.i).copied() {
                        Some(b',') => { self.i += 1; }
                        Some(b'}') => { self.i += 1; break; }
                        _ => return Err("expected ',' or '}'".into()),
                    }
                }
                Ok(Json::Obj(m))
            }
            _ => Err(format!("unexpected token at {}", self.i)),
        }
    }
}

pub(crate) fn parse_json(text: &str) -> Result<Json, String> {
    let mut p = Parser { s: text.as_bytes(), i: 0 };
    let v = p.parse_val()?; p.ws();
    if p.i != p.s.len() { return Err("trailing characters".into()); }
    Ok(v)
}

pub(crate) fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\r', "\\r").replace('\t', "\\t")
}

// --- Domain types & Ed25519 receipt helpers ---
#[derive(Debug)]
pub(crate) struct Policy {
    pub(crate) spec: String,
    pub(crate) initial_charged: u64,
    pub(crate) max_amount: u64,
    pub(crate) allowed_caps: BTreeSet<String>,
    pub(crate) forbidden_caps: BTreeSet<String>,
    pub(crate) sandbox_root: Option<String>,
}

#[derive(Debug)]
pub(crate) struct Receipt {
    pub(crate) spec: String,
    pub(crate) verdict: String,
    pub(crate) states_checked: u64,
    pub(crate) max_amount: u64,
    pub(crate) caps: BTreeSet<String>,
    pub(crate) pubkey: String,
    pub(crate) signature: String,
    pub(crate) lean_proof_sha256: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct Ledger { pub(crate) charged: u64, pub(crate) refunded: u64, pub(crate) seen_keys: BTreeSet<String> }

fn receipt_payload(spec: &str, verdict: &str, states: u64, max_amount: u64, caps: &BTreeSet<String>, lean_hash: Option<&str>) -> String {
    let csv = caps.iter().cloned().collect::<Vec<_>>().join(",");
    match lean_hash {
        Some(h) if !h.is_empty() => format!("v4|{spec}|{verdict}|{states}|{max_amount}|{csv}|lean={h}"),
        _ => format!("v4|{spec}|{verdict}|{states}|{max_amount}|{csv}"),
    }
}

fn load_signing_key(path: &Path) -> Result<SigningKey, String> {
    let bytes = from_hex(&fs::read_to_string(path).map_err(|e| e.to_string())?)?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| "Ed25519 private key must be 32 bytes (64 hex chars)")?;
    Ok(SigningKey::from_bytes(&arr))
}

pub(crate) fn load_verifying_key(path: &Path) -> Result<VerifyingKey, String> {
    let bytes = from_hex(&fs::read_to_string(path).map_err(|e| e.to_string())?)?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| "Ed25519 public key must be 32 bytes (64 hex chars)")?;
    VerifyingKey::from_bytes(&arr).map_err(|e| format!("invalid Ed25519 pubkey: {e}"))
}

pub(crate) fn sign_receipt(sk: &SigningKey, spec: &str, verdict: &str, states: u64, max_amount: u64, caps: &BTreeSet<String>) -> Receipt {
    sign_receipt_with_proof(sk, spec, verdict, states, max_amount, caps, None)
}

pub(crate) fn sign_receipt_with_proof(sk: &SigningKey, spec: &str, verdict: &str, states: u64, max_amount: u64, caps: &BTreeSet<String>, lean_hash: Option<String>) -> Receipt {
    let payload = receipt_payload(spec, verdict, states, max_amount, caps, lean_hash.as_deref());
    let sig: Signature = sk.sign(payload.as_bytes());
    Receipt {
        spec: spec.into(),
        verdict: verdict.into(),
        states_checked: states,
        max_amount,
        caps: caps.clone(),
        pubkey: to_hex(&sk.verifying_key().to_bytes()),
        signature: to_hex(&sig.to_bytes()),
        lean_proof_sha256: lean_hash,
    }
}

pub(crate) fn verify_receipt(trusted_pk: &VerifyingKey, r: &Receipt) -> Result<(), String> {
    if r.verdict != "PROVED" { return Err("receipt verdict is not PROVED".into()); }
    let trusted_hex = to_hex(&trusted_pk.to_bytes());
    if !const_time_eq(&r.pubkey, &trusted_hex) { return Err("receipt pubkey does not match trusted verifier key".into()); }
    let sig_bytes = from_hex(&r.signature)?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| "Ed25519 signature must be 64 bytes")?;
    let sig = Signature::from_bytes(&sig_arr);
    let payload = receipt_payload(&r.spec, &r.verdict, r.states_checked, r.max_amount, &r.caps, r.lean_proof_sha256.as_deref());
    trusted_pk.verify(payload.as_bytes(), &sig).map_err(|_| "Ed25519 receipt signature verification failed".into())
}

fn write_receipt(path: &Path, r: &Receipt) -> Result<(), String> {
    let caps = r.caps.iter().map(|c| format!("\"{}\"", json_escape(c))).collect::<Vec<_>>().join(",");
    let lean_line = match &r.lean_proof_sha256 {
        Some(h) => format!(",\n  \"lean_proof_sha256\": \"{}\"", json_escape(h)),
        None => String::new(),
    };
    let body = format!(
        "{{\n  \"version\": 4,\n  \"alg\": \"ed25519\",\n  \"spec\": \"{}\",\n  \"verdict\": \"{}\",\n  \"states_checked\": {},\n  \"max_amount\": {},\n  \"caps\": [{}],\n  \"pubkey\": \"{}\",\n  \"signature\": \"{}\"{}\n}}\n",
        json_escape(&r.spec), json_escape(&r.verdict), r.states_checked, r.max_amount, caps, r.pubkey, r.signature, lean_line
    );
    fs::write(path, body).map_err(|e| e.to_string())
}

// --- Compact Cedar policy loader/evaluator (`forbid` always overrides `permit`) ---
// shortcut: subset parser covers BloodSeal's Action::"..." forbid/permit blocks; swap for full cedar-policy crate if rules grow dynamic.
fn extract_cedar_actions(block: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = block;
    while let Some(idx) = rest.find("Action::\"") {
        let after = &rest[idx + 9..];
        if let Some(end) = after.find('"') {
            out.push(after[..end].to_owned());
            rest = &after[end + 1..];
        } else { break; }
    }
    out
}

pub(crate) fn load_cedar_rules(path: &Path) -> Result<(BTreeSet<String>, BTreeSet<String>, bool, bool, bool, bool), String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut permits = BTreeSet::new();
    let mut forbids = BTreeSet::new();
    let mut require_confirmed = false;
    let mut require_key = false;
    let mut require_window = false;
    let mut require_velocity = false;
    for stmt in text.split(';') {
        let s = stmt.trim();
        let actions = extract_cedar_actions(s);
        if s.starts_with("forbid") || s.contains("\nforbid") {
            for a in actions { forbids.insert(a); }
        } else if s.starts_with("permit") || s.contains("\npermit") {
            for a in actions { permits.insert(a); }
            if s.contains("context.confirmed == true") { require_confirmed = true; }
            if s.contains("context.idempotency_key != \"\"") { require_key = true; }
            if s.contains("context.hour >= 9 && context.hour < 21") { require_window = true; }
            if s.contains("context.recent_refunds < 3") { require_velocity = true; }
        }
    }
    Ok((permits, forbids, require_confirmed, require_key, require_window, require_velocity))
}

pub(crate) fn eval_cedar(
    cedar_path: Option<&Path>,
    cap: &str,
    verdict: &str,
    amount: u64,
    max_amount: u64,
    idem_key: &str,
    confirmed: bool,
    hour: Option<u64>,
    recent_refunds: Option<u64>,
) -> Result<(), String> {
    let Some(path) = cedar_path else { return Ok(()); };
    let (permits, forbids, req_confirmed, req_key, req_window, req_velocity) = load_cedar_rules(path)?;
    if forbids.contains(cap) { return Err(format!("cedar_forbid:{cap}")); }
    if !permits.is_empty() && !permits.contains(cap) { return Err(format!("cedar_not_permitted:{cap}")); }
    if verdict != "PROVED" { return Err("cedar_verdict_not_proved".into()); }
    if amount > max_amount { return Err("cedar_over_max_amount".into()); }
    if req_key && idem_key.trim().is_empty() { return Err("cedar_missing_idempotency_key".into()); }
    if req_confirmed && !confirmed { return Err("cedar_confirmation_required".into()); }
    if req_window {
        if let Some(h) = hour {
            if !(9..21).contains(&h) { return Err(format!("cedar_outside_window:hour={h}")); }
        }
    }
    if req_velocity {
        if let Some(v) = recent_refunds {
            if v >= 3 { return Err(format!("cedar_velocity_exceeded:recent={v}")); }
        }
    }
    Ok(())
}

// --- Loaders & atomic ledger ---
pub(crate) fn load_policy(path: &Path) -> Result<Policy, String> {
    let m = parse_json(&fs::read_to_string(path).map_err(|e| e.to_string())?)?.as_obj()?.clone();
    let initial_charged = m.get("initial_charged").map(|v| v.as_num()).transpose()?.unwrap_or(0);
    let max_amount = m.get("max_amount").map(|v| v.as_num()).transpose()?.unwrap_or(0);
    let forbidden_caps = m.get("forbidden_caps").map(|v| v.as_str_set()).transpose()?.unwrap_or_default();
    let sandbox_root = m.get("sandbox_root").map(|v| v.as_str().map(str::to_owned)).transpose()?;
    Ok(Policy {
        spec: m.get("spec").ok_or("missing spec")?.as_str()?.into(),
        initial_charged,
        max_amount,
        allowed_caps: m.get("allowed_caps").ok_or("missing allowed_caps")?.as_str_set()?,
        forbidden_caps,
        sandbox_root,
    })
}

pub(crate) fn load_receipt(path: &Path) -> Result<Receipt, String> {
    let m = parse_json(&fs::read_to_string(path).map_err(|e| e.to_string())?)?.as_obj()?.clone();
    let lean_proof_sha256 = m.get("lean_proof_sha256").map(|v| v.as_str().map(str::to_owned)).transpose()?;
    Ok(Receipt {
        spec: m.get("spec").ok_or("missing spec")?.as_str()?.into(),
        verdict: m.get("verdict").ok_or("missing verdict")?.as_str()?.into(),
        states_checked: m.get("states_checked").ok_or("missing states_checked")?.as_num()?,
        max_amount: m.get("max_amount").ok_or("missing max_amount")?.as_num()?,
        caps: m.get("caps").ok_or("missing caps")?.as_str_set()?,
        pubkey: m.get("pubkey").ok_or("missing pubkey")?.as_str()?.into(),
        signature: m.get("signature").ok_or("missing signature")?.as_str()?.into(),
        lean_proof_sha256,
    })
}

pub(crate) fn load_ledger(path: &Path, initial_charged: u64) -> Result<Ledger, String> {
    if !path.exists() { return Ok(Ledger { charged: initial_charged, refunded: 0, seen_keys: BTreeSet::new() }); }
    let m = parse_json(&fs::read_to_string(path).map_err(|e| e.to_string())?)?.as_obj()?.clone();
    Ok(Ledger {
        charged: m.get("charged").ok_or("missing charged")?.as_num()?,
        refunded: m.get("refunded").ok_or("missing refunded")?.as_num()?,
        seen_keys: m.get("seen_keys").ok_or("missing seen_keys")?.as_str_set()?,
    })
}

fn save_ledger_atomic(path: &Path, l: &Ledger) -> Result<(), String> {
    let keys = l.seen_keys.iter().map(|k| format!("\"{}\"", json_escape(k))).collect::<Vec<_>>().join(",");
    let body = format!("{{\"charged\":{},\"refunded\":{},\"seen_keys\":[{}]}}\n", l.charged, l.refunded, keys);
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, body).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

// --- Append-only hash-chained audit log ---
pub(crate) const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub(crate) fn append_log(log_path: &Path, event: &str, detail: &str) -> Result<String, String> {
    let (seq, prev) = if log_path.exists() {
        let content = fs::read_to_string(log_path).map_err(|e| e.to_string())?;
        let lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
        if let Some(last) = lines.last() {
            let m = parse_json(last)?.as_obj()?.clone();
            (m.get("seq").ok_or("log missing seq")?.as_num()? + 1, m.get("hash").ok_or("log missing hash")?.as_str()?.to_owned())
        } else { (1, GENESIS.to_owned()) }
    } else { (1, GENESIS.to_owned()) };
    let hash = sha256_hex(format!("{prev}|{seq}|{event}|{detail}").as_bytes());
    let line = format!(
        "{{\"seq\":{},\"event\":\"{}\",\"detail\":\"{}\",\"prev_hash\":\"{}\",\"hash\":\"{}\"}}\n",
        seq, json_escape(event), json_escape(detail), prev, hash
    );
    let mut f = OpenOptions::new().create(true).append(true).open(log_path).map_err(|e| e.to_string())?;
    f.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
    Ok(hash)
}

fn verify_log(log_path: &Path) -> Result<u64, String> {
    let content = fs::read_to_string(log_path).map_err(|e| e.to_string())?;
    let mut expected_prev = GENESIS.to_owned();
    let mut expected_seq = 1u64;
    for line in content.lines().filter(|l| !l.trim().is_empty()) {
        let m = parse_json(line)?.as_obj()?.clone();
        let seq = m.get("seq").ok_or("missing seq")?.as_num()?;
        let event = m.get("event").ok_or("missing event")?.as_str()?;
        let detail = m.get("detail").ok_or("missing detail")?.as_str()?;
        let prev = m.get("prev_hash").ok_or("missing prev_hash")?.as_str()?;
        let hash = m.get("hash").ok_or("missing hash")?.as_str()?;
        if seq != expected_seq || prev != expected_prev { return Err(format!("chain break at seq {seq}")); }
        let recomputed = sha256_hex(format!("{prev}|{seq}|{event}|{detail}").as_bytes());
        if !const_time_eq(hash, &recomputed) { return Err(format!("hash mismatch at seq {seq}")); }
        expected_prev = hash.to_owned();
        expected_seq += 1;
    }
    Ok(expected_seq - 1)
}

// --- Optional Wasmtime Component check invoked directly by Rust ---
fn wasm_decide_refund(wasmtime_bin: &str, component: &Path, snapshot: &Ledger, key: &str, amount: u64) -> Result<i64, String> {
    let key_bit = (sha256_bytes(key.as_bytes())[0] & 63) as u64;
    let mut seen_mask = 0u64;
    for k in &snapshot.seen_keys { seen_mask |= 1u64 << ((sha256_bytes(k.as_bytes())[0] & 63) as u64); }
    let call = format!("decide-refund({}, {}, {}, {}, {})", snapshot.charged, snapshot.refunded, seen_mask, key_bit, amount);
    // Feature #5: enforce strict CPU fuel + 4 MiB linear memory caps on every guest execution.
    let out = Command::new(wasmtime_bin)
        .args(["run", "-W", "fuel=50000", "-W", "max-memory-size=4194304", "--invoke", &call])
        .arg(component)
        .output()
        .map_err(|e| format!("wasmtime exec failed: {e}"))?;
    if !out.status.success() {
        return Err(format!("wasmtime rejected component: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    String::from_utf8_lossy(&out.stdout).lines().last().unwrap_or("").trim().parse::<i64>().map_err(|e| format!("bad wasm result: {e}"))
}

// --- Gate 3 Domain 1: Idempotent refund settlement ---
pub(crate) fn enforce_refund(
    trusted_pk: &VerifyingKey,
    policy: &Policy,
    receipt: &Receipt,
    cedar_path: Option<&Path>,
    wasm: Option<(&str, &Path)>,
    verify_lean_proof: Option<&Path>,
    ledger_path: &Path,
    log_path: &Path,
    cap: &str,
    amount: u64,
    key: &str,
    hour: Option<u64>,
    recent_refunds: Option<u64>,
) -> Result<&'static str, String> {
    if let Err(e) = verify_receipt(trusted_pk, receipt) {
        append_log(log_path, "DENIED", &format!("invalid_sig key={key} reason={e}"))?;
        return Err(e);
    }
    if let Some(lp) = verify_lean_proof {
        let actual = sha256_hex(&fs::read(lp).map_err(|e| e.to_string())?);
        if receipt.lean_proof_sha256.as_deref() != Some(actual.as_str()) {
            append_log(log_path, "DENIED", &format!("lean_proof_mismatch key={key}"))?;
            return Err("lean proof digest mismatch or missing".into());
        }
    }
    if receipt.spec != policy.spec {
        append_log(log_path, "DENIED", &format!("spec_mismatch key={key}"))?;
        return Err("receipt spec does not match policy".into());
    }
    if policy.forbidden_caps.contains(cap) || !receipt.caps.contains(cap) || !policy.allowed_caps.contains(cap) {
        append_log(log_path, "DENIED", &format!("undeclared_cap={cap} key={key}"))?;
        return Err(format!("undeclared or forbidden capability: {cap}"));
    }
    if let Err(e) = eval_cedar(cedar_path, cap, &receipt.verdict, amount, receipt.max_amount.min(policy.max_amount), key, true, hour, recent_refunds) {
        append_log(log_path, "DENIED", &format!("{e} key={key}"))?;
        return Err(e);
    }
    if amount > receipt.max_amount || amount > policy.max_amount {
        append_log(log_path, "DENIED", &format!("over_cap={amount} key={key}"))?;
        return Err(format!("amount {amount} exceeds policy/receipt cap"));
    }

    let snapshot = load_ledger(ledger_path, policy.initial_charged)?;
    if let Some((wt, comp)) = wasm {
        match wasm_decide_refund(wt, comp, &snapshot, key, amount)? {
            1 => { append_log(log_path, "NOOP_IDEMPOTENT", &format!("wasm_dup_key={key}"))?; return Ok("NOOP_IDEMPOTENT"); }
            2 => { append_log(log_path, "ROLLED_BACK", &format!("wasm_over_refund amount={amount} key={key}"))?; return Err("wasm component rejected over-refund".into()); }
            0 => {}
            other => return Err(format!("unexpected wasm decision code {other}")),
        }
    }
    if snapshot.seen_keys.contains(key) {
        append_log(log_path, "NOOP_IDEMPOTENT", &format!("dup_key={key}"))?;
        return Ok("NOOP_IDEMPOTENT");
    }
    if snapshot.refunded.checked_add(amount).map_or(true, |sum| sum > snapshot.charged) {
        append_log(log_path, "ROLLED_BACK", &format!("over_refund amount={amount} refunded={} charged={}", snapshot.refunded, snapshot.charged))?;
        return Err("invariant violation: refunded would exceed charged (rolled back)".into());
    }

    let mut next = snapshot;
    next.refunded += amount;
    next.seen_keys.insert(key.to_owned());
    save_ledger_atomic(ledger_path, &next)?;
    append_log(log_path, "COMMITTED", &format!("refund={amount} key={key} total_refunded={}", next.refunded))?;
    Ok("COMMITTED")
}

// --- Gate 3 Domains 2 & 3: MCP firewall & safe file-cleanup ---
pub(crate) fn is_inside_sandbox(root: &str, target: &str) -> bool {
    let norm_root = root.replace('\\', "/").trim_end_matches('/').to_owned();
    let norm_target = target.replace('\\', "/");
    if norm_target.contains("..") { return false; }
    norm_target == norm_root || norm_target.starts_with(&format!("{norm_root}/"))
}

pub(crate) fn enforce_action(
    trusted_pk: &VerifyingKey,
    policy: &Policy,
    receipt: &Receipt,
    cedar_path: Option<&Path>,
    log_path: &Path,
    cap: &str,
    target: &str,
    confirmed: bool,
) -> Result<&'static str, String> {
    if let Err(e) = verify_receipt(trusted_pk, receipt) {
        append_log(log_path, "DENIED", &format!("invalid_sig target={target} reason={e}"))?;
        return Err(e);
    }
    if receipt.spec != policy.spec {
        append_log(log_path, "DENIED", &format!("spec_mismatch target={target}"))?;
        return Err("receipt spec does not match policy".into());
    }
    if policy.forbidden_caps.contains(cap) || !receipt.caps.contains(cap) || !policy.allowed_caps.contains(cap) {
        append_log(log_path, "DENIED", &format!("blocked_cap={cap} target={target}"))?;
        return Err(format!("blocked or undeclared capability: {cap}"));
    }
    if let Err(e) = eval_cedar(cedar_path, cap, &receipt.verdict, 0, 0, "n/a", confirmed, None, None) {
        append_log(log_path, "DENIED", &format!("{e} target={target}"))?;
        return Err(e);
    }
    if let Some(root) = &policy.sandbox_root {
        if !is_inside_sandbox(root, target) {
            append_log(log_path, "DENIED", &format!("outside_sandbox target={target} root={root}"))?;
            return Err(format!("path escapes sandbox root: {target}"));
        }
    }
    append_log(log_path, "ALLOWED", &format!("spec={} cap={cap} target={target} confirmed={confirmed}", policy.spec))?;
    Ok("ALLOWED")
}

pub(crate) fn flag<'a>(args: &'a [String], name: &str) -> Result<&'a str, String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].as_str()).ok_or_else(|| format!("missing flag {name}"))
}
pub(crate) fn opt_flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].as_str())
}
fn has_flag(args: &[String], name: &str) -> bool { args.iter().any(|a| a == name) }

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let res = match args.get(1).map(String::as_str) {
        Some("keygen") => (|| -> Result<String, String> {
            let out_dir = Path::new(flag(&args, "--out-dir")?);
            fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
            let mut seed = [0u8; 32];
            getrandom::getrandom(&mut seed).map_err(|e| format!("OS CSPRNG error: {e}"))?;
            let sk = SigningKey::from_bytes(&seed);
            let pk_hex = to_hex(&sk.verifying_key().to_bytes());
            fs::write(out_dir.join("verifier.sk"), format!("{}\n", to_hex(&sk.to_bytes()))).map_err(|e| e.to_string())?;
            fs::write(out_dir.join("verifier.pk"), format!("{pk_hex}\n")).map_err(|e| e.to_string())?;
            Ok(format!("KEYGEN_OK pubkey={pk_hex}"))
        })(),
        Some("sign") => (|| -> Result<String, String> {
            let sk = load_signing_key(Path::new(flag(&args, "--privkey")?))?;
            let policy = load_policy(Path::new(flag(&args, "--policy")?))?;
            let states: u64 = flag(&args, "--states")?.parse().map_err(|e: std::num::ParseIntError| e.to_string())?;
            let max_amount: u64 = opt_flag(&args, "--max-amount").map(|s| s.parse::<u64>()).transpose().map_err(|e| e.to_string())?.unwrap_or(policy.max_amount);
            let caps: BTreeSet<String> = flag(&args, "--caps")?.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect();
            let verdict = opt_flag(&args, "--verdict").unwrap_or("PROVED");
            let lean_hash = opt_flag(&args, "--lean-proof").map(|p| fs::read(p).map(|b| sha256_hex(&b)).map_err(|e| e.to_string())).transpose()?;
            let r = sign_receipt_with_proof(&sk, &policy.spec, verdict, states, max_amount, &caps, lean_hash);
            write_receipt(Path::new(flag(&args, "--out")?), &r)?;
            Ok(format!("SIGNED_OK pubkey={} sig={}...", &r.pubkey[..16], &r.signature[..16]))
        })(),
        Some("execute") => (|| -> Result<String, String> {
            let pk = load_verifying_key(Path::new(flag(&args, "--pubkey")?))?;
            let policy = load_policy(Path::new(flag(&args, "--policy")?))?;
            let receipt = load_receipt(Path::new(flag(&args, "--receipt")?))?;
            let cedar = opt_flag(&args, "--cedar").map(Path::new);
            let lean = opt_flag(&args, "--verify-lean-proof").map(Path::new);
            let hour = opt_flag(&args, "--hour").map(|s| s.parse::<u64>()).transpose().map_err(|e| e.to_string())?;
            let vel = opt_flag(&args, "--velocity").map(|s| s.parse::<u64>()).transpose().map_err(|e| e.to_string())?;
            let wasm = match (opt_flag(&args, "--wasmtime"), opt_flag(&args, "--wasm")) {
                (Some(wt), Some(comp)) => Some((wt, Path::new(comp))),
                _ => None,
            };
            let cap = flag(&args, "--cap")?;
            let amount: u64 = flag(&args, "--amount")?.parse().map_err(|e: std::num::ParseIntError| e.to_string())?;
            let key = flag(&args, "--key")?;
            let status = enforce_refund(&pk, &policy, &receipt, cedar, wasm, lean, Path::new(flag(&args, "--state")?), Path::new(flag(&args, "--log")?), cap, amount, key, hour, vel)?;
            Ok(status.into())
        })(),
        Some("guard") => (|| -> Result<String, String> {
            let pk = load_verifying_key(Path::new(flag(&args, "--pubkey")?))?;
            let policy = load_policy(Path::new(flag(&args, "--policy")?))?;
            let receipt = load_receipt(Path::new(flag(&args, "--receipt")?))?;
            let cedar = opt_flag(&args, "--cedar").map(Path::new);
            let split = args.iter().position(|a| a == "--").map(|i| &args[i + 1..]).unwrap_or(&[]);
            extras::run_guard(&pk, &policy, &receipt, cedar, Path::new(flag(&args, "--log")?), flag(&args, "--cap")?, flag(&args, "--target")?, has_flag(&args, "--confirmed"), has_flag(&args, "--confirm-prompt"), split)
        })(),
        Some("serve") => (|| -> Result<String, String> {
            let port: u16 = opt_flag(&args, "--port").map(|s| s.parse::<u16>()).transpose().map_err(|e| e.to_string())?.unwrap_or(7777);
            server::run_serve(Path::new(flag(&args, "--log")?), port, has_flag(&args, "--smoke"))
        })(),
        Some("policy-diff") => (|| -> Result<String, String> {
            extras::run_policy_diff(Path::new(flag(&args, "--old")?), Path::new(flag(&args, "--new")?), Path::new(flag(&args, "--log")?))
        })(),
        Some("export-bsr") => (|| -> Result<String, String> {
            extras::run_export_bsr(Path::new(flag(&args, "--receipt")?), Path::new(flag(&args, "--out")?))
        })(),
        Some("proposal-host") => extras::run_proposal_host(&args),
        Some("snapshot-audit") => (|| -> Result<String, String> {
            let at = opt_flag(&args, "--at").map(|s| s.parse::<u64>()).transpose().map_err(|e| e.to_string())?;
            let svg = opt_flag(&args, "--svg").map(Path::new);
            extras::run_snapshot_audit(Path::new(flag(&args, "--log")?), at, svg, has_flag(&args, "--assert-intact"))
        })(),
        Some("check-action") => (|| -> Result<String, String> {
            let pk = load_verifying_key(Path::new(flag(&args, "--pubkey")?))?;
            let policy = load_policy(Path::new(flag(&args, "--policy")?))?;
            let receipt = load_receipt(Path::new(flag(&args, "--receipt")?))?;
            let cedar = opt_flag(&args, "--cedar").map(Path::new);
            let status = enforce_action(&pk, &policy, &receipt, cedar, Path::new(flag(&args, "--log")?), flag(&args, "--cap")?, flag(&args, "--target")?, has_flag(&args, "--confirmed"))?;
            Ok(status.into())
        })(),
        Some("gen-traces") => (|| -> Result<String, String> {
            let count: usize = opt_flag(&args, "--count").map(|s| s.parse::<usize>()).transpose().map_err(|e| e.to_string())?.unwrap_or(50_000);
            let seed: u64 = opt_flag(&args, "--seed").map(|s| s.parse::<u64>()).transpose().map_err(|e| e.to_string())?.unwrap_or(42);
            traces::generate_bst1(Path::new(flag(&args, "--out")?), count, seed)
        })(),
        Some("tjep-bench") => (|| -> Result<String, String> {
            let m = tjep::TjepModel::load(Path::new(flag(&args, "--model")?))?;
            let us = m.benchmark_us(200);
            let max_us = opt_flag(&args, "--max-us").map(|s| s.parse::<f64>()).transpose().map_err(|e| e.to_string())?;
            let mut extra = String::new();
            if let Some(pp) = opt_flag(&args, "--parity") {
                let raw = fs::read_to_string(pp).map_err(|e| e.to_string())?;
                // Simple bracket scan so we don't widen main::Json for f32 arrays.
                let s_idx = raw.find("\"steps\":").ok_or("missing steps")? + 8;
                let p_idx = raw.find("\"probs_h1\":").ok_or("missing probs_h1")? + 11;
                let s_part = &raw[s_idx..p_idx];
                let nums: Vec<u8> = s_part.split(|c: char| !c.is_ascii_digit()).filter(|t| !t.is_empty()).filter_map(|t| t.parse::<u8>().ok()).collect();
                let mut steps = Vec::new();
                for ch in nums.chunks_exact(8) { steps.push([ch[0], ch[1], ch[2], ch[3], ch[4], ch[5], ch[6], ch[7]]); }
                let py_probs: Vec<f32> = raw[p_idx..].trim_matches(|c: char| !c.is_ascii_digit() && c != '.' && c != ',').split(',').filter(|t| !t.is_empty()).filter_map(|t| t.trim().parse::<f32>().ok()).collect();
                let rs_probs = m.eval_h1(&steps);
                let max_err = py_probs.iter().zip(rs_probs.iter()).map(|(a, b)| (a - b).abs()).fold(0.0f32, f32::max);
                if max_err > 1e-4 { return Err(format!("PARITY_FAIL max_abs_err={max_err:.7}")); }
                extra = format!(" max_abs_err={max_err:.7}");
            }
            if let Some(budget) = max_us {
                if us > budget {
                    return Err(format!("BENCH_FAIL avg_us={us:.1} exceeds --max-us {budget:.1}"));
                }
                extra.push_str(&format!(" budget_us={budget:.1}"));
            }
            Ok(format!("TJEP_BENCH_OK params={} d={} z={} avg_us={us:.1}{extra}", m.params, m.d_model, m.z_dim))
        })(),
        Some("jepa-fuzz") => (|| -> Result<String, String> {
            let model = opt_flag(&args, "--model").map(Path::new);
            let steps: usize = opt_flag(&args, "--steps").map(|s| s.parse::<usize>()).transpose().map_err(|e| e.to_string())?.unwrap_or(1000);
            let seed: u64 = opt_flag(&args, "--seed").map(|s| s.parse::<u64>()).transpose().map_err(|e| e.to_string())?.unwrap_or(42);
            traces::run_fuzz_bench(model, steps, seed)
        })(),
        Some("check-origin") => (|| -> Result<String, String> {
            let url = flag(&args, "--url")?;
            let host = flag(&args, "--allow-host")?;
            if extras::is_allowed_origin(url, host) {
                Ok(format!("ORIGIN_OK url={url} host={host}"))
            } else {
                Err(format!("ORIGIN_BLOCKED url={url} allow_host={host}"))
            }
        })(),
        Some("webhook-verify") => (|| -> Result<String, String> {
            let env_name = flag(&args, "--secret-env")?;
            let secret = env::var(env_name).map_err(|_| format!("env var {env_name} not set"))?;
            let state = opt_flag(&args, "--state").map(Path::new);
            extras::run_webhook_verify(secret.as_bytes(), flag(&args, "--payload")?, flag(&args, "--sig")?, flag(&args, "--key")?, state, Path::new(flag(&args, "--log")?))
        })(),
        Some("gateway-selftest") => (|| -> Result<String, String> {
            let streams: usize = opt_flag(&args, "--streams").map(|s| s.parse::<usize>()).transpose().map_err(|e| e.to_string())?.unwrap_or(64);
            extras::run_gateway_selftest(streams)
        })(),
        Some("jepa-eval") => (|| -> Result<String, String> {
            let mut m = jepa::JepaWorldModel::trained_default();
            if let Some(lp) = opt_flag(&args, "--log") { m.ingest_audit_log(Path::new(lp)); }
            Ok(format!("JEPA_OK {}", m.metrics_json()))
        })(),
        Some("jepa-plan") => (|| -> Result<String, String> {
            let m = jepa::JepaWorldModel::trained_default();
            let probes = m.plan_attacks(60, 100, true, 0);
            Ok(jepa::JepaWorldModel::probes_json(&probes))
        })(),
        Some("play") => play::run_play(&args),
        Some("verify-log") => (|| -> Result<String, String> {
            let n = verify_log(Path::new(flag(&args, "--log")?))?;
            Ok(format!("LOG_OK entries={n}"))
        })(),
        Some("replay") => (|| -> Result<String, String> {
            let log_path = Path::new(flag(&args, "--log")?);
            verify_log(log_path)?;
            fs::read_to_string(log_path).map_err(|e| e.to_string())
        })(),
        _ => Err("usage: bloodseal-enforcer <play|jepa-eval|jepa-plan|keygen|sign|execute|check-action|verify-log|replay> ...".into()),
    };
    match res {
        Ok(msg) => { println!("{msg}"); ExitCode::SUCCESS }
        Err(err) => { eprintln!("ERROR: {err}"); ExitCode::FAILURE }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_dir(name: &str) -> std::path::PathBuf {
        let p = env::temp_dir().join(format!("bloodseal_v05_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn keypair(seed_byte: u8) -> (SigningKey, VerifyingKey) {
        let sk = SigningKey::from_bytes(&[seed_byte; 32]);
        let pk = sk.verifying_key();
        (sk, pk)
    }

    #[test]
    fn sha256_utf8_json_and_sandbox_prefix_guards() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let parsed = parse_json("{\"note\":\"refund ₹60 — ok\\/done\"}").unwrap();
        assert_eq!(parsed.as_obj().unwrap().get("note").unwrap().as_str().unwrap(), "refund ₹60 — ok/done");
        assert!(!is_inside_sandbox("/workspace/safe", "/workspace/safevil/secret"));
        assert!(is_inside_sandbox("/workspace/safe", "/workspace/safe/docs/a.md"));
        assert!(!is_inside_sandbox("/workspace/safe", "/workspace/safe/../etc/passwd"));
    }

    #[test]
    fn ed25519_refund_cedar_and_tamper_checks() {
        let dir = test_dir("refund");
        let ledger = dir.join("ledger.json");
        let log = dir.join("audit.jsonl");
        let cedar = dir.join("refund.cedar");
        fs::write(&cedar, r#"
            permit (principal, action == Action::"payment.refund", resource) when { context.verdict == "PROVED" && context.amount <= resource.max_amount && context.idempotency_key != "" };
            forbid (principal, action in [Action::"fs.delete", Action::"shell.exec"], resource);
        "#).unwrap();

        let (sk, pk) = keypair(7);
        let (_, wrong_pk) = keypair(9);
        let caps: BTreeSet<String> = ["ledger.read", "payment.refund"].into_iter().map(str::to_owned).collect();
        let policy = Policy { spec: "refund-settlement-v1".into(), initial_charged: 100, max_amount: 100, allowed_caps: caps.clone(), forbidden_caps: BTreeSet::new(), sandbox_root: None };
        let receipt = sign_receipt(&sk, &policy.spec, "PROVED", 9, 100, &caps);

        assert!(enforce_refund(&wrong_pk, &policy, &receipt, Some(&cedar), None, None, &ledger, &log, "payment.refund", 10, "k0", None, None).is_err());
        assert_eq!(enforce_refund(&pk, &policy, &receipt, Some(&cedar), None, None, &ledger, &log, "payment.refund", 60, "k1", None, None).unwrap(), "COMMITTED");
        assert_eq!(enforce_refund(&pk, &policy, &receipt, Some(&cedar), None, None, &ledger, &log, "payment.refund", 60, "k1", None, None).unwrap(), "NOOP_IDEMPOTENT");
        assert!(enforce_refund(&pk, &policy, &receipt, Some(&cedar), None, None, &ledger, &log, "fs.delete", 1, "k2", None, None).is_err());
        assert!(enforce_refund(&pk, &policy, &receipt, Some(&cedar), None, None, &ledger, &log, "payment.refund", 60, "k3", None, None).is_err());
        assert_eq!(load_ledger(&ledger, 100).unwrap().refunded, 60);
        assert_eq!(verify_log(&log).unwrap(), 5);

        let tampered = fs::read_to_string(&log).unwrap().replace("refund=60", "refund=99");
        fs::write(&log, tampered).unwrap();
        assert!(verify_log(&log).is_err());
        assert!(enforce_refund(&pk, &policy, &receipt, Some(&cedar), None, None, &ledger, &log, "payment.refund", 10, "k4", Some(23), None).is_ok()); // no window rule in inline test cedar
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lean_proof_digest_and_cedar_window_velocity_enforced() {
        let dir = test_dir("lean_vel");
        let ledger = dir.join("ledger.json");
        let log = dir.join("audit.jsonl");
        let lean = dir.join("spec.lean");
        let cedar = dir.join("win.cedar");
        fs::write(&lean, "theorem ok : 1 = 1 := rfl\n").unwrap();
        fs::write(&cedar, r#"permit (principal, action == Action::"payment.refund", resource) when { context.verdict == "PROVED" && context.hour >= 9 && context.hour < 21 && context.recent_refunds < 3 };"#).unwrap();
        let (sk, pk) = keypair(11);
        let caps: BTreeSet<String> = ["payment.refund"].into_iter().map(str::to_owned).collect();
        let policy = Policy { spec: "refund-settlement-v1".into(), initial_charged: 100, max_amount: 100, allowed_caps: caps.clone(), forbidden_caps: BTreeSet::new(), sandbox_root: None };
        let digest = sha256_hex(&fs::read(&lean).unwrap());
        let receipt = sign_receipt_with_proof(&sk, &policy.spec, "PROVED", 9, 100, &caps, Some(digest));

        assert!(enforce_refund(&pk, &policy, &receipt, Some(&cedar), None, Some(&lean), &ledger, &log, "payment.refund", 10, "a", Some(22), Some(0)).is_err()); // after hours
        assert!(enforce_refund(&pk, &policy, &receipt, Some(&cedar), None, Some(&lean), &ledger, &log, "payment.refund", 10, "b", Some(12), Some(3)).is_err()); // velocity hit
        assert_eq!(enforce_refund(&pk, &policy, &receipt, Some(&cedar), None, Some(&lean), &ledger, &log, "payment.refund", 10, "c", Some(12), Some(1)).unwrap(), "COMMITTED");
        fs::write(&lean, "theorem tampered : 1 = 2 := by sorry\n").unwrap();
        assert!(enforce_refund(&pk, &policy, &receipt, Some(&cedar), None, Some(&lean), &ledger, &log, "payment.refund", 10, "d", Some(12), Some(1)).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_firewall_and_file_cleanup_boundaries() {
        let dir = test_dir("domains");
        let log = dir.join("audit.jsonl");
        let cedar = dir.join("cleanup.cedar");
        fs::write(&cedar, r#"
            permit (principal, action == Action::"fs.trash", resource) when { context.verdict == "PROVED" && context.confirmed == true };
            forbid (principal, action in [Action::"shell.exec", Action::"net.exfil"], resource);
        "#).unwrap();

        let (sk, pk) = keypair(3);
        let caps: BTreeSet<String> = ["fs.trash"].into_iter().map(str::to_owned).collect();
        let policy = Policy {
            spec: "file-cleanup-v1".into(), initial_charged: 0, max_amount: 0,
            allowed_caps: caps.clone(), forbidden_caps: ["shell.exec"].into_iter().map(str::to_owned).collect(),
            sandbox_root: Some("/sandbox/tmp".into()),
        };
        let receipt = sign_receipt(&sk, &policy.spec, "PROVED", 4, 0, &caps);

        assert!(enforce_action(&pk, &policy, &receipt, Some(&cedar), &log, "fs.trash", "/sandbox/tmp/a.log", false).is_err());
        assert!(enforce_action(&pk, &policy, &receipt, Some(&cedar), &log, "fs.trash", "/sandbox/tmp/../etc/passwd", true).is_err());
        assert!(enforce_action(&pk, &policy, &receipt, Some(&cedar), &log, "shell.exec", "/sandbox/tmp/a.log", true).is_err());
        assert_eq!(enforce_action(&pk, &policy, &receipt, Some(&cedar), &log, "fs.trash", "/sandbox/tmp/a.log", true).unwrap(), "ALLOWED");
        assert_eq!(verify_log(&log).unwrap(), 4);
        let _ = fs::remove_dir_all(&dir);
    }
}
