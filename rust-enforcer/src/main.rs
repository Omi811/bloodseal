//! Gate 3 (Rust): Proof-carrying capability enforcer with HMAC-SHA256 signed
//! receipts, atomic rollback, and a SHA-256 hash-chained audit log (`audit.jsonl`).
//!
//! Zero external crates. Subcommands:
//!   execute     --policy P --receipt R --state S --log L --action refund --amount N --key K --cap C
//!   verify-log  --log L
//!   replay      --log L
//! Env:
//!   BLOODSEAL_HMAC_KEY   Required shared secret for `execute` receipt verification.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

// --- Minimal FIPS 180-4 SHA-256 + RFC 2104 HMAC-SHA256 (zero external deps) ---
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

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (msg.len() as u64) * 8;
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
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
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(data: &[u8]) -> String {
    to_hex(&sha256_bytes(data))
}

fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&sha256_bytes(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    for b in block { inner.push(b ^ 0x36); }
    inner.extend_from_slice(data);
    let inner_hash = sha256_bytes(&inner);

    let mut outer = [0u8; 96];
    for i in 0..64 { outer[i] = block[i] ^ 0x5c; }
    outer[64..].copy_from_slice(&inner_hash);
    to_hex(&sha256_bytes(&outer))
}

fn const_time_eq(a: &str, b: &str) -> bool {
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    if ab.len() != bb.len() { return false; }
    ab.iter().zip(bb).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// --- Tiny JSON parser (strings, u64, string arrays, objects) ---
#[derive(Debug, Clone)]
enum Json {
    Str(String),
    Num(u64),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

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
        let mut out = String::new();
        while self.i < self.s.len() {
            let b = self.s[self.i]; self.i += 1;
            if b == b'"' { return Ok(out); }
            if b == b'\\' {
                let esc = *self.s.get(self.i).ok_or("unterminated escape")?; self.i += 1;
                out.push(match esc { b'"' => '"', b'\\' => '\\', b'n' => '\n', b'r' => '\r', b't' => '\t', _ => return Err("unsupported escape".into()) });
            } else {
                out.push(b as char);
            }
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

fn parse_json(text: &str) -> Result<Json, String> {
    let mut p = Parser { s: text.as_bytes(), i: 0 };
    let v = p.parse_val()?; p.ws();
    if p.i != p.s.len() { return Err("trailing characters".into()); }
    Ok(v)
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\r', "\\r").replace('\t', "\\t")
}

// --- Domain types ---
#[derive(Debug)]
struct Policy { spec: String, initial_charged: u64, max_amount: u64, allowed_caps: BTreeSet<String> }

#[derive(Debug)]
struct Receipt { spec: String, verdict: String, states_checked: u64, max_amount: u64, caps: BTreeSet<String>, digest: String }

#[derive(Debug, Clone)]
struct Ledger { charged: u64, refunded: u64, seen_keys: BTreeSet<String> }

fn receipt_hmac(hmac_key: &str, spec: &str, verdict: &str, states: u64, max_amount: u64, caps: &BTreeSet<String>) -> String {
    let csv = caps.iter().cloned().collect::<Vec<_>>().join(",");
    hmac_sha256_hex(hmac_key.as_bytes(), format!("{spec}|{verdict}|{states}|{max_amount}|{csv}").as_bytes())
}

fn load_policy(path: &Path) -> Result<Policy, String> {
    let m = parse_json(&fs::read_to_string(path).map_err(|e| e.to_string())?)?.as_obj()?.clone();
    Ok(Policy {
        spec: m.get("spec").ok_or("missing spec")?.as_str()?.into(),
        initial_charged: m.get("initial_charged").ok_or("missing initial_charged")?.as_num()?,
        max_amount: m.get("max_amount").ok_or("missing max_amount")?.as_num()?,
        allowed_caps: m.get("allowed_caps").ok_or("missing allowed_caps")?.as_str_set()?,
    })
}

fn load_receipt(path: &Path) -> Result<Receipt, String> {
    let m = parse_json(&fs::read_to_string(path).map_err(|e| e.to_string())?)?.as_obj()?.clone();
    Ok(Receipt {
        spec: m.get("spec").ok_or("missing spec")?.as_str()?.into(),
        verdict: m.get("verdict").ok_or("missing verdict")?.as_str()?.into(),
        states_checked: m.get("states_checked").ok_or("missing states_checked")?.as_num()?,
        max_amount: m.get("max_amount").ok_or("missing max_amount")?.as_num()?,
        caps: m.get("caps").ok_or("missing caps")?.as_str_set()?,
        digest: m.get("digest").ok_or("missing digest")?.as_str()?.into(),
    })
}

fn load_ledger(path: &Path, initial_charged: u64) -> Result<Ledger, String> {
    if !path.exists() {
        return Ok(Ledger { charged: initial_charged, refunded: 0, seen_keys: BTreeSet::new() });
    }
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
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn append_log(log_path: &Path, event: &str, detail: &str) -> Result<String, String> {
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
        if seq != expected_seq || prev != expected_prev {
            return Err(format!("chain break at seq {seq}"));
        }
        let recomputed = sha256_hex(format!("{prev}|{seq}|{event}|{detail}").as_bytes());
        if !const_time_eq(hash, &recomputed) {
            return Err(format!("hash mismatch at seq {seq}"));
        }
        expected_prev = hash.to_owned();
        expected_seq += 1;
    }
    Ok(expected_seq - 1)
}

// --- Core Gate 3 enforcement ---
fn enforce_refund(
    hmac_key: &str,
    policy: &Policy,
    receipt: &Receipt,
    ledger_path: &Path,
    log_path: &Path,
    cap: &str,
    amount: u64,
    key: &str,
) -> Result<&'static str, String> {
    if hmac_key.is_empty() {
        return Err("BLOODSEAL_HMAC_KEY must be non-empty".into());
    }
    // shortcut: v0.2 uses shared-secret HMAC-SHA256; upgrade to Ed25519 asymmetric signing for multi-party trust.
    let expected = receipt_hmac(hmac_key, &receipt.spec, &receipt.verdict, receipt.states_checked, receipt.max_amount, &receipt.caps);
    if receipt.verdict != "PROVED" || !const_time_eq(&receipt.digest, &expected) || receipt.spec != policy.spec {
        append_log(log_path, "DENIED", &format!("invalid_receipt key={key}"))?;
        return Err("receipt signature invalid, drifted, or not PROVED".into());
    }
    if !receipt.caps.contains(cap) || !policy.allowed_caps.contains(cap) {
        append_log(log_path, "DENIED", &format!("undeclared_cap={cap} key={key}"))?;
        return Err(format!("undeclared or disallowed capability: {cap}"));
    }
    if amount > receipt.max_amount || amount > policy.max_amount {
        append_log(log_path, "DENIED", &format!("over_cap={amount} key={key}"))?;
        return Err(format!("amount {amount} exceeds policy/receipt cap"));
    }

    let snapshot = load_ledger(ledger_path, policy.initial_charged)?;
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

fn flag<'a>(args: &'a [String], name: &str) -> Result<&'a str, String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].as_str()).ok_or_else(|| format!("missing flag {name}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let res = match args.get(1).map(String::as_str) {
        Some("execute") => (|| -> Result<String, String> {
            let hmac_key = env::var("BLOODSEAL_HMAC_KEY").map_err(|_| "missing env BLOODSEAL_HMAC_KEY".to_owned())?;
            let policy = load_policy(Path::new(flag(&args, "--policy")?))?;
            let receipt = load_receipt(Path::new(flag(&args, "--receipt")?))?;
            let cap = flag(&args, "--cap")?;
            let amount: u64 = flag(&args, "--amount")?.parse().map_err(|e: std::num::ParseIntError| e.to_string())?;
            let key = flag(&args, "--key")?;
            let status = enforce_refund(&hmac_key, &policy, &receipt, Path::new(flag(&args, "--state")?), Path::new(flag(&args, "--log")?), cap, amount, key)?;
            Ok(status.into())
        })(),
        Some("verify-log") => (|| -> Result<String, String> {
            let n = verify_log(Path::new(flag(&args, "--log")?))?;
            Ok(format!("LOG_OK entries={n}"))
        })(),
        Some("replay") => (|| -> Result<String, String> {
            let log_path = Path::new(flag(&args, "--log")?);
            verify_log(log_path)?;
            let text = fs::read_to_string(log_path).map_err(|e| e.to_string())?;
            Ok(text)
        })(),
        _ => Err("usage: bloodseal-enforcer <execute|verify-log|replay> ...".into()),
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
        let p = env::temp_dir().join(format!("bloodseal_test_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn sha256_and_hmac_match_standard_vectors() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    #[test]
    fn enforces_hmac_receipt_caps_idempotency_and_log_integrity() {
        let dir = test_dir("gate");
        let ledger = dir.join("ledger.json");
        let log = dir.join("audit.jsonl");
        let secret = "test-secret-key";
        let caps: BTreeSet<String> = ["ledger.read", "payment.refund"].into_iter().map(str::to_owned).collect();
        let policy = Policy { spec: "refund-settlement-v1".into(), initial_charged: 100, max_amount: 100, allowed_caps: caps.clone() };
        let digest = receipt_hmac(secret, &policy.spec, "PROVED", 9, 100, &caps);
        let receipt = Receipt { spec: policy.spec.clone(), verdict: "PROVED".into(), states_checked: 9, max_amount: 100, caps, digest };

        assert!(enforce_refund("wrong-key", &policy, &receipt, &ledger, &log, "payment.refund", 10, "k0").is_err());
        assert_eq!(enforce_refund(secret, &policy, &receipt, &ledger, &log, "payment.refund", 60, "k1").unwrap(), "COMMITTED");
        assert_eq!(enforce_refund(secret, &policy, &receipt, &ledger, &log, "payment.refund", 60, "k1").unwrap(), "NOOP_IDEMPOTENT");
        assert!(enforce_refund(secret, &policy, &receipt, &ledger, &log, "fs.delete", 1, "k2").is_err());
        assert!(enforce_refund(secret, &policy, &receipt, &ledger, &log, "payment.refund", 60, "k3").is_err());
        assert_eq!(load_ledger(&ledger, 100).unwrap().refunded, 60);
        assert_eq!(verify_log(&log).unwrap(), 5);

        let tampered = fs::read_to_string(&log).unwrap().replace("refund=60", "refund=99");
        fs::write(&log, tampered).unwrap();
        assert!(verify_log(&log).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
