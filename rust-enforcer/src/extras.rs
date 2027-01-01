//! BloodSeal v0.6 extras (zero external crates):
//!   - Feature #3 : `guard` daily CLI command wrapper with [y/N] confirmation gate
//!   - Feature #4 : `serve` embedded live HTTP cockpit + /api/events stream
//!   - Feature #6 : `proposal-host` stateful WIT `world proposal` call dispatcher
//!   - Feature #11: `policy-diff` old vs new Cedar impact diff across audit.jsonl
//!   - Feature #14: `export-bsr` real Protobuf binary CapabilityReceipt encoder

use ed25519_dalek::VerifyingKey;
use std::io::{self, Write};
use std::path::Path;
use std::process::Command;

use crate::{append_log, const_time_eq, eval_cedar, enforce_refund, load_cedar_rules, load_ledger, load_policy, load_receipt, load_verifying_key, parse_json, save_ledger_atomic, sha256_bytes, sha256_hex, to_hex, verify_receipt, Policy, Receipt, GENESIS};

// --- Feature #3: `guard` CLI wrapper ---
pub(crate) fn run_guard(
    pk: &VerifyingKey,
    policy: &Policy,
    receipt: &Receipt,
    cedar: Option<&Path>,
    log: &Path,
    cap: &str,
    target: &str,
    confirmed: bool,
    prompt_user: bool,
    cmd: &[String],
) -> Result<String, String> {
    if cmd.is_empty() { return Err("guard requires `-- <command> [args...]`".into()); }
    verify_receipt(pk, receipt).map_err(|e| { let _ = append_log(log, "DENIED", &format!("guard_invalid_sig cmd={}", cmd[0])); e })?;
    if policy.forbidden_caps.contains(cap) || !receipt.caps.contains(cap) || !policy.allowed_caps.contains(cap) {
        append_log(log, "DENIED", &format!("guard_blocked_cap={cap} target={target}"))?;
        return Err(format!("guard denied capability: {cap}"));
    }
    let mut is_confirmed = confirmed;
    if !is_confirmed && prompt_user {
        print!("BloodSeal guard: allow `{cap}` on `{target}` running `{}`? [y/N] ", cmd.join(" "));
        let _ = io::stdout().flush();
        let mut ans = String::new();
        io::stdin().read_line(&mut ans).map_err(|e| e.to_string())?;
        is_confirmed = matches!(ans.trim().to_lowercase().as_str(), "y" | "yes");
    }
    eval_cedar(cedar, cap, &receipt.verdict, 0, 0, "guard", is_confirmed, None, None).map_err(|e| {
        let _ = append_log(log, "DENIED", &format!("guard_{e} target={target}"));
        e
    })?;
    if let Some(root) = &policy.sandbox_root {
        if !crate::is_inside_sandbox(root, target) {
            append_log(log, "DENIED", &format!("guard_outside_sandbox target={target}"))?;
            return Err(format!("guard blocked path escape: {target}"));
        }
    }
    let status = Command::new(&cmd[0]).args(&cmd[1..]).status().map_err(|e| format!("guard exec failed: {e}"))?;
    append_log(log, "ALLOWED", &format!("guard_exec cap={cap} target={target} rc={}", status.code().unwrap_or(-1)))?;
    Ok(format!("GUARD_OK rc={}", status.code().unwrap_or(-1)))
}

// --- Feature #11: `policy-diff` old vs new Cedar impact preview ---
pub(crate) fn run_policy_diff(old_cedar: &Path, new_cedar: &Path, log: &Path) -> Result<String, String> {
    let (old_p, old_f, old_c, old_k, _, _) = load_cedar_rules(old_cedar)?;
    let (new_p, new_f, new_c, new_k, _, _) = load_cedar_rules(new_cedar)?;
    let judge = |cap: &str, p: &std::collections::BTreeSet<String>, f: &std::collections::BTreeSet<String>, req_c: bool, req_k: bool| -> &'static str {
        if f.contains(cap) { "DENY" }
        else if !p.is_empty() && !p.contains(cap) { "DENY" }
        else if req_c || req_k { "ALLOW(cond)" }
        else { "ALLOW" }
    };
    let text = std::fs::read_to_string(log).map_err(|e| e.to_string())?;
    let mut diffs = Vec::new();
    let mut scanned = 0u64;
    for ln in text.lines().filter(|l| !l.trim().is_empty()) {
        let m = parse_json(ln)?.as_obj()?.clone();
        let detail = m.get("detail").and_then(|v| v.as_str().ok()).unwrap_or("");
        let cap = ["cap=", "blocked_cap=", "undeclared_cap="].iter()
            .find_map(|pfx| detail.split(pfx).nth(1))
            .and_then(|r| r.split_whitespace().next())
            .unwrap_or("payment.refund");
        let a = judge(cap, &old_p, &old_f, old_c, old_k);
        let b = judge(cap, &new_p, &new_f, new_c, new_k);
        scanned += 1;
        if a != b {
            let seq = m.get("seq").and_then(|v| v.as_num().ok()).unwrap_or(0);
            diffs.push(format!("seq={seq} cap={cap}: {a} -> {b}"));
        }
    }
    if diffs.is_empty() {
        Ok(format!("POLICY_DIFF_OK scanned={scanned} changes=0"))
    } else {
        Ok(format!("POLICY_DIFF_CHANGES scanned={scanned} changes={}\n{}", diffs.len(), diffs.join("\n")))
    }
}

// --- Feature #14: Real Protobuf wire-format encoder for `bloodseal.v1.CapabilityReceipt` ---
fn pb_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 { b |= 0x80; }
        out.push(b);
        if v == 0 { break; }
    }
}
fn pb_tag(out: &mut Vec<u8>, field: u64, wire: u64) { pb_varint(out, (field << 3) | wire); }
fn pb_uint(out: &mut Vec<u8>, field: u64, v: u64) { pb_tag(out, field, 0); pb_varint(out, v); }
fn pb_str(out: &mut Vec<u8>, field: u64, s: &str) {
    pb_tag(out, field, 2);
    pb_varint(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

pub(crate) fn run_export_bsr(receipt_path: &Path, out_path: &Path) -> Result<String, String> {
    let r = load_receipt(receipt_path)?;
    let mut buf = Vec::new();
    // Exact field numbers from contracts/bloodseal.proto `CapabilityReceipt`:
    pb_uint(&mut buf, 1, 4); // version
    pb_str(&mut buf, 2, &r.spec);
    pb_str(&mut buf, 3, &r.verdict);
    pb_uint(&mut buf, 4, r.states_checked);
    pb_uint(&mut buf, 5, r.max_amount);
    for c in &r.caps { pb_str(&mut buf, 6, c); }
    pb_str(&mut buf, 7, &r.signature);
    if let Some(lp) = &r.lean_proof_sha256 { pb_str(&mut buf, 8, lp); }
    std::fs::write(out_path, &buf).map_err(|e| e.to_string())?;
    Ok(format!("BSR_EXPORTED bytes={} path={}", buf.len(), out_path.display()))
}

// --- Feature #6: Stateful `world proposal` call dispatcher ---
pub(crate) fn run_proposal_host(args: &[String]) -> Result<String, String> {
    let pk = load_verifying_key(Path::new(crate::flag(args, "--pubkey")?))?;
    let policy = load_policy(Path::new(crate::flag(args, "--policy")?))?;
    let receipt = load_receipt(Path::new(crate::flag(args, "--receipt")?))?;
    let ledger = Path::new(crate::flag(args, "--state")?);
    let log = Path::new(crate::flag(args, "--log")?);
    let cedar = crate::opt_flag(args, "--cedar").map(Path::new);
    let call = crate::flag(args, "--call")?;
    match call {
        "ledger.read-refunded" => {
            verify_receipt(&pk, &receipt)?;
            let l = crate::load_ledger(ledger, policy.initial_charged)?;
            append_log(log, "ALLOWED", &format!("wit=ledger.read-refunded refunded={}", l.refunded))?;
            Ok(format!("{}", l.refunded))
        }
        "ledger.refund" => {
            let amt: u64 = crate::flag(args, "--amount")?.parse().map_err(|e: std::num::ParseIntError| e.to_string())?;
            let key = crate::flag(args, "--key")?;
            Ok(enforce_refund(&pk, &policy, &receipt, cedar, None, None, ledger, log, "payment.refund", amt, key, None, None)?.into())
        }
        "audit.record-event" => {
            verify_receipt(&pk, &receipt)?;
            let detail = crate::flag(args, "--detail")?;
            append_log(log, "WIT_AUDIT", detail)?;
            Ok("RECORDED".into())
        }
        other => Err(format!("unknown WIT proposal import: {other}")),
    }
}

// --- Deterministic audit snapshot & fast SVG visual check (Bloodshot-style) ---
pub(crate) fn run_snapshot_audit(log_path: &Path, at_seq: Option<u64>, svg_out: Option<&Path>, assert_intact: bool) -> Result<String, String> {
    let text = std::fs::read_to_string(log_path).map_err(|e| e.to_string())?;
    let mut expected_prev = GENESIS.to_owned();
    let mut expected_seq = 1u64;
    let mut chain_ok = true;
    let mut broken_at: Option<u64> = None;
    let mut head_hash = GENESIS.to_owned();
    let mut counts = [0u64; 5]; // [ALLOWED, COMMITTED, NOOP, DENIED, ROLLED_BACK]
    let mut bars: Vec<(u64, String, bool)> = Vec::new();
    let mut last_seq = 0u64;

    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let m = parse_json(line)?.as_obj()?.clone();
        let seq = m.get("seq").ok_or("missing seq")?.as_num()?;
        if let Some(limit) = at_seq { if seq > limit { break; } }
        let ev = m.get("event").ok_or("missing event")?.as_str()?;
        let det = m.get("detail").ok_or("missing detail")?.as_str()?;
        let prev = m.get("prev_hash").ok_or("missing prev_hash")?.as_str()?;
        let hash = m.get("hash").ok_or("missing hash")?.as_str()?;
        let recomputed = sha256_hex(format!("{prev}|{seq}|{ev}|{det}").as_bytes());
        let link_ok = seq == expected_seq && prev == expected_prev && const_time_eq(hash, &recomputed);
        if chain_ok && !link_ok {
            chain_ok = false;
            broken_at = Some(seq);
        }
        match ev {
            "ALLOWED" => counts[0] += 1,
            "COMMITTED" => counts[1] += 1,
            "NOOP_IDEMPOTENT" => counts[2] += 1,
            "DENIED" => counts[3] += 1,
            "ROLLED_BACK" => counts[4] += 1,
            _ => {}
        }
        bars.push((seq, ev.to_owned(), chain_ok));
        expected_prev = hash.to_owned();
        head_hash = hash.to_owned();
        expected_seq += 1;
        last_seq = seq;
    }

    if let Some(out_path) = svg_out {
        let status_txt = if chain_ok { "CHAIN: INTACT".to_owned() } else { format!("CHAIN: BROKEN @ #{}", broken_at.unwrap_or(0)) };
        let status_col = if chain_ok { "#10b981" } else { "#ef4444" };
        let mut svg = format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 960 280\" width=\"960\" height=\"280\">\n\
             <rect width=\"960\" height=\"280\" rx=\"14\" fill=\"#0b0d12\"/>\
             <rect x=\"1\" y=\"1\" width=\"958\" height=\"278\" rx=\"13\" fill=\"none\" stroke=\"#262d3d\"/>\n\
             <text x=\"28\" y=\"42\" fill=\"#eef2f7\" font-family=\"ui-sans-serif,system-ui,sans-serif\" font-size=\"20\" font-weight=\"700\" letter-spacing=\"1.5\">BLOODSEAL AUDIT SNAPSHOT</text>\n\
             <text x=\"28\" y=\"64\" fill=\"#8a94a6\" font-family=\"ui-monospace,Consolas,monospace\" font-size=\"12\">seq 1..{last_seq}  |  events={}  |  head={}..</text>\n\
             <rect x=\"728\" y=\"24\" width=\"204\" height=\"32\" rx=\"16\" fill=\"#121620\" stroke=\"{status_col}\"/>\
             <text x=\"830\" y=\"44\" text-anchor=\"middle\" fill=\"{status_col}\" font-family=\"ui-monospace,Consolas,monospace\" font-size=\"12\" font-weight=\"700\">{status_txt}</text>\n",
            bars.len(), &head_hash[..12.min(head_hash.len())]
        );
        let kpis = [("ALLOWED", counts[0], "#10b981"), ("COMMITTED", counts[1], "#22d3ee"), ("NOOP", counts[2], "#f59e0b"), ("DENIED", counts[3], "#ef4444"), ("ROLLED_BACK", counts[4], "#f97316")];
        for (i, (label, val, col)) in kpis.iter().enumerate() {
            let x = 28 + i * 184;
            svg.push_str(&format!(
                "<rect x=\"{x}\" y=\"86\" width=\"168\" height=\"64\" rx=\"10\" fill=\"#121620\" stroke=\"#262d3d\"/>\
                 <text x=\"{}\" y=\"108\" fill=\"#8a94a6\" font-family=\"ui-sans-serif,system-ui,sans-serif\" font-size=\"11\">{label}</text>\
                 <text x=\"{}\" y=\"136\" fill=\"{col}\" font-family=\"ui-monospace,Consolas,monospace\" font-size=\"24\" font-weight=\"700\">{val}</text>\n",
                x + 14, x + 14
            ));
        }
        svg.push_str("<rect x=\"28\" y=\"174\" width=\"904\" height=\"64\" rx=\"10\" fill=\"#121620\" stroke=\"#262d3d\"/>\n");
        let n = bars.len().max(1);
        let slot = (880.0 / n as f64).max(2.0);
        let bw = (slot - 2.0).max(1.5).min(28.0);
        for (i, (_seq, ev, ok)) in bars.iter().enumerate() {
            let x = 40.0 + i as f64 * slot;
            let col = if !*ok { "#ef4444" } else {
                match ev.as_str() {
                    "ALLOWED" => "#10b981",
                    "COMMITTED" => "#22d3ee",
                    "NOOP_IDEMPOTENT" => "#f59e0b",
                    _ => "#ef4444",
                }
            };
            let h = if !*ok { 44 } else { 32 };
            let y = 224 - h;
            svg.push_str(&format!("<rect x=\"{x:.1}\" y=\"{y}\" width=\"{bw:.1}\" height=\"{h}\" rx=\"2\" fill=\"{col}\"/>"));
        }
        svg.push_str("\n<text x=\"28\" y=\"260\" fill=\"#8a94a6\" font-family=\"ui-monospace,Consolas,monospace\" font-size=\"11\">Deterministic hash-chain timeline  (green=ALLOWED cyan=COMMITTED amber=NOOP red=DENIED/BROKEN)</text>\n</svg>\n");
        std::fs::write(out_path, svg).map_err(|e| e.to_string())?;
    }

    let summary = format!(
        "AUDIT_SNAP_OK seq={last_seq} events={} chain={} head={}.. allowed={} committed={} noop={} denied={} rolled_back={}",
        bars.len(),
        if chain_ok { "INTACT".to_owned() } else { format!("BROKEN@{}", broken_at.unwrap_or(0)) },
        &head_hash[..12.min(head_hash.len())],
        counts[0], counts[1], counts[2], counts[3], counts[4]
    );
    if assert_intact && !chain_ok {
        return Err(format!("chain broken at seq {}", broken_at.unwrap_or(0)));
    }
    Ok(summary)
}

// --- Feature #6 (Sesame-style): strict HTTPS + exact host/subdomain origin guard ---
pub(crate) fn is_allowed_origin(url: &str, allowed_host: &str) -> bool {
    let Some(rest) = url.trim().strip_prefix("https://") else { return false; };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') { return false; } // block userinfo spoofing
    let host = authority.split(':').next().unwrap_or("").trim_end_matches('.').to_ascii_lowercase();
    let allowed = allowed_host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || allowed.is_empty() { return false; }
    host == allowed || host.ends_with(&format!(".{allowed}"))
}

// --- Feature #7a (webhook-hub parity): pure-Rust RFC 2104 HMAC-SHA256 ---
pub(crate) fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = sha256_bytes(key);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    let mut outer = [0u8; 96];
    for i in 0..64 {
        inner.push(k_block[i] ^ 0x36);
        outer[i] = k_block[i] ^ 0x5c;
    }
    inner.extend_from_slice(msg);
    let inner_h = sha256_bytes(&inner);
    outer[64..96].copy_from_slice(&inner_h);
    to_hex(&sha256_bytes(&outer))
}

pub(crate) fn run_webhook_verify(
    secret: &[u8],
    payload: &str,
    sig_hex: &str,
    idem_key: &str,
    state_path: Option<&Path>,
    log_path: &Path,
) -> Result<String, String> {
    let expected = hmac_sha256_hex(secret, payload.as_bytes());
    let provided = sig_hex.trim().to_ascii_lowercase();
    if !const_time_eq(&expected, &provided) {
        append_log(log_path, "DENIED", &format!("webhook_bad_hmac key={idem_key}"))?;
        return Err("webhook HMAC-SHA256 signature mismatch".into());
    }
    if let Some(sp) = state_path {
        let mut l = load_ledger(sp, 0)?;
        if l.seen_keys.contains(idem_key) {
            append_log(log_path, "NOOP_IDEMPOTENT", &format!("webhook_dup key={idem_key}"))?;
            return Ok(format!("WEBHOOK_NOOP_IDEMPOTENT key={idem_key}"));
        }
        l.seen_keys.insert(idem_key.to_owned());
        save_ledger_atomic(sp, &l)?;
    }
    let outbound_sig = hmac_sha256_hex(secret, format!("outbound|{idem_key}|{}", sha256_hex(payload.as_bytes())).as_bytes());
    append_log(log_path, "ALLOWED", &format!("webhook_accepted key={idem_key} out_sig={}..", &outbound_sig[..12]))?;
    Ok(format!("WEBHOOK_ACCEPTED key={idem_key} outbound_sig={outbound_sig}"))
}

// --- Feature #7b (llm-gateway parity): concurrent loopback stream self-test ---
pub(crate) fn run_gateway_selftest(streams: usize) -> Result<String, String> {
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Instant;

    let n = streams.clamp(1, 1024);
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    listener.set_nonblocking(false).map_err(|e| e.to_string())?;
    let stop = AtomicBool::new(false);
    let ok_count = AtomicUsize::new(0);
    let t0 = Instant::now();

    std::thread::scope(|sc| {
        let srv = sc.spawn(|| {
            let mut handled = 0usize;
            while handled < n && !stop.load(Ordering::Relaxed) {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut buf = [0u8; 256];
                    let _ = s.read(&mut buf);
                    let body = b"ok:stream";
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                    let _ = s.write_all(resp.as_bytes()).and_then(|_| s.write_all(body));
                    handled += 1;
                }
            }
        });

        let mut handles = Vec::with_capacity(n);
        for chunk_start in (0..n).step_by(32) {
            let chunk_end = (chunk_start + 32).min(n);
            for _ in chunk_start..chunk_end {
                let ok_ref = &ok_count;
                handles.push(sc.spawn(move || {
                    if let Ok(mut c) = TcpStream::connect(addr) {
                        let _ = c.write_all(b"GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
                        let mut out = String::new();
                        if c.read_to_string(&mut out).is_ok() && out.ends_with("ok:stream") {
                            ok_ref.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }));
            }
            for h in handles.drain(..) { let _ = h.join(); }
        }
        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
    });
    let ok = ok_count.load(Ordering::Relaxed);
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    if ok != n {
        return Err(format!("GATEWAY_SELFTEST_FAIL streams={n} ok={ok} failed={} ms={ms:.1}", n - ok));
    }
    Ok(format!("GATEWAY_SELFTEST_OK streams={n} ok={ok} failed=0 ms={ms:.1}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_guard_blocks_spoofing_and_http() {
        assert!(is_allowed_origin("https://api.stripe.com/v1/refunds", "stripe.com"));
        assert!(is_allowed_origin("https://stripe.com/pay", "stripe.com"));
        assert!(!is_allowed_origin("http://api.stripe.com/v1/refunds", "stripe.com"));
        assert!(!is_allowed_origin("https://api.stripe.com.trap.net/x", "stripe.com"));
        assert!(!is_allowed_origin("https://api.stripe.com@evil.net/x", "stripe.com"));
        assert!(!is_allowed_origin("https://notstripe.com/", "stripe.com"));
    }

    #[test]
    fn hmac_matches_rfc4231_and_webhook_dedupes_idempotently() {
        // RFC 4231 Test Case 2: key="Jefe", data="what do ya want for nothing?"
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        let dir = std::env::temp_dir().join(format!("bloodseal_wh_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("wh.jsonl");
        let st = dir.join("wh_state.json");
        let sig = hmac_sha256_hex(b"secret-key", b"{\"evt\":\"refund\"}");
        assert!(run_webhook_verify(b"secret-key", "{\"evt\":\"refund\"}", "deadbeef", "k1", Some(&st), &log).is_err());
        assert!(run_webhook_verify(b"secret-key", "{\"evt\":\"refund\"}", &sig, "k1", Some(&st), &log).unwrap().starts_with("WEBHOOK_ACCEPTED"));
        assert!(run_webhook_verify(b"secret-key", "{\"evt\":\"refund\"}", &sig, "k1", Some(&st), &log).unwrap().starts_with("WEBHOOK_NOOP_IDEMPOTENT"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gateway_loopback_selftest_handles_concurrent_streams() {
        let msg = run_gateway_selftest(32).unwrap();
        assert!(msg.starts_with("GATEWAY_SELFTEST_OK streams=32 ok=32 failed=0"));
    }

    #[test]
    fn snapshot_audit_rewinds_detects_tamper_and_emits_svg() {
        let dir = std::env::temp_dir().join(format!("bloodseal_snap_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("audit.jsonl");
        let svg = dir.join("snap.svg");
        append_log(&log, "ALLOWED", "a").unwrap();
        append_log(&log, "COMMITTED", "b").unwrap();
        append_log(&log, "DENIED", "c").unwrap();

        let s2 = run_snapshot_audit(&log, Some(2), Some(&svg), true).unwrap();
        assert!(s2.contains("seq=2 events=2 chain=INTACT"));
        let content = std::fs::read_to_string(&svg).unwrap();
        assert!(content.starts_with("<svg ") && content.contains("CHAIN: INTACT"));

        let tampered = std::fs::read_to_string(&log).unwrap().replace("\"b\"", "\"TAMPERED_b\"");
        std::fs::write(&log, tampered).unwrap();
        assert!(run_snapshot_audit(&log, None, Some(&svg), true).is_err());
        let bad_svg = std::fs::read_to_string(&svg).unwrap();
        assert!(bad_svg.contains("CHAIN: BROKEN @ #2"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
