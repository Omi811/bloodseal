//! BloodSeal v0.6 extras (zero external crates):
//!   - Feature #3 : `guard` daily CLI command wrapper with [y/N] confirmation gate
//!   - Feature #4 : `serve` embedded live HTTP cockpit + /api/events stream
//!   - Feature #6 : `proposal-host` stateful WIT `world proposal` call dispatcher
//!   - Feature #11: `policy-diff` old vs new Cedar impact diff across audit.jsonl
//!   - Feature #14: `export-bsr` real Protobuf binary CapabilityReceipt encoder

use ed25519_dalek::VerifyingKey;
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;

use crate::{append_log, eval_cedar, enforce_refund, load_cedar_rules, load_policy, load_receipt, load_verifying_key, parse_json, verify_receipt, Policy, Receipt};

const LIVE_COCKPIT_HTML: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"/><title>BloodSeal Live</title>
<style>
  body{margin:0;padding:24px;font:14px ui-sans-serif,system-ui,sans-serif;background:#0b0d12;color:#edf2f7}
  h1{margin:0 0 6px;font-size:20px;letter-spacing:.08em}
  .sub{color:#8b95a7;font-size:12px;margin-bottom:18px}
  table{width:100%;border-collapse:collapse;background:#131720;border-radius:10px;overflow:hidden}
  th,td{padding:9px 12px;border-bottom:1px solid #252c3b;text-align:left}
  th{font-size:11px;color:#8b95a7;text-transform:uppercase}
  .COMMITTED,.ALLOWED{color:#10b981;font-weight:700}
  .DENIED,.ROLLED_BACK{color:#ef4444;font-weight:700}
  .NOOP_IDEMPOTENT{color:#f59e0b;font-weight:700}
  code{color:#22d3ee;font-size:12px}
</style></head><body>
<h1>✦ BLOODSEAL LIVE</h1>
<div class="sub" id="st">Connecting to Rust vault...</div>
<table><thead><tr><th>Seq</th><th>Event</th><th>Detail</th><th>Hash</th></tr></thead><tbody id="tb"></tbody></table>
<script>
async function tick(){
  try{
    const r = await fetch('/api/events');
    const rows = await r.json();
    document.getElementById('st').textContent = rows.length + ' verified events (auto-refresh 2s)';
    const tb = document.getElementById('tb'); tb.innerHTML = '';
    for(const e of rows.slice().reverse()){
      const tr = document.createElement('tr');
      const a = document.createElement('td'); a.textContent = e.seq;
      const b = document.createElement('td'); b.className = e.event; b.textContent = e.event;
      const c = document.createElement('td'); c.textContent = e.detail;
      const d = document.createElement('td'); const cd = document.createElement('code'); cd.textContent = e.hash.slice(0,16)+'..'; d.appendChild(cd);
      tr.append(a,b,c,d); tb.appendChild(tr);
    }
  }catch(err){ document.getElementById('st').textContent = 'Disconnected: '+err; }
}
tick(); setInterval(tick, 2000);
</script></body></html>"#;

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

// --- Feature #4: `serve` embedded live HTTP cockpit ---
fn log_to_json_array(log: &Path) -> String {
    let Ok(text) = std::fs::read_to_string(log) else { return "[]".into(); };
    let items: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    format!("[{}]", items.join(","))
}

pub(crate) fn run_serve(log: &Path, port: u16, smoke: bool) -> Result<String, String> {
    let addr = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&addr).map_err(|e| format!("bind {addr} failed: {e}"))?;
    let actual_port = listener.local_addr().map_err(|e| e.to_string())?.port();
    if smoke {
        let json = log_to_json_array(log);
        return Ok(format!("SERVE_SMOKE_OK http://127.0.0.1:{actual_port} html_bytes={} json_bytes={}", LIVE_COCKPIT_HTML.len(), json.len()));
    }
    println!("BloodSeal live cockpit listening on http://127.0.0.1:{actual_port} (Ctrl+C to stop)");
    for stream in listener.incoming().flatten() {
        let mut s = stream;
        let mut buf = [0u8; 1024];
        let n = s.read(&mut buf).unwrap_or(0);
        let req = String::from_utf8_lossy(&buf[..n]);
        let (ctype, body) = if req.starts_with("GET /api/events") {
            ("application/json", log_to_json_array(log))
        } else {
            ("text/html; charset=utf-8", LIVE_COCKPIT_HTML.to_owned())
        };
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        let _ = s.write_all(resp.as_bytes());
    }
    Ok("SERVE_STOPPED".into())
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
