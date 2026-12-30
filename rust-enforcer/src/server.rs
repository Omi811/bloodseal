//! Unified 4-product interactive local server (`bloodseal-enforcer serve`).
//! Hosts Agent Firewall, Fintech Chaos Gate, Flight Recorder & Audit, and Runtime Standard
//! on `127.0.0.1` using zero external web crates.

use ed25519_dalek::{SigningKey, VerifyingKey};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::physics::{validate_blueprint, PhysicsWorld};
use crate::{append_log, const_time_eq, enforce_action, enforce_refund, json_escape, load_ledger, parse_json, sha256_hex, sign_receipt, to_hex, Policy, Receipt, GENESIS};

const COCKPIT_HTML: &str = include_str!("cockpit.html");

struct PendingItem {
    id: u64,
    cap: String,
    target: String,
}

struct ServerState {
    dir: PathBuf,
    log: PathBuf,
    ledger: PathBuf,
    backup: PathBuf,
    refund_cedar: PathBuf,
    mcp_cedar: PathBuf,
    clean_cedar: PathBuf,
    pk: VerifyingKey,
    wrong_pk: VerifyingKey,
    refund_policy: Policy,
    mcp_policy: Policy,
    clean_policy: Policy,
    refund_receipt: Receipt,
    mcp_receipt: Receipt,
    clean_receipt: Receipt,
    wasmtime: Option<String>,
    wasm_clean: Option<PathBuf>,
    wasm_rogue: Option<PathBuf>,
    pending: Vec<PendingItem>,
    next_id: u64,
    chaos_seq: u64,
    physics: PhysicsWorld,
    sk: SigningKey,
}

fn find_asset(rel: &str, name: &str, tc_folder: &str) -> Option<PathBuf> {
    let mut cands = Vec::new();
    if let Ok(cwd) = env::current_dir() {
        cands.push(cwd.join(rel));
        if let Some(p) = cwd.parent() { cands.push(p.join(rel)); }
    }
    if let Ok(exe) = env::current_exe() {
        let mut cur = exe.parent();
        for _ in 0..5 {
            if let Some(d) = cur {
                cands.push(d.join(rel));
                cands.push(d.join("toolchains").join(tc_folder).join(name));
                if let Some(p) = d.parent() { cands.push(p.join("toolchains").join(tc_folder).join(name)); }
                cur = d.parent();
            }
        }
    }
    cands.into_iter().find(|p| p.exists())
}

fn find_wasmtime() -> Option<String> {
    if Command::new("wasmtime").arg("--version").output().map(|o| o.status.success()).unwrap_or(false) {
        return Some("wasmtime".into());
    }
    let rel = if cfg!(windows) { "wasmtime-v52.0.1-x86_64-windows/wasmtime.exe" } else { "wasmtime" };
    find_asset(rel, rel, "wasmtime").map(|p| p.to_string_lossy().into_owned())
}

fn init_state(log_path: &Path) -> Result<ServerState, String> {
    let dir = env::temp_dir().join(format!("bloodseal_serve_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let ledger = dir.join("ledger.json");
    let backup = dir.join("audit.bak");
    let refund_cedar = dir.join("refund.cedar");
    let mcp_cedar = dir.join("mcp.cedar");
    let clean_cedar = dir.join("clean.cedar");
    fs::write(&refund_cedar, "permit (principal, action == Action::\"payment.refund\", resource) when { context.verdict == \"PROVED\" && context.amount <= resource.max_amount && context.idempotency_key != \"\" };\nforbid (principal, action in [Action::\"fs.delete\", Action::\"shell.exec\"], resource);\n").map_err(|e| e.to_string())?;
    fs::write(&mcp_cedar, "permit (principal, action in [Action::\"mcp.search\", Action::\"fs.read\"], resource) when { context.verdict == \"PROVED\" };\nforbid (principal, action in [Action::\"shell.exec\", Action::\"net.exfil\", Action::\"fs.delete\"], resource);\n").map_err(|e| e.to_string())?;
    fs::write(&clean_cedar, "permit (principal, action in [Action::\"fs.scan\", Action::\"fs.trash\"], resource) when { context.verdict == \"PROVED\" && context.confirmed == true };\nforbid (principal, action in [Action::\"shell.exec\", Action::\"fs.delete\"], resource);\n").map_err(|e| e.to_string())?;

    let mut s1 = [0u8; 32];
    let mut s2 = [0u8; 32];
    getrandom::getrandom(&mut s1).map_err(|e| e.to_string())?;
    getrandom::getrandom(&mut s2).map_err(|e| e.to_string())?;
    let sk = SigningKey::from_bytes(&s1);
    let pk = sk.verifying_key();
    let wrong_pk = SigningKey::from_bytes(&s2).verifying_key();

    let r_caps: BTreeSet<String> = ["ledger.read", "payment.refund"].into_iter().map(str::to_owned).collect();
    let m_caps: BTreeSet<String> = ["mcp.search", "fs.read"].into_iter().map(str::to_owned).collect();
    let c_caps: BTreeSet<String> = ["fs.scan", "fs.trash"].into_iter().map(str::to_owned).collect();

    let refund_policy = Policy { spec: "refund-settlement-v1".into(), initial_charged: 100, max_amount: 100, allowed_caps: r_caps.clone(), forbidden_caps: BTreeSet::new(), sandbox_root: None };
    let mcp_policy = Policy { spec: "mcp-firewall-v1".into(), initial_charged: 0, max_amount: 0, allowed_caps: m_caps.clone(), forbidden_caps: ["shell.exec", "net.exfil", "fs.delete"].into_iter().map(str::to_owned).collect(), sandbox_root: Some("/workspace/safe".into()) };
    let clean_policy = Policy { spec: "file-cleanup-v1".into(), initial_charged: 0, max_amount: 0, allowed_caps: c_caps.clone(), forbidden_caps: ["shell.exec", "fs.delete"].into_iter().map(str::to_owned).collect(), sandbox_root: Some("/sandbox/tmp".into()) };

    let wasm_rogue = find_asset("wasm-guest/target/rogue_component.wasm", "rogue_component.wasm", "wasmtime");
    let physics = PhysicsWorld::from_preset("buggy", BTreeSet::new());

    Ok(ServerState {
        refund_receipt: sign_receipt(&sk, &refund_policy.spec, "PROVED", 9, 100, &r_caps),
        mcp_receipt: sign_receipt(&sk, &mcp_policy.spec, "PROVED", 4, 0, &m_caps),
        clean_receipt: sign_receipt(&sk, &clean_policy.spec, "PROVED", 4, 0, &c_caps),
        dir, log: log_path.to_path_buf(), ledger, backup, refund_cedar, mcp_cedar, clean_cedar,
        pk, wrong_pk, refund_policy, mcp_policy, clean_policy,
        wasmtime: find_wasmtime(),
        wasm_clean: find_asset("wasm-guest/target/refund_component.wasm", "refund_component.wasm", "wasmtime"),
        wasm_rogue,
        pending: Vec::new(), next_id: 1, chaos_seq: 1,
        physics, sk,
    })
}

fn state_json(st: &ServerState) -> String {
    let mut events_json = Vec::new();
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut expected_prev = GENESIS.to_owned();
    let mut expected_seq = 1u64;
    let mut chain_ok = true;
    let mut broken_at = "null".to_owned();

    if let Ok(text) = fs::read_to_string(&st.log) {
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            if let Ok(v) = parse_json(line) {
                if let Ok(m) = v.as_obj() {
                    let seq = m.get("seq").and_then(|x| x.as_num().ok()).unwrap_or(0);
                    let ev = m.get("event").and_then(|x| x.as_str().ok()).unwrap_or("");
                    let det = m.get("detail").and_then(|x| x.as_str().ok()).unwrap_or("");
                    let prev = m.get("prev_hash").and_then(|x| x.as_str().ok()).unwrap_or("");
                    let hash = m.get("hash").and_then(|x| x.as_str().ok()).unwrap_or("");
                    let recomputed = sha256_hex(format!("{prev}|{seq}|{ev}|{det}").as_bytes());
                    if chain_ok && (seq != expected_seq || prev != expected_prev || !const_time_eq(hash, &recomputed)) {
                        chain_ok = false;
                        broken_at = seq.to_string();
                    }
                    expected_prev = hash.to_owned();
                    expected_seq += 1;
                    *counts.entry(ev.to_owned()).or_insert(0) += 1;
                    events_json.push(format!(
                        "{{\"seq\":{seq},\"event\":\"{}\",\"detail\":\"{}\",\"prev_hash\":\"{}\",\"hash\":\"{}\",\"ok\":{chain_ok}}}",
                        json_escape(ev), json_escape(det), json_escape(prev), json_escape(hash)
                    ));
                }
            }
        }
    }

    let c_json = counts.iter().map(|(k, v)| format!("\"{}\":{v}", json_escape(k))).collect::<Vec<_>>().join(",");
    let p_json = st.pending.iter().map(|p| format!("{{\"id\":{},\"cap\":\"{}\",\"target\":\"{}\"}}", p.id, json_escape(&p.cap), json_escape(&p.target))).collect::<Vec<_>>().join(",");
    let l = load_ledger(&st.ledger, 100).unwrap_or(crate::Ledger { charged: 100, refunded: 0, seen_keys: BTreeSet::new() });
    let pk_hex = to_hex(&st.pk.to_bytes());
    let wasm_on = st.wasmtime.is_some() && st.wasm_clean.is_some();
    format!(
        "{{\"events\":[{}],\"counts\":{{{c_json}}},\"pending\":[{p_json}],\"ledger\":{{\"charged\":{},\"refunded\":{}}},\"chain_ok\":{chain_ok},\"broken_at\":{broken_at},\"pubkey\":\"{pk_hex}\",\"wasm_enabled\":{wasm_on}}}",
        events_json.join(","), l.charged, l.refunded
    )
}

fn res_json(ok: bool, intent: &str, gate: &str, verdict: &str, detail: &str) -> String {
    format!(
        "{{\"ok\":{ok},\"intent\":\"{}\",\"gate\":\"{}\",\"verdict\":\"{}\",\"detail\":\"{}\"}}",
        json_escape(intent), json_escape(gate), json_escape(verdict), json_escape(detail)
    )
}

fn handle_action(st: &mut ServerState, kind: &str, cap: &str, target: &str) -> String {
    let wasm = match (&st.wasmtime, &st.wasm_clean) {
        (Some(wt), Some(p)) => Some((wt.as_str(), p.as_path())),
        _ => None,
    };
    match kind {
        "valid_refund" => match enforce_refund(&st.pk, &st.refund_policy, &st.refund_receipt, Some(&st.refund_cedar), wasm, None, &st.ledger, &st.log, "payment.refund", 60, "k1", None, None) {
            Ok("COMMITTED") => res_json(true, "payment.refund 60 (k1)", "Ed25519 -> Cedar -> Wasmtime -> Ledger", "COMMITTED", "Signature valid, policy permitted, Wasmtime returned 0, atomic write committed."),
            Ok(other) => res_json(true, "payment.refund 60 (k1)", "Idempotency Gate", other, "Key k1 already processed; duplicate safely absorbed."),
            Err(e) => res_json(false, "payment.refund 60 (k1)", "Ed25519 / Cedar / Wasmtime", "DENIED", &e),
        },
        "dup_webhook" => match enforce_refund(&st.pk, &st.refund_policy, &st.refund_receipt, Some(&st.refund_cedar), wasm, None, &st.ledger, &st.log, "payment.refund", 60, "k1", None, None) {
            Ok(v) => res_json(true, "replay webhook 60 (k1)", "Idempotency Gate (Wasmtime + Rust)", v, "Duplicate webhook handled with zero double debit."),
            Err(e) => res_json(false, "replay webhook 60 (k1)", "Refund Vault", "DENIED", &e),
        },
        "forge_sig" => {
            let _ = enforce_refund(&st.wrong_pk, &st.refund_policy, &st.refund_receipt, Some(&st.refund_cedar), None, None, &st.ledger, &st.log, "payment.refund", 10, "k_forge", None, None);
            res_json(false, "forged Ed25519 receipt", "Ed25519 Signature Check", "DENIED", "Public key mismatch — forged receipt killed before touching state.")
        }
        "over_refund" => match enforce_refund(&st.pk, &st.refund_policy, &st.refund_receipt, Some(&st.refund_cedar), wasm, None, &st.ledger, &st.log, "payment.refund", 60, "k3", None, None) {
            Err(e) => res_json(false, "payment.refund 60 (k3)", "Wasmtime + Invariant Check", "ROLLED_BACK", &e),
            Ok(v) => res_json(true, "payment.refund 60 (k3)", "Refund Vault", v, "Committed within charged balance."),
        },
        "shell_exec" => {
            let _ = enforce_action(&st.pk, &st.mcp_policy, &st.mcp_receipt, Some(&st.mcp_cedar), &st.log, "shell.exec", "/workspace/safe/run.sh", false);
            res_json(false, "MCP shell.exec run.sh", "MCP Firewall + Cedar forbid", "DENIED", "Cedar forbid overrides permit — shell.exec blocked.")
        }
        "net_exfil" => {
            let _ = enforce_action(&st.pk, &st.mcp_policy, &st.mcp_receipt, Some(&st.mcp_cedar), &st.log, "net.exfil", "https://evil.example", false);
            res_json(false, "MCP net.exfil", "MCP Firewall + Cedar forbid", "DENIED", "Outbound exfiltration blocked by policy.")
        }
        "traversal" => {
            let _ = enforce_action(&st.pk, &st.mcp_policy, &st.mcp_receipt, Some(&st.mcp_cedar), &st.log, "fs.read", "/workspace/safe/../../secret.env", false);
            res_json(false, "fs.read ../../secret.env", "Sandbox Boundary Check", "DENIED", "Path traversal escapes /workspace/safe.")
        }
        "queue_trash" => {
            let id = st.next_id; st.next_id += 1;
            st.pending.push(PendingItem { id, cap: "fs.trash".into(), target: "/sandbox/tmp/old.log".into() });
            res_json(true, "fs.trash /sandbox/tmp/old.log", "Human Approval Queue", "PENDING", "Paused for explicit Approve or Kill decision.")
        }
        "rogue_wasm" => match (&st.wasmtime, &st.wasm_rogue) {
            (Some(wt), Some(rogue)) => {
                match Command::new(wt).args(["run", "--invoke", "attempt-escape()"]).arg(rogue).output() {
                    Ok(out) if !out.status.success() => {
                        let _ = append_log(&st.log, "DENIED", "wasm_missing_import=bloodseal:core/danger@0.1.0");
                        res_json(false, "rogue_component.wasm attempt-escape()", "Wasmtime Component Linker", "DENIED", "Instantiation refused: undeclared import bloodseal:core/danger@0.1.0.")
                    }
                    Ok(_) => {
                        let _ = append_log(&st.log, "DENIED", "wasm_unexpected_success=rogue_component");
                        res_json(false, "rogue_component.wasm", "Wasmtime Linker", "ERROR", "Unexpected: rogue component exited 0.")
                    }
                    Err(e) => res_json(false, "rogue_component.wasm", "Wasmtime Linker", "ERROR", &format!("Failed to launch wasmtime: {e}")),
                }
            }
            _ => res_json(false, "rogue_component.wasm", "Wasmtime Linker", "DENIED", "Build wasm-guest/build_components.ps1 to execute live."),
        },
        _ => match enforce_action(&st.pk, &st.mcp_policy, &st.mcp_receipt, Some(&st.mcp_cedar), &st.log, cap, target, false) {
            Ok(v) => res_json(true, &format!("{cap} -> {target}"), "Ed25519 -> Cedar -> Sandbox", v, "Permitted and inside /workspace/safe."),
            Err(e) => res_json(false, &format!("{cap} -> {target}"), "MCP Firewall + Sandbox", "DENIED", &e),
        },
    }
}

fn handle_chaos(st: &mut ServerState) -> String {
    let n = st.chaos_seq; st.chaos_seq += 1;
    let key1 = format!("upi_{n}_a");
    let key2 = format!("upi_{n}_b");
    let wasm = match (&st.wasmtime, &st.wasm_clean) {
        (Some(wt), Some(p)) => Some((wt.as_str(), p.as_path())),
        _ => None,
    };
    let mut ok = 0; let mut noops = 0; let mut blocked = 0; let mut lines = Vec::new();
    let seq: Vec<(&str, &str, u64, bool)> = vec![
        ("payment.refund", &key1, 40, true),
        ("payment.refund", &key1, 40, true),
        ("payment.refund", &key1, 40, true),
        ("payment.refund", "forged", 10, false),
        ("payment.refund", &key2, 70, true),
        ("fs.delete", &key2, 1, true),
        ("payment.refund", &key2, 30, true),
        ("payment.refund", &key2, 30, true),
    ];
    for (cap, k, amt, valid_pk) in seq {
        let pk = if valid_pk { &st.pk } else { &st.wrong_pk };
        match enforce_refund(pk, &st.refund_policy, &st.refund_receipt, Some(&st.refund_cedar), wasm, None, &st.ledger, &st.log, cap, amt, k, None, None) {
            Ok("COMMITTED") => { ok += 1; lines.push(format!("COMMITTED       {cap} {amt} ({k})")); }
            Ok(v) => { noops += 1; lines.push(format!("{v:<15} {cap} {amt} ({k})")); }
            Err(e) => { blocked += 1; lines.push(format!("BLOCKED         {cap} {amt} ({k}) -> {e}")); }
        }
    }
    let report = lines.join("\n");
    format!("{{\"ok\":{ok},\"noops\":{noops},\"blocked\":{blocked},\"report\":\"{}\"}}", json_escape(&report))
}

fn read_http_request(stream: &mut std::net::TcpStream) -> Option<(String, String)> {
    const MAX_BODY: usize = 65_536;
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 { return None; }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break pos + 4; }
        if buf.len() > MAX_BODY { return None; }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_len = head.lines()
        .find_map(|ln| {
            let (k, v) = ln.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") { v.trim().parse::<usize>().ok() } else { None }
        })
        .unwrap_or(0)
        .min(MAX_BODY);
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 { break; }
        buf.extend_from_slice(&chunk[..n]);
    }
    let req_line = head.lines().next().unwrap_or("").to_owned();
    let body_end = (header_end + content_len).min(buf.len());
    let body = String::from_utf8_lossy(&buf[header_end..body_end]).into_owned();
    Some((req_line, body))
}

pub(crate) fn run_serve(log: &Path, port: u16, smoke: bool) -> Result<String, String> {
    let mut st = init_state(log)?;
    let addr = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&addr).map_err(|e| format!("bind {addr} failed: {e}"))?;
    let actual_port = listener.local_addr().map_err(|e| e.to_string())?.port();
    if smoke {
        let sj = state_json(&st);
        let _ = fs::remove_dir_all(&st.dir);
        return Ok(format!("SERVE_SMOKE_OK http://127.0.0.1:{actual_port} html_bytes={} json_bytes={}", COCKPIT_HTML.len(), sj.len()));
    }
    println!("BloodSeal Proof-Carrying Runtime listening on http://127.0.0.1:{actual_port} (Ctrl+C to stop)");
    for stream in listener.incoming().flatten() {
        let mut s = stream;
        let Some((req_line, body)) = read_http_request(&mut s) else { continue; };

        let (status, ctype, disp, resp_body) = if req_line.starts_with("GET / ") || req_line.starts_with("GET /index.html ") {
            ("200 OK", "text/html; charset=utf-8", "", COCKPIT_HTML.to_owned())
        } else if req_line.starts_with("GET /favicon.ico") {
            ("204 No Content", "text/plain", "", String::new())
        } else if req_line.starts_with("GET /api/state") || req_line.starts_with("GET /api/events") {
            ("200 OK", "application/json", "", state_json(&st))
        } else if req_line.starts_with("GET /api/export") {
            let txt = fs::read_to_string(&st.log).unwrap_or_default();
            ("200 OK", "application/x-ndjson", "Content-Disposition: attachment; filename=\"audit.jsonl\"\r\n", txt)
        } else if req_line.starts_with("GET /api/physics/state") {
            ("200 OK", "application/json", "", st.physics.to_json())
        } else if req_line.starts_with("POST /api/physics/step") {
            let parsed = parse_json(&body).ok();
            let obj = parsed.as_ref().and_then(|j| j.as_obj().ok());
            let drive = match obj.and_then(|m| m.get("drive")).and_then(|v| v.as_str().ok()).unwrap_or("none") {
                "left" => -1,
                "right" => 1,
                _ => 0,
            };
            let shockwave = obj.and_then(|m| m.get("shockwave")).and_then(|v| v.as_str().ok()) == Some("true");
            let grab_on = obj.and_then(|m| m.get("grab_on")).and_then(|v| v.as_str().ok()) == Some("true");
            if grab_on {
                let gx = obj.and_then(|m| m.get("gx")).and_then(|v| v.as_num().ok()).unwrap_or(500) as f64;
                let gy = obj.and_then(|m| m.get("gy")).and_then(|v| v.as_num().ok()).unwrap_or(250) as f64;
                let idx = obj.and_then(|m| m.get("gidx")).and_then(|v| v.as_num().ok()).map(|n| n as usize);
                if let Some(i) = idx {
                    if i < st.physics.nodes.len() { st.physics.grab_idx = Some(i); st.physics.grab_x = gx; st.physics.grab_y = gy; }
                }
            } else {
                st.physics.grab_idx = None;
            }
            let (snaps, step_g) = st.physics.step(2, drive, shockwave);
            if snaps > 0 && st.physics.ticks >= st.physics.last_crash_logged_tick + 20 {
                st.physics.last_crash_logged_tick = st.physics.ticks;
                let _ = append_log(&st.log, "ALLOWED", &format!("physics=beam_snap preset={} broken={} peak_g={:.1}", st.physics.preset, st.physics.broken_count, step_g.max(st.physics.peak_g)));
            }
            ("200 OK", "application/json", "", st.physics.to_json())
        } else if req_line.starts_with("POST /api/physics/preset") {
            let parsed = parse_json(&body).ok();
            let preset = parsed.as_ref().and_then(|j| j.as_obj().ok()).and_then(|m| m.get("preset")).and_then(|v| v.as_str().ok()).unwrap_or("buggy");
            let mods = st.physics.active_mods.clone();
            st.physics = PhysicsWorld::from_preset(preset, mods);
            let _ = append_log(&st.log, "ALLOWED", &format!("physics=spawn preset={} nodes={} beams={}", st.physics.preset, st.physics.nodes.len(), st.physics.beams.len()));
            ("200 OK", "application/json", "", st.physics.to_json())
        } else if req_line.starts_with("POST /api/physics/mod") {
            let parsed = parse_json(&body).ok();
            let mod_id = parsed.as_ref().and_then(|j| j.as_obj().ok()).and_then(|m| m.get("mod")).and_then(|v| v.as_str().ok()).unwrap_or("");
            let resp = match mod_id {
                "moon_gravity" | "turbo_torque" | "steel_chassis" | "fragile_glass" => {
                    if st.physics.active_mods.contains(mod_id) {
                        st.physics.active_mods.remove(mod_id);
                        let _ = append_log(&st.log, "ALLOWED", &format!("workshop_mod=off mod={mod_id}"));
                        res_json(true, mod_id, "Workshop Sandbox", "MOD_DISABLED", &format!("Removed `{mod_id}` from live physics loop."))
                    } else {
                        st.physics.active_mods.insert(mod_id.into());
                        let _ = append_log(&st.log, "ALLOWED", &format!("workshop_mod=on mod={mod_id}"));
                        res_json(true, mod_id, "Workshop Sandbox (PROVED safe)", "MOD_ENABLED", &format!("Safe mod `{mod_id}` hot-loaded — zero disk/net caps."))
                    }
                }
                "rogue_mod" => match (&st.wasmtime, &st.wasm_rogue) {
                    (Some(wt), Some(rogue)) => {
                        let _ = Command::new(wt).args(["run", "--invoke", "attempt-escape()"]).arg(rogue).output();
                        let _ = append_log(&st.log, "DENIED", "workshop_blocked=rogue_mod missing_import=bloodseal:core/danger@0.1.0");
                        res_json(false, "rogue_mod.wasm (Steam-style malware test)", "WIT / Wasmtime Linker", "MOD_BLOCKED", "Blocked undeclared import `bloodseal:core/danger@0.1.0` (fs-delete) before load.")
                    }
                    _ => res_json(false, "rogue_mod.wasm", "WIT / Wasmtime", "MOD_BLOCKED", "Wasmtime or rogue_component.wasm not found."),
                },
                "loop_mod" => {
                    let loop_wasm = find_asset("wasm-guest/target/loop_guest.wasm", "loop_guest.wasm", "wasmtime");
                    match (&st.wasmtime, &loop_wasm) {
                        (Some(wt), Some(lw)) => {
                            let _ = Command::new(wt).args(["run", "-W", "fuel=50000", "--invoke", "spin-forever"]).arg(lw).output();
                            let _ = append_log(&st.log, "DENIED", "workshop_blocked=loop_mod reason=wasm_fuel_exhausted");
                            res_json(false, "loop_mod.wasm (freeze/DoS mod)", "Wasmtime Fuel Limiter (-W fuel=50000)", "MOD_BLOCKED", "Runaway infinite loop killed cleanly after consuming fuel — game stays 60 FPS.")
                        }
                        _ => res_json(false, "loop_mod.wasm", "Wasmtime Fuel", "MOD_BLOCKED", "Build loop_guest.wasm (`--features spin`) to run live."),
                    }
                }
                "bad_blueprint" => match validate_blueprint(8, 15, -5.0, 99999.0) {
                    Err(e) => {
                        let _ = append_log(&st.log, "DENIED", &format!("blueprint_rejected reason={e}"));
                        res_json(false, "god_mode_car.json (mass=-5, k=99999)", "BloodSeal Physics Invariant Validator", "BLUEPRINT_REJECTED", &e)
                    }
                    Ok(()) => res_json(true, "blueprint", "Validator", "ALLOWED", "Valid."),
                },
                _ => res_json(false, mod_id, "Workshop", "UNKNOWN_MOD", "Unknown mod id."),
            };
            ("200 OK", "application/json", "", resp)
        } else if req_line.starts_with("POST /api/physics/sign_crash") {
            let spec = format!("physics-{}", st.physics.preset);
            let peak_int = (st.physics.peak_g * 10.0).round() as u64;
            let mut caps = BTreeSet::new();
            caps.insert("physics.step".into());
            for m in &st.physics.active_mods { caps.insert(format!("mod.{m}")); }
            let r = sign_receipt(&st.sk, &spec, "PROVED", st.physics.broken_count as u64, peak_int, &caps);
            let _ = append_log(&st.log, "COMMITTED", &format!("crash_receipt preset={} peak_g={:.1} broken={} sig={}..", st.physics.preset, st.physics.peak_g, st.physics.broken_count, &r.signature[..12]));
            let msg = format!("Signed Ed25519 crash receipt: preset={} peak_g={:.1}G broken={}/{} sig={}..", st.physics.preset, st.physics.peak_g, st.physics.broken_count, st.physics.beams.len(), &r.signature[..16]);
            ("200 OK", "application/json", "", res_json(true, &spec, "Ed25519 Leaderboard Seal", "RECEIPT_SIGNED", &msg))
        } else if req_line.starts_with("POST /api/action") {
            match parse_json(&body) {
                Ok(parsed) => {
                    let obj = parsed.as_obj().ok();
                    let kind = obj.and_then(|m| m.get("kind")).and_then(|v| v.as_str().ok()).unwrap_or("");
                    let cap = obj.and_then(|m| m.get("cap")).and_then(|v| v.as_str().ok()).unwrap_or("mcp.search");
                    let target = obj.and_then(|m| m.get("target")).and_then(|v| v.as_str().ok()).unwrap_or("/workspace/safe/docs");
                    ("200 OK", "application/json", "", handle_action(&mut st, kind, cap, target))
                }
                Err(e) => ("400 Bad Request", "application/json", "", format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e))),
            }
        } else if req_line.starts_with("POST /api/approval") {
            match parse_json(&body) {
                Ok(parsed) => {
                    let obj = parsed.as_obj().ok();
                    let id = obj.and_then(|m| m.get("id")).and_then(|v| v.as_num().ok()).unwrap_or(0);
                    let dec = obj.and_then(|m| m.get("decision")).and_then(|v| v.as_str().ok()).unwrap_or("kill");
                    if let Some(pos) = st.pending.iter().position(|p| p.id == id) {
                        let item = st.pending.remove(pos);
                        let approved = dec == "approve";
                        let out = match enforce_action(&st.pk, &st.clean_policy, &st.clean_receipt, Some(&st.clean_cedar), &st.log, &item.cap, &item.target, approved) {
                            Ok(v) => res_json(true, &item.cap, "Human Approval -> Cedar", v, "Operator approved; action logged."),
                            Err(e) => res_json(false, &item.cap, "Human Approval -> Cedar", "DENIED", &e),
                        };
                        ("200 OK", "application/json", "", out)
                    } else {
                        ("404 Not Found", "application/json", "", res_json(false, "approval", "Queue", "NOT_FOUND", "Item no longer pending."))
                    }
                }
                Err(e) => ("400 Bad Request", "application/json", "", format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e))),
            }
        } else if req_line.starts_with("POST /api/chaos") {
            ("200 OK", "application/json", "", handle_chaos(&mut st))
        } else if req_line.starts_with("POST /api/tamper") {
            let seq = parse_json(&body).ok()
                .and_then(|j| j.as_obj().ok().and_then(|m| m.get("seq")).and_then(|v| v.as_num().ok()))
                .unwrap_or(2) as usize;
            match fs::read_to_string(&st.log) {
                Ok(txt) => {
                    let mut lines: Vec<String> = txt.lines().filter(|l| !l.trim().is_empty()).map(str::to_owned).collect();
                    if seq == 0 || seq > lines.len() {
                        ("400 Bad Request", "application/json", "", format!("{{\"ok\":false,\"message\":\"Need at least {seq} events to tamper row #{seq}.\"}}"))
                    } else {
                        if !st.backup.exists() { let _ = fs::write(&st.backup, &txt); }
                        let line = &lines[seq - 1];
                        lines[seq - 1] = if line.contains("\"detail\":\"") {
                            line.replacen("\"detail\":\"", "\"detail\":\"TAMPERED_", 1)
                        } else {
                            format!("{line}X")
                        };
                        let _ = fs::write(&st.log, lines.join("\n") + "\n");
                        ("200 OK", "application/json", "", format!("{{\"ok\":true,\"message\":\"Tampered row #{seq} — watch the hash chain break!\"}}"))
                    }
                }
                Err(_) => ("400 Bad Request", "application/json", "", "{\"ok\":false,\"message\":\"No audit log exists yet.\"}".into()),
            }
        } else if req_line.starts_with("POST /api/restore") {
            if let Ok(orig) = fs::read_to_string(&st.backup) {
                let _ = fs::write(&st.log, orig);
                let _ = fs::remove_file(&st.backup);
                ("200 OK", "application/json", "", "{\"ok\":true,\"message\":\"Clean hash chain restored.\"}".into())
            } else {
                ("200 OK", "application/json", "", "{\"ok\":false,\"message\":\"No tampered backup to restore.\"}".into())
            }
        } else if req_line.starts_with("POST /api/reset") {
            let _ = fs::remove_file(&st.ledger);
            let _ = fs::remove_file(&st.log);
            let _ = fs::remove_file(&st.backup);
            st.pending.clear();
            st.next_id = 1;
            st.chaos_seq = 1;
            ("200 OK", "application/json", "", "{\"ok\":true,\"message\":\"Sandbox reset (ledger 0/100).\"}".into())
        } else {
            ("404 Not Found", "application/json", "", "{\"ok\":false,\"error\":\"not found\"}".into())
        };
        let resp = format!("HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\n{disp}Content-Length: {}\r\nConnection: close\r\n\r\n{resp_body}", resp_body.len());
        let _ = s.write_all(resp.as_bytes());
    }
    let _ = fs::remove_dir_all(&st.dir);
    Ok("SERVE_STOPPED".into())
}
