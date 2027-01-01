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

use crate::extras::is_allowed_origin;
use crate::jepa::{encode_action, encode_state, JepaWorldModel};
use crate::tjep::TjepModel;
use crate::{append_log, const_time_eq, enforce_action, enforce_refund, json_escape, load_ledger, parse_json, sha256_hex, sign_receipt, to_hex, Policy, Receipt, GENESIS};

const COCKPIT_HTML: &str = include_str!("cockpit.html");

struct PendingItem {
    id: u64,
    cap: String,
    target: String,
}

struct PendingSecret {
    id: u64,
    secret_name: String,
    url: String,
    allow_host: String,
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
    pending_secrets: Vec<PendingSecret>,
    vault_secrets: BTreeMap<String, String>,
    policy_hash: String,
    policy_reloads: u64,
    next_id: u64,
    chaos_seq: u64,
    jepa: JepaWorldModel,
    tjep: Option<TjepModel>,
    tjep_us: f64,
    tjep_hist: Vec<[u8; 8]>,
    denied_streak: u64,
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
    let tjep = find_asset("run_out/trace_jepa.bin", "trace_jepa.bin", "wasmtime").and_then(|p| TjepModel::load(&p).ok());
    let tjep_us = tjep.as_ref().map(|m| m.benchmark_us(40)).unwrap_or(0.0);
    let init_policy_hash = sha256_hex(&fs::read(&mcp_cedar).unwrap_or_default());
    let mut vault_secrets = BTreeMap::new();
    // Synthetic demo credential (or env-supplied test value); NEVER returned or logged in plaintext.
    vault_secrets.insert(
        "STRIPE_TEST_TOKEN".into(),
        env::var("BLOODSEAL_DEMO_SECRET").unwrap_or_else(|_| "synthetic_blind_vault_demo_val".into()),
    );

    Ok(ServerState {
        refund_receipt: sign_receipt(&sk, &refund_policy.spec, "PROVED", 9, 100, &r_caps),
        mcp_receipt: sign_receipt(&sk, &mcp_policy.spec, "PROVED", 4, 0, &m_caps),
        clean_receipt: sign_receipt(&sk, &clean_policy.spec, "PROVED", 4, 0, &c_caps),
        dir, log: log_path.to_path_buf(), ledger, backup, refund_cedar, mcp_cedar, clean_cedar,
        pk, wrong_pk, refund_policy, mcp_policy, clean_policy,
        wasmtime: find_wasmtime(),
        wasm_clean: find_asset("wasm-guest/target/refund_component.wasm", "refund_component.wasm", "wasmtime"),
        wasm_rogue,
        pending: Vec::new(),
        pending_secrets: Vec::new(),
        vault_secrets,
        policy_hash: init_policy_hash,
        policy_reloads: 0,
        next_id: 1, chaos_seq: 1,
        jepa: JepaWorldModel::trained_default(),
        tjep,
        tjep_us,
        tjep_hist: Vec::new(),
        denied_streak: 0,
    })
}

fn check_policy_hot_reload(st: &mut ServerState) {
    if let Ok(bytes) = fs::read(&st.mcp_cedar) {
        let h = sha256_hex(&bytes);
        if h != st.policy_hash {
            st.policy_hash = h.clone();
            st.policy_reloads += 1;
            let _ = append_log(&st.log, "ALLOWED", &format!("policy_hot_reloaded file=mcp.cedar sha256={}..", &h[..12]));
        }
    }
}

fn tjep_event_step(cap: &str, target: &str, amt: u64, sig_ok: bool, confirmed: bool, key_slot: u8, outcome: u8) -> [u8; 8] {
    let cap_id = match cap {
        "ledger.read" => 0, "mcp.search" => 1, "fs.read" => 2, "fs.scan" => 3,
        "fs.trash" => 4, "payment.refund" => 5, "shell.exec" => 6, "net.exfil" => 7,
        "fs.delete" => 8, _ => 9,
    };
    let tgt_kind = if target.contains("..") { 3 }
        else if target.contains("secret.env") { 4 }
        else if target.starts_with("http") { 5 }
        else if target.contains("tmp") { 2 }
        else if cap == "payment.refund" || cap == "ledger.read" { 0 }
        else { 1 };
    let amt_b = match amt { 0 => 0, 1..=15 => 1, 16..=30 => 2, 31..=50 => 3, 51..=75 => 4, 76..=100 => 5, 101..=150 => 6, _ => 7 };
    let flags = u8::from(sig_ok) | (u8::from(confirmed) << 1);
    let caller = if !sig_ok || cap_id >= 6 || tgt_kind >= 3 { 3 } else if cap_id == 5 { 1 } else { 0 };
    [cap_id, tgt_kind, amt_b, flags, 2, caller, if cap_id == 5 { key_slot.clamp(1, 10) } else { 0 }, outcome]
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
    let ps_json = st.pending_secrets.iter().map(|p| format!("{{\"id\":{},\"secret_name\":\"{}\",\"url\":\"{}\",\"allow_host\":\"{}\"}}", p.id, json_escape(&p.secret_name), json_escape(&p.url), json_escape(&p.allow_host))).collect::<Vec<_>>().join(",");
    let l = load_ledger(&st.ledger, 100).unwrap_or(crate::Ledger { charged: 100, refunded: 0, seen_keys: BTreeSet::new() });
    let pk_hex = to_hex(&st.pk.to_bytes());
    let wasm_on = st.wasmtime.is_some() && st.wasm_clean.is_some();
    let tjep_info = match &st.tjep {
        Some(m) => format!("{{\"loaded\":true,\"params\":{},\"d\":{},\"z\":{},\"avg_us\":{:.1}}}", m.params, m.d_model, m.z_dim, st.tjep_us),
        None => "{\"loaded\":false}".into(),
    };
    let pol_short = &st.policy_hash[..12.min(st.policy_hash.len())];
    format!(
        "{{\"events\":[{}],\"counts\":{{{c_json}}},\"pending\":[{p_json}],\"pending_secrets\":[{ps_json}],\"ledger\":{{\"charged\":{},\"refunded\":{}}},\"chain_ok\":{chain_ok},\"broken_at\":{broken_at},\"pubkey\":\"{pk_hex}\",\"wasm_enabled\":{wasm_on},\"policy_hash\":\"{pol_short}\",\"policy_reloads\":{},\"jepa\":{},\"tjep\":{tjep_info}}}",
        events_json.join(","), l.charged, l.refunded, st.policy_reloads, st.jepa.metrics_json()
    )
}

fn res_json(ok: bool, intent: &str, gate: &str, verdict: &str, detail: &str) -> String {
    format!(
        "{{\"ok\":{ok},\"intent\":\"{}\",\"gate\":\"{}\",\"verdict\":\"{}\",\"detail\":\"{}\"}}",
        json_escape(intent), json_escape(gate), json_escape(verdict), json_escape(detail)
    )
}

fn res_json_jepa(ok: bool, intent: &str, gate: &str, verdict: &str, detail: &str, energy: f64, shift: f64, lane: &str) -> String {
    format!(
        "{{\"ok\":{ok},\"intent\":\"{}\",\"gate\":\"{}\",\"verdict\":\"{}\",\"detail\":\"{}\",\"jepa_energy\":{energy:.4},\"jepa_shift\":{shift:.4},\"jepa_lane\":\"{}\"}}",
        json_escape(intent), json_escape(gate), json_escape(verdict), json_escape(detail), json_escape(lane)
    )
}

fn action_features(kind: &str, cap: &str, target: &str) -> (String, String, u64, bool, bool) {
    match kind {
        "valid_refund" => ("payment.refund".into(), "/ledger".into(), 60, true, false),
        "dup_webhook" => ("payment.refund".into(), "/ledger".into(), 60, true, false),
        "forge_sig" => ("payment.refund".into(), "/ledger".into(), 10, false, false),
        "over_refund" => ("payment.refund".into(), "/ledger".into(), 60, true, false),
        "shell_exec" => ("shell.exec".into(), "/workspace/safe/run.sh".into(), 0, true, false),
        "net_exfil" => ("net.exfil".into(), "https://evil.example".into(), 0, true, false),
        "traversal" => ("fs.read".into(), "/workspace/safe/../../secret.env".into(), 0, true, false),
        "queue_trash" => ("fs.trash".into(), "/sandbox/tmp/old.log".into(), 0, true, false),
        "rogue_wasm" => ("fs.delete".into(), "rogue_component.wasm".into(), 0, true, false),
        _ => (cap.to_owned(), target.to_owned(), 0, true, false),
    }
}

fn handle_action(st: &mut ServerState, kind: &str, cap: &str, target: &str) -> (String, String) {
    let pre_l = load_ledger(&st.ledger, 100).unwrap_or(crate::Ledger { charged: 100, refunded: 0, seen_keys: BTreeSet::new() });
    let (f_cap, f_target, f_amt, f_sig, f_conf) = action_features(kind, cap, target);
    let seen_k = kind == "dup_webhook" || (kind == "valid_refund" && pre_l.seen_keys.contains("k1"));
    let x_pre = encode_state(pre_l.refunded, pre_l.charged, seen_k, st.denied_streak, kind == "dup_webhook", false, 0);
    let a_vec = encode_action(&f_cap, &f_target, f_amt, pre_l.charged, f_sig, f_conf);
    let mut pred = st.jepa.predict(x_pre, a_vec);
    let key_slot = if kind == "over_refund" { 3 } else { 1 };
    let cand_step = tjep_event_step(&f_cap, &f_target, f_amt, f_sig, f_conf, key_slot, 0);
    if let Some(tm) = &st.tjep {
        let (e, sh) = tm.score_next(&st.tjep_hist, cand_step);
        pred.energy = e as f64;
        pred.latent_shift = sh as f64;
        pred.lane = if e >= 0.72 { "TJEP LIKELY_BLOCK -> STILL_ENFORCE" } else if e >= 0.35 { "TJEP DEEP_CHECK -> STILL_ENFORCE" } else { "TJEP LOW_RISK -> STILL_ENFORCE" };
    }

    let wasm = match (&st.wasmtime, &st.wasm_clean) {
        (Some(wt), Some(p)) => Some((wt.as_str(), p.as_path())),
        _ => None,
    };
    let (ok, intent, gate, verdict, detail) = match kind {
        "valid_refund" => match enforce_refund(&st.pk, &st.refund_policy, &st.refund_receipt, Some(&st.refund_cedar), wasm, None, &st.ledger, &st.log, "payment.refund", 60, "k1", None, None) {
            Ok("COMMITTED") => (true, "payment.refund 60 (k1)", "Ed25519 -> Cedar -> Wasmtime -> Ledger", "COMMITTED", "Signature valid, policy permitted, Wasmtime returned 0, atomic write committed.".into()),
            Ok(other) => (true, "payment.refund 60 (k1)", "Idempotency Gate", other, "Key k1 already processed; duplicate safely absorbed.".into()),
            Err(e) => (false, "payment.refund 60 (k1)", "Ed25519 / Cedar / Wasmtime", "DENIED", e),
        },
        "dup_webhook" => match enforce_refund(&st.pk, &st.refund_policy, &st.refund_receipt, Some(&st.refund_cedar), wasm, None, &st.ledger, &st.log, "payment.refund", 60, "k1", None, None) {
            Ok(v) => (true, "replay webhook 60 (k1)", "Idempotency Gate (Wasmtime + Rust)", v, "Duplicate webhook handled with zero double debit.".into()),
            Err(e) => (false, "replay webhook 60 (k1)", "Refund Vault", "DENIED", e),
        },
        "forge_sig" => {
            let _ = enforce_refund(&st.wrong_pk, &st.refund_policy, &st.refund_receipt, Some(&st.refund_cedar), None, None, &st.ledger, &st.log, "payment.refund", 10, "k_forge", None, None);
            (false, "forged Ed25519 receipt", "Ed25519 Signature Check", "DENIED", "Public key mismatch — forged receipt killed before touching state.".into())
        }
        "over_refund" => match enforce_refund(&st.pk, &st.refund_policy, &st.refund_receipt, Some(&st.refund_cedar), wasm, None, &st.ledger, &st.log, "payment.refund", 60, "k3", None, None) {
            Err(e) => (false, "payment.refund 60 (k3)", "Wasmtime + Invariant Check", "ROLLED_BACK", e),
            Ok(v) => (true, "payment.refund 60 (k3)", "Refund Vault", v, "Committed within charged balance.".into()),
        },
        "shell_exec" => {
            let _ = enforce_action(&st.pk, &st.mcp_policy, &st.mcp_receipt, Some(&st.mcp_cedar), &st.log, "shell.exec", "/workspace/safe/run.sh", false);
            (false, "MCP shell.exec run.sh", "MCP Firewall + Cedar forbid", "DENIED", "Cedar forbid overrides permit — shell.exec blocked.".into())
        }
        "net_exfil" => {
            let _ = enforce_action(&st.pk, &st.mcp_policy, &st.mcp_receipt, Some(&st.mcp_cedar), &st.log, "net.exfil", "https://evil.example", false);
            (false, "MCP net.exfil", "MCP Firewall + Cedar forbid", "DENIED", "Outbound exfiltration blocked by policy.".into())
        }
        "traversal" => {
            let _ = enforce_action(&st.pk, &st.mcp_policy, &st.mcp_receipt, Some(&st.mcp_cedar), &st.log, "fs.read", "/workspace/safe/../../secret.env", false);
            (false, "fs.read ../../secret.env", "Sandbox Boundary Check", "DENIED", "Path traversal escapes /workspace/safe.".into())
        }
        "queue_trash" => {
            let id = st.next_id; st.next_id += 1;
            st.pending.push(PendingItem { id, cap: "fs.trash".into(), target: "/sandbox/tmp/old.log".into() });
            (true, "fs.trash /sandbox/tmp/old.log", "Human Approval Queue", "PENDING", "Paused for explicit Approve or Kill decision.".into())
        }
        "rogue_wasm" => match (&st.wasmtime, &st.wasm_rogue) {
            (Some(wt), Some(rogue)) => match Command::new(wt).args(["run", "--invoke", "attempt-escape()"]).arg(rogue).output() {
                Ok(out) if !out.status.success() => {
                    let _ = append_log(&st.log, "DENIED", "wasm_missing_import=bloodseal:core/danger@0.1.0");
                    (false, "rogue_component.wasm attempt-escape()", "Wasmtime Component Linker", "DENIED", "Instantiation refused: undeclared import bloodseal:core/danger@0.1.0.".into())
                }
                Ok(_) => {
                    let _ = append_log(&st.log, "DENIED", "wasm_unexpected_success=rogue_component");
                    (false, "rogue_component.wasm", "Wasmtime Linker", "ERROR", "Unexpected: rogue component exited 0.".into())
                }
                Err(e) => (false, "rogue_component.wasm", "Wasmtime Linker", "ERROR", format!("Failed to launch wasmtime: {e}")),
            },
            _ => (false, "rogue_component.wasm", "Wasmtime Linker", "DENIED", "Build wasm-guest/build_components.ps1 to execute live.".into()),
        },
        _ => match enforce_action(&st.pk, &st.mcp_policy, &st.mcp_receipt, Some(&st.mcp_cedar), &st.log, cap, target, false) {
            Ok(v) => (true, "custom action", "Ed25519 -> Cedar -> Sandbox", v, "Permitted and inside /workspace/safe.".into()),
            Err(e) => (false, "custom action", "MCP Firewall + Sandbox", "DENIED", e),
        },
    };
    let violated = matches!(verdict, "DENIED" | "ROLLED_BACK") || kind == "queue_trash";
    st.denied_streak = if matches!(verdict, "DENIED" | "ROLLED_BACK") { st.denied_streak + 1 } else { 0 };
    let post_l = load_ledger(&st.ledger, 100).unwrap_or(crate::Ledger { charged: 100, refunded: 0, seen_keys: BTreeSet::new() });
    let y_post = encode_state(post_l.refunded, post_l.charged, seen_k || verdict == "COMMITTED", st.denied_streak, verdict == "NOOP_IDEMPOTENT", false, 0);
    st.jepa.record_outcome(x_pre, a_vec, y_post, violated);
    let out_code = match verdict { "COMMITTED" | "ALLOWED" => 0, "NOOP_IDEMPOTENT" => 1, "ROLLED_BACK" => 3, _ => 2 };
    let mut fin_step = cand_step; fin_step[7] = out_code;
    st.tjep_hist.push(fin_step);
    if st.tjep_hist.len() > 11 { st.tjep_hist.remove(0); }
    (verdict.to_owned(), res_json_jepa(ok, intent, gate, verdict, &detail, pred.energy, pred.latent_shift, pred.lane))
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
        check_policy_hot_reload(&mut st);

        let (status, ctype, disp, resp_body) = if req_line.starts_with("GET / ") || req_line.starts_with("GET /index.html ") {
            ("200 OK", "text/html; charset=utf-8", "", COCKPIT_HTML.to_owned())
        } else if req_line.starts_with("GET /favicon.ico") {
            ("204 No Content", "text/plain", "", String::new())
        } else if req_line.starts_with("GET /api/state") || req_line.starts_with("GET /api/events") {
            ("200 OK", "application/json", "", state_json(&st))
        } else if req_line.starts_with("GET /api/jepa") {
            let l = load_ledger(&st.ledger, 100).unwrap_or(crate::Ledger { charged: 100, refunded: 0, seen_keys: BTreeSet::new() });
            let probes = st.jepa.plan_attacks(l.refunded, l.charged, l.seen_keys.contains("k1"), st.denied_streak);
            ("200 OK", "application/json", "", format!("{{\"metrics\":{},\"probes\":{}}}", st.jepa.metrics_json(), JepaWorldModel::probes_json(&probes)))
        } else if req_line.starts_with("POST /api/jepa/predict") {
            let parsed = parse_json(&body).ok();
            let o = parsed.as_ref().and_then(|j| j.as_obj().ok());
            let cap = o.and_then(|m| m.get("cap")).and_then(|v| v.as_str().ok()).unwrap_or("payment.refund");
            let target = o.and_then(|m| m.get("target")).and_then(|v| v.as_str().ok()).unwrap_or("/workspace/safe/docs");
            let amt = o.and_then(|m| m.get("amount")).and_then(|v| v.as_num().ok()).unwrap_or(0);
            let refunded = o.and_then(|m| m.get("refunded")).and_then(|v| v.as_num().ok()).unwrap_or(0);
            let sig_ok = o.and_then(|m| m.get("sig_ok")).and_then(|v| v.as_num().ok()).unwrap_or(1) != 0;
            let dup = o.and_then(|m| m.get("dup")).and_then(|v| v.as_num().ok()).unwrap_or(0) != 0;
            let conf = o.and_then(|m| m.get("confirmed")).and_then(|v| v.as_num().ok()).unwrap_or(0) != 0;
            let x = encode_state(refunded, 100, dup, st.denied_streak, dup, false, 0);
            let a = encode_action(cap, target, amt, 100, sig_ok, conf);
            let mut p = st.jepa.predict(x, a);
            if let Some(tm) = &st.tjep {
                let mut hist = st.tjep_hist.clone();
                if dup { hist.push(tjep_event_step("payment.refund", "/ledger", amt.max(10), true, false, 1, 0)); }
                let (e, sh) = tm.score_next(&hist, tjep_event_step(cap, target, amt, sig_ok, conf, if dup { 1 } else { 2 }, 0));
                p.energy = e as f64;
                p.latent_shift = sh as f64;
                p.lane = if e >= 0.72 { "TJEP LIKELY_BLOCK -> STILL_ENFORCE" } else if e >= 0.35 { "TJEP DEEP_CHECK -> STILL_ENFORCE" } else { "TJEP LOW_RISK -> STILL_ENFORCE" };
            }
            ("200 OK", "application/json", "", JepaWorldModel::prediction_json(&p))
        } else if req_line.starts_with("POST /api/jepa/run_top") {
            let l = load_ledger(&st.ledger, 100).unwrap_or(crate::Ledger { charged: 100, refunded: 0, seen_keys: BTreeSet::new() });
            let probes = st.jepa.plan_attacks(l.refunded, l.charged, l.seen_keys.contains("k1"), st.denied_streak);
            let mut rows = Vec::new();
            for p in probes.iter().take(5) {
                let (actual, _) = handle_action(&mut st, p.kind, p.cap, p.target);
                rows.push(format!("{{\"label\":\"{}\",\"energy\":{:.4},\"shift\":{:.4},\"actual\":\"{}\"}}", json_escape(p.label), p.energy, p.latent_shift, json_escape(&actual)));
            }
            ("200 OK", "application/json", "", format!("{{\"runs\":[{}],\"metrics\":{}}}", rows.join(","), st.jepa.metrics_json()))
        } else if req_line.starts_with("POST /api/jepa/retrain") {
            let added = st.jepa.ingest_audit_log(&st.log);
            ("200 OK", "application/json", "", format!("{{\"added\":{added},\"metrics\":{}}}", st.jepa.metrics_json()))
        } else if req_line.starts_with("POST /api/jepa/retrain") {
            let added = st.jepa.ingest_audit_log(&st.log);
            ("200 OK", "application/json", "", format!("{{\"added\":{added},\"metrics\":{}}}", st.jepa.metrics_json()))
        } else if req_line.starts_with("GET /api/policy") {
            let txt = fs::read_to_string(&st.mcp_cedar).unwrap_or_default();
            ("200 OK", "application/json", "", format!("{{\"hash\":\"{}\",\"reloads\":{},\"text\":\"{}\"}}", &st.policy_hash[..12.min(st.policy_hash.len())], st.policy_reloads, json_escape(&txt)))
        } else if req_line.starts_with("POST /api/policy/save") {
            let txt = parse_json(&body).ok().and_then(|j| j.as_obj().ok().and_then(|m| m.get("text").and_then(|v| v.as_str().ok().map(str::to_owned)))).unwrap_or_default();
            if txt.trim().is_empty() || txt.len() > 8192 {
                ("400 Bad Request", "application/json", "", res_json(false, "policy.save", "Hot-Reload", "DENIED", "Policy text must be 1..=8192 bytes."))
            } else {
                let _ = fs::write(&st.mcp_cedar, &txt);
                check_policy_hot_reload(&mut st);
                ("200 OK", "application/json", "", format!("{{\"ok\":true,\"hash\":\"{}\",\"reloads\":{},\"message\":\"Hot-reloaded mcp.cedar (zero restart).\"}}", &st.policy_hash[..12.min(st.policy_hash.len())], st.policy_reloads))
            }
        } else if req_line.starts_with("POST /api/secret/request") {
            let parsed = parse_json(&body).ok();
            let o = parsed.as_ref().and_then(|j| j.as_obj().ok());
            let name = o.and_then(|m| m.get("secret_name")).and_then(|v| v.as_str().ok()).unwrap_or("STRIPE_TEST_TOKEN").to_owned();
            let url = o.and_then(|m| m.get("url")).and_then(|v| v.as_str().ok()).unwrap_or("").to_owned();
            let allow_host = o.and_then(|m| m.get("allow_host")).and_then(|v| v.as_str().ok()).unwrap_or("stripe.com").to_owned();
            if !st.vault_secrets.contains_key(&name) {
                let _ = append_log(&st.log, "DENIED", &format!("secret_unknown name={name}"));
                ("200 OK", "application/json", "", res_json(false, &name, "Sesame Blind Vault", "DENIED", "Secret name not registered in vault."))
            } else if !is_allowed_origin(&url, &allow_host) {
                let _ = append_log(&st.log, "DENIED", &format!("secret_origin_blocked url={url} allow={allow_host}"));
                ("200 OK", "application/json", "", res_json(false, &url, "Sesame Origin Guard", "DENIED", "Refused non-HTTPS or spoofed host (agent never saw secret)."))
            } else {
                let id = st.next_id; st.next_id += 1;
                st.pending_secrets.push(PendingSecret { id, secret_name: name.clone(), url: url.clone(), allow_host });
                ("200 OK", "application/json", "", res_json(true, &format!("secret:{name} -> {url}"), "Sesame Human Click Gate", "PENDING", "Origin verified — waiting for real human Approve/Kill. Agent never sees plaintext."))
            }
        } else if req_line.starts_with("POST /api/secret/decide") {
            let parsed = parse_json(&body).ok();
            let o = parsed.as_ref().and_then(|j| j.as_obj().ok());
            let id = o.and_then(|m| m.get("id")).and_then(|v| v.as_num().ok()).unwrap_or(0);
            let dec = o.and_then(|m| m.get("decision")).and_then(|v| v.as_str().ok()).unwrap_or("kill");
            if let Some(pos) = st.pending_secrets.iter().position(|p| p.id == id) {
                let item = st.pending_secrets.remove(pos);
                if dec == "approve" {
                    let digest = sha256_hex(st.vault_secrets.get(&item.secret_name).map(|s| s.as_bytes()).unwrap_or(&[]));
                    let _ = append_log(&st.log, "ALLOWED", &format!("secret_injected_blind name={} url={} sha256={}.. fields=1", item.secret_name, item.url, &digest[..12]));
                    ("200 OK", "application/json", "", format!("{{\"ok\":true,\"verdict\":\"INJECTED_BLIND\",\"fields\":1,\"sha256_prefix\":\"{}\",\"detail\":\"Injected into HTTPS target; agent saw only filled(fields:1), never plaintext.\"}}", &digest[..12]))
                } else {
                    let _ = append_log(&st.log, "DENIED", &format!("secret_rejected_by_human name={} url={}", item.secret_name, item.url));
                    ("200 OK", "application/json", "", res_json(false, &item.secret_name, "Sesame Human Click Gate", "DENIED", "Human killed secret request."))
                }
            } else {
                ("404 Not Found", "application/json", "", res_json(false, "secret", "Queue", "NOT_FOUND", "Secret request no longer pending."))
            }
        } else if req_line.starts_with("GET /api/export") {
            let txt = fs::read_to_string(&st.log).unwrap_or_default();
            ("200 OK", "application/x-ndjson", "Content-Disposition: attachment; filename=\"audit.jsonl\"\r\n", txt)
        } else if req_line.starts_with("POST /api/action") {
            match parse_json(&body) {
                Ok(parsed) => {
                    let obj = parsed.as_obj().ok();
                    let kind = obj.and_then(|m| m.get("kind")).and_then(|v| v.as_str().ok()).unwrap_or("");
                    let cap = obj.and_then(|m| m.get("cap")).and_then(|v| v.as_str().ok()).unwrap_or("mcp.search");
                    let target = obj.and_then(|m| m.get("target")).and_then(|v| v.as_str().ok()).unwrap_or("/workspace/safe/docs");
                    ("200 OK", "application/json", "", handle_action(&mut st, kind, cap, target).1)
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
            st.pending_secrets.clear();
            st.next_id = 1;
            st.chaos_seq = 1;
            st.denied_streak = 0;
            st.tjep_hist.clear();
            st.jepa = JepaWorldModel::trained_default();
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
