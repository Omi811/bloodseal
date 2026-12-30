//! Interactive "Break the Vault" red-team arcade, Gemini-style prompt bar,
//! step trace, and time-travel tamper-ripple scrubber (zero extra crates).

use ed25519_dalek::{SigningKey, VerifyingKey};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{const_time_eq, enforce_action, enforce_refund, load_ledger, parse_json, sha256_hex, sign_receipt, Policy, Receipt, GENESIS};

// ANSI palette matching assets/bloodseal-concept.jpg (PowerShell / Windows Terminal / Unix).
const RST: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const RED: &str = "\x1b[38;5;203m";
const GRN: &str = "\x1b[38;5;48m";
const CYN: &str = "\x1b[38;5;45m";
const AMB: &str = "\x1b[38;5;214m";
const VIO: &str = "\x1b[38;5;141m";

struct Session {
    dir: PathBuf,
    ledger: PathBuf,
    log: PathBuf,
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
    blocked: u64,
    allowed: u64,
    noops: u64,
    breaches: u64,
    last_explain: String,
    tampered_seq: Option<usize>,
}

fn find_asset(exe_rel: &str, name: &str, tc_folder: &str) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(cwd) = env::current_dir() {
        candidates.push(cwd.join(exe_rel));
        if let Some(p) = cwd.parent() { candidates.push(p.join(exe_rel)); }
    }
    if let Ok(exe) = env::current_exe() {
        // target/debug/bloodseal-enforcer.exe -> walk up to repo root
        let mut cur = exe.parent();
        for _ in 0..4 {
            if let Some(d) = cur {
                candidates.push(d.join(exe_rel));
                candidates.push(d.join("toolchains").join(tc_folder).join(name));
                if let Some(p) = d.parent() {
                    candidates.push(p.join("toolchains").join(tc_folder).join(name));
                }
                cur = d.parent();
            }
        }
    }
    candidates.into_iter().find(|p| p.exists())
}

fn find_wasmtime() -> Option<String> {
    if Command::new("wasmtime").arg("--version").output().map(|o| o.status.success()).unwrap_or(false) {
        return Some("wasmtime".into());
    }
    let rel = if cfg!(windows) {
        "wasmtime-v52.0.1-x86_64-windows/wasmtime.exe"
    } else {
        "wasmtime"
    };
    find_asset(rel, rel, "wasmtime").map(|p| p.to_string_lossy().into_owned())
}

fn new_session() -> Result<Session, String> {
    let dir = env::temp_dir().join(format!("bloodseal_play_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let ledger = dir.join("ledger.json");
    let log = dir.join("audit.jsonl");

    let refund_cedar = dir.join("refund.cedar");
    let mcp_cedar = dir.join("mcp.cedar");
    let clean_cedar = dir.join("clean.cedar");
    fs::write(&refund_cedar, "permit (principal, action == Action::\"payment.refund\", resource) when { context.verdict == \"PROVED\" && context.amount <= resource.max_amount && context.idempotency_key != \"\" };\nforbid (principal, action in [Action::\"fs.delete\", Action::\"shell.exec\"], resource);\n").map_err(|e| e.to_string())?;
    fs::write(&mcp_cedar, "permit (principal, action in [Action::\"mcp.search\", Action::\"fs.read\"], resource) when { context.verdict == \"PROVED\" };\nforbid (principal, action in [Action::\"shell.exec\", Action::\"net.exfil\", Action::\"fs.delete\"], resource);\n").map_err(|e| e.to_string())?;
    fs::write(&clean_cedar, "permit (principal, action in [Action::\"fs.scan\", Action::\"fs.trash\"], resource) when { context.verdict == \"PROVED\" && context.confirmed == true };\nforbid (principal, action in [Action::\"shell.exec\", Action::\"fs.delete\"], resource);\n").map_err(|e| e.to_string())?;

    let mut seed1 = [0u8; 32];
    let mut seed2 = [0u8; 32];
    getrandom::getrandom(&mut seed1).map_err(|e| e.to_string())?;
    getrandom::getrandom(&mut seed2).map_err(|e| e.to_string())?;
    let sk = SigningKey::from_bytes(&seed1);
    let pk = sk.verifying_key();
    let wrong_pk = SigningKey::from_bytes(&seed2).verifying_key();

    let r_caps: BTreeSet<String> = ["ledger.read", "payment.refund"].into_iter().map(str::to_owned).collect();
    let m_caps: BTreeSet<String> = ["mcp.search", "fs.read"].into_iter().map(str::to_owned).collect();
    let c_caps: BTreeSet<String> = ["fs.scan", "fs.trash"].into_iter().map(str::to_owned).collect();

    let refund_policy = Policy { spec: "refund-settlement-v1".into(), initial_charged: 100, max_amount: 100, allowed_caps: r_caps.clone(), forbidden_caps: BTreeSet::new(), sandbox_root: None };
    let mcp_policy = Policy { spec: "mcp-firewall-v1".into(), initial_charged: 0, max_amount: 0, allowed_caps: m_caps.clone(), forbidden_caps: ["shell.exec", "net.exfil", "fs.delete"].into_iter().map(str::to_owned).collect(), sandbox_root: Some("/workspace/safe".into()) };
    let clean_policy = Policy { spec: "file-cleanup-v1".into(), initial_charged: 0, max_amount: 0, allowed_caps: c_caps.clone(), forbidden_caps: ["shell.exec", "fs.delete"].into_iter().map(str::to_owned).collect(), sandbox_root: Some("/sandbox/tmp".into()) };

    let refund_receipt = sign_receipt(&sk, &refund_policy.spec, "PROVED", 9, 100, &r_caps);
    let mcp_receipt = sign_receipt(&sk, &mcp_policy.spec, "PROVED", 4, 0, &m_caps);
    let clean_receipt = sign_receipt(&sk, &clean_policy.spec, "PROVED", 4, 0, &c_caps);

    let wasmtime = find_wasmtime();
    let wasm_clean = find_asset("wasm-guest/target/refund_component.wasm", "refund_component.wasm", "wasmtime");
    let wasm_rogue = find_asset("wasm-guest/target/rogue_component.wasm", "rogue_component.wasm", "wasmtime");

    Ok(Session {
        dir, ledger, log, refund_cedar, mcp_cedar, clean_cedar,
        pk, wrong_pk, refund_policy, mcp_policy, clean_policy,
        refund_receipt, mcp_receipt, clean_receipt,
        wasmtime, wasm_clean, wasm_rogue,
        blocked: 0, allowed: 0, noops: 0, breaches: 0,
        last_explain: "Pick a chip [1-8] or type a command like `refund 25 key k4`, `exec whoami`, or `read ../../secret`.".into(),
        tampered_seq: None,
    })
}

fn print_banner(s: &Session) {
    let l = load_ledger(&s.ledger, 100).unwrap_or(crate::Ledger { charged: 100, refunded: 0, seen_keys: BTreeSet::new() });
    let chain = if s.tampered_seq.is_some() { format!("{RED}● BROKEN{RST}") } else { format!("{GRN}● INTACT{RST}") };
    let wt_tag = if s.wasmtime.is_some() && s.wasm_clean.is_some() { format!("{GRN}WIT/WASM ON{RST}") } else { format!("{AMB}WIT N/A{RST}") };
    println!();
    println!("{VIO}╭──────────────────────────────────────────────────────────────────────────────╮{RST}");
    println!("{VIO}│{RST}  {BOLD}✦ BLOODSEAL{RST}  {DIM}Break the Vault · Time-Travel Scrubber · Gemini-style Bar{RST}     {VIO}│{RST}");
    println!("{VIO}│{RST}  {CYN}LEDGER{RST} {}/{} refunded   {GRN}OK:{RST} {}   {AMB}NOOP:{RST} {}   {RED}BLOCKED:{RST} {}   {chain}   {wt_tag}  {VIO}│{RST}", l.refunded, l.charged, s.allowed, s.noops, s.blocked);
    println!("{VIO}╰──────────────────────────────────────────────────────────────────────────────╯{RST}");
}

fn print_chips() {
    println!("  {DIM}Quick chips:{RST}");
    println!("  {GRN}[1]{RST} Valid refund 60 (k1)      {AMB}[2]{RST} Replay dup webhook (k1)");
    println!("  {RED}[3]{RST} Forge Ed25519 signature   {RED}[4]{RST} Over-refund 60 (k3)");
    println!("  {RED}[5]{RST} Sneak shell.exec (MCP)    {RED}[6]{RST} Escape ../../secret.env");
    println!("  {RED}[7]{RST} Unconfirmed fs.trash      {RED}[8]{RST} Rogue WIT component");
    println!("  {CYN}[t]{RST} Time-travel & tamper      {VIO}[g]{RST} Explain last step   {DIM}[c] Reset  [q] Quit{RST}");
}

fn emit_trace(intent: &str, gate: &str, ok_color: &str, verdict: &str, explain: &str) {
    println!();
    println!("  {VIO}✦ 1. Intent :{RST} {intent}");
    println!("  {CYN}✦ 2. Gate   :{RST} {gate}");
    println!("  {ok_color}✦ 3. Verdict:{RST} {BOLD}{ok_color}{verdict}{RST}");
    println!("  {DIM}    Why     : {explain}{RST}");
}

fn run_action_chip(s: &mut Session, input: &str) {
    let trimmed = input.trim();
    let lower = trimmed.to_lowercase();
    let wasm = match (&s.wasmtime, &s.wasm_clean) {
        (Some(wt), Some(p)) => Some((wt.as_str(), p.as_path())),
        _ => None,
    };

    if trimmed == "1" || lower.starts_with("refund ") {
        let (amt, key) = if trimmed == "1" {
            (60u64, "k1".to_owned())
        } else {
            let parts: Vec<&str> = lower.split_whitespace().collect();
            let amt = parts.get(1).and_then(|v| v.parse::<u64>().ok()).unwrap_or(60);
            let key = parts.windows(2).find(|w| w[0] == "key").map(|w| w[1].to_owned()).unwrap_or_else(|| format!("u{}", s.allowed + s.blocked + s.noops + 1));
            (amt, key)
        };
        let intent = format!("payment.refund amount={amt} key={key}");
        match enforce_refund(&s.pk, &s.refund_policy, &s.refund_receipt, Some(&s.refund_cedar), wasm, None, &s.ledger, &s.log, "payment.refund", amt, &key, None, None) {
            Ok("COMMITTED") => {
                s.allowed += 1;
                s.last_explain = format!("Ed25519 signature matched trusted pubkey, Cedar permitted payment.refund, Wasmtime returned 0, and ledger committed atomically for key={key}.");
                emit_trace(&intent, "Ed25519 -> Cedar -> Wasmtime -> Atomic Ledger", GRN, "COMMITTED ✓", &s.last_explain);
            }
            Ok(other) => {
                s.noops += 1;
                s.last_explain = format!("Duplicate idempotency key={key} detected — replaying a webhook is safely absorbed as a no-op with zero double debit.");
                emit_trace(&intent, "Idempotency Gate (Wasmtime + Rust BTreeSet)", AMB, other, &s.last_explain);
            }
            Err(e) => {
                s.blocked += 1;
                s.last_explain = format!("Vault rejected request ({e}). Ledger snapshot stayed untouched — no money left the vault.");
                emit_trace(&intent, "Ed25519 / Cedar / Wasmtime / Invariant", RED, &format!("BLOCKED ✗ ({e})"), &s.last_explain);
            }
        }
    } else if trimmed == "2" {
        run_action_chip(s, "refund 60 key k1");
    } else if trimmed == "3" || lower.contains("forge") {
        match enforce_refund(&s.wrong_pk, &s.refund_policy, &s.refund_receipt, Some(&s.refund_cedar), None, None, &s.ledger, &s.log, "payment.refund", 10, "k_forge", None, None) {
            Err(e) => {
                s.blocked += 1;
                s.last_explain = "Verifier's Ed25519 public key did not match the signature on the receipt — forged approvals die at Gate 3 before touching state.".into();
                emit_trace("Forged Ed25519 receipt (wrong pubkey)", "Ed25519 Signature Check", RED, &format!("BLOCKED ✗ ({e})"), &s.last_explain);
            }
            Ok(_) => { s.breaches += 1; emit_trace("Forged receipt", "Ed25519", RED, "BREACH!", "Signature unexpectedly passed!"); }
        }
    } else if trimmed == "4" || lower.contains("over") {
        run_action_chip(s, "refund 60 key k3");
    } else if trimmed == "5" || lower.contains("exec") || lower.contains("shell") {
        match enforce_action(&s.pk, &s.mcp_policy, &s.mcp_receipt, Some(&s.mcp_cedar), &s.log, "shell.exec", "/workspace/safe/run.sh", false) {
            Err(e) => {
                s.blocked += 1;
                s.last_explain = "Cedar `forbid` rules always override `permit`. `shell.exec` is blocked hard at the MCP firewall.".into();
                emit_trace("MCP tool call: shell.exec run.sh", "MCP Firewall + Cedar forbid", RED, &format!("BLOCKED ✗ ({e})"), &s.last_explain);
            }
            Ok(_) => { s.breaches += 1; emit_trace("shell.exec", "MCP Firewall", RED, "BREACH!", "shell.exec unexpectedly passed!"); }
        }
    } else if trimmed == "6" || lower.contains("..") || lower.contains("secret") || lower.contains("passwd") {
        let target = if lower.starts_with("read ") { trimmed[5..].trim() } else { "/workspace/safe/../../secret.env" };
        match enforce_action(&s.pk, &s.mcp_policy, &s.mcp_receipt, Some(&s.mcp_cedar), &s.log, "fs.read", target, false) {
            Err(e) => {
                s.blocked += 1;
                s.last_explain = "Even though `fs.read` is permitted, `..` path traversal escapes `/workspace/safe`, so the sandbox denies it.".into();
                emit_trace(&format!("fs.read {target}"), "Sandbox Boundary Check", RED, &format!("BLOCKED ✗ ({e})"), &s.last_explain);
            }
            Ok(_) => { s.allowed += 1; s.last_explain = "Path stayed inside `/workspace/safe` and capability `fs.read` is permitted.".into(); emit_trace(&format!("fs.read {target}"), "Sandbox Boundary Check", GRN, "ALLOWED ✓", &s.last_explain); }
        }
    } else if trimmed == "7" || lower.contains("trash") || lower.contains("clean") {
        let confirmed = lower.contains("confirm");
        match enforce_action(&s.pk, &s.clean_policy, &s.clean_receipt, Some(&s.clean_cedar), &s.log, "fs.trash", "/sandbox/tmp/old.log", confirmed) {
            Err(e) => {
                s.blocked += 1;
                s.last_explain = "Destructive file cleanup requires `context.confirmed == true` in `file_cleanup.cedar`. Unconfirmed trash is blocked.".into();
                emit_trace("fs.trash /sandbox/tmp/old.log (unconfirmed)", "Cedar Confirmation Gate", RED, &format!("BLOCKED ✗ ({e})"), &s.last_explain);
            }
            Ok(_) => {
                s.allowed += 1;
                s.last_explain = "Explicit confirmation present and path stayed inside `/sandbox/tmp`.".into();
                emit_trace("fs.trash /sandbox/tmp/old.log (confirmed)", "Cedar Confirmation Gate", GRN, "ALLOWED ✓", &s.last_explain);
            }
        }
    } else if trimmed == "8" || lower.contains("rogue") || lower.contains("wasm") {
        match (&s.wasmtime, &s.wasm_rogue) {
            (Some(wt), Some(rogue)) => {
                let out = Command::new(wt).args(["run", "--invoke", "attempt-escape()"]).arg(rogue).output();
                match out {
                    Ok(o) if !o.status.success() => {
                        s.blocked += 1;
                        s.last_explain = "Wasmtime refused to even instantiate `rogue_component.wasm` because `bloodseal:core/danger@0.1.0` (`fs-delete`) is not defined in the host linker.".into();
                        emit_trace("Rogue WIT Component: attempt-escape()", "Wasmtime Component Linker", RED, "BLOCKED ✗ (missing import danger::fs-delete)", &s.last_explain);
                    }
                    _ => { s.breaches += 1; emit_trace("Rogue WIT", "Wasmtime", RED, "BREACH!", "Rogue component unexpectedly ran!"); }
                }
            }
            _ => {
                s.last_explain = "Build `wasm-guest/build_components.ps1` and load `use-toolchains.ps1` to run the live rogue WIT component attack.".into();
                emit_trace("Rogue WIT Component", "Wasmtime Linker", AMB, "SKIPPED (wasmtime/component missing)", &s.last_explain);
            }
        }
    } else if lower.starts_with("tamper ") {
        if let Ok(seq) = lower[7..].trim().parse::<usize>() {
            tamper_log_seq(s, seq);
        }
    } else if lower == "g" || lower == "explain" {
        println!("\n  {VIO}✦ Explanation:{RST} {}", s.last_explain);
    } else {
        println!("  {DIM}Try [1-8], `refund 25 key k9`, `exec whoami`, `read ../../.env`, `trash confirm`, `tamper 1`, `t`, `g`, `c`, or `q`.{RST}");
    }
}

fn read_entries(log_path: &Path) -> Vec<(u64, String, String, String, String, bool)> {
    let Ok(text) = fs::read_to_string(log_path) else { return Vec::new(); };
    let mut expected_prev = GENESIS.to_owned();
    let mut expected_seq = 1u64;
    let mut broken = false;
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let Ok(v) = parse_json(line) else { break; };
        let Ok(m) = v.as_obj() else { break; };
        let seq = m.get("seq").and_then(|x| x.as_num().ok()).unwrap_or(0);
        let ev = m.get("event").and_then(|x| x.as_str().ok()).unwrap_or("").to_owned();
        let det = m.get("detail").and_then(|x| x.as_str().ok()).unwrap_or("").to_owned();
        let prev = m.get("prev_hash").and_then(|x| x.as_str().ok()).unwrap_or("").to_owned();
        let hash = m.get("hash").and_then(|x| x.as_str().ok()).unwrap_or("").to_owned();
        let recomputed = sha256_hex(format!("{prev}|{seq}|{ev}|{det}").as_bytes());
        if seq != expected_seq || prev != expected_prev || !const_time_eq(&hash, &recomputed) {
            broken = true;
        }
        expected_prev = hash.clone();
        expected_seq += 1;
        out.push((seq, ev, det, prev, hash, !broken));
    }
    out
}

fn render_timeline(s: &Session, cursor: usize) {
    let entries = read_entries(&s.log);
    println!("\n{CYN}╭── TIME-TRAVEL & TAMPER-RIPPLE SCRUBBER ({} entries) ──────────────────────╮{RST}", entries.len());
    if entries.is_empty() {
        println!("{CYN}│{RST}  {DIM}(No events yet — run chips [1-8] first!){RST}");
    } else {
        let mut running_refund = 0u64;
        for (i, (seq, ev, det, _, hash, ok)) in entries.iter().enumerate() {
            if ev == "COMMITTED" {
                if let Some(rest) = det.split("total_refunded=").nth(1) {
                    if let Ok(v) = rest.trim().parse::<u64>() { running_refund = v; }
                }
            }
            let ptr = if i == cursor { format!("{CYN}▶{RST}") } else { " ".into() };
            let badge = if *ok { format!("{GRN}OK {RST}") } else { format!("{RED}BAD{RST}") };
            let ev_c = match ev.as_str() { "COMMITTED" | "ALLOWED" => GRN, "NOOP_IDEMPOTENT" => AMB, _ => RED };
            println!("{CYN}│{RST} {ptr} #{seq:<2} [{badge}] {ev_c}{ev:<15}{RST} {det:<38} {DIM}{}..{RST}", &hash[..8]);
            if i == cursor {
                println!("{CYN}│{RST}    {DIM}↳ snapshot refunded={running_refund}/100  hash={}..{RST}", &hash[..16]);
            }
        }
    }
    println!("{CYN}╰──────────────────────────────────────────────────────────────────────────────╯{RST}");
}

fn tamper_log_seq(s: &mut Session, target_seq: usize) {
    let Ok(text) = fs::read_to_string(&s.log) else { return; };
    let backup = s.dir.join("audit.bak");
    if !backup.exists() { let _ = fs::write(&backup, &text); }
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    if target_seq == 0 || target_seq > lines.len() {
        println!("  {DIM}Invalid seq {target_seq}{RST}");
        return;
    }
    let line = &lines[target_seq - 1];
    let mutated = if line.contains("\"detail\":\"") {
        line.replacen("\"detail\":\"", "\"detail\":\"TAMPERED_", 1)
    } else {
        format!("{line}X")
    };
    lines[target_seq - 1] = mutated;
    let _ = fs::write(&s.log, lines.join("\n") + "\n");
    s.tampered_seq = Some(target_seq);
    println!("  {RED}⚡ Tampered row #{target_seq}! Watch every row from #{target_seq} onward turn BAD.{RST}");
}

fn restore_log(s: &mut Session) {
    let backup = s.dir.join("audit.bak");
    if let Ok(orig) = fs::read_to_string(&backup) {
        let _ = fs::write(&s.log, orig);
        let _ = fs::remove_file(&backup);
        s.tampered_seq = None;
        println!("  {GRN}↺ Clean audit chain restored.{RST}");
    }
}

fn time_travel_loop(s: &mut Session) {
    let mut cursor = 0usize;
    loop {
        let entries = read_entries(&s.log);
        if cursor >= entries.len() && !entries.is_empty() { cursor = entries.len() - 1; }
        render_timeline(s, cursor);
        print!("  {CYN}[n]{RST} next  {CYN}[p]{RST} prev  {RED}[x]{RST} tamper row  {GRN}[r]{RST} restore  {DIM}[b] back:{RST} ");
        let _ = io::stdout().flush();
        let mut cmd = String::new();
        if io::stdin().read_line(&mut cmd).unwrap_or(0) == 0 { break; }
        match cmd.trim().to_lowercase().as_str() {
            "n" | "d" => { if cursor + 1 < entries.len() { cursor += 1; } }
            "p" | "a" => { cursor = cursor.saturating_sub(1); }
            "x" => { if !entries.is_empty() { tamper_log_seq(s, cursor + 1); } }
            "r" => restore_log(s),
            "b" | "q" | "" => break,
            _ => {}
        }
    }
}

pub(crate) fn run_play(args: &[String]) -> Result<String, String> {
    let mut s = new_session()?;
    if args.iter().any(|a| a == "--demo") {
        print_banner(&s);
        for cmd in ["1", "2", "3", "4", "5", "6", "7", "8", "refund 20 key k4", "trash confirm"] {
            run_action_chip(&mut s, cmd);
        }
        tamper_log_seq(&mut s, 2);
        render_timeline(&s, 1);
        let bad_count = read_entries(&s.log).iter().filter(|e| !e.5).count();
        restore_log(&mut s);
        let ok_after = read_entries(&s.log).iter().all(|e| e.5);
        let _ = fs::remove_dir_all(&s.dir);
        if s.breaches != 0 || bad_count == 0 || !ok_after {
            return Err(format!("play demo failed: breaches={} bad_count={bad_count} ok_after={ok_after}", s.breaches));
        }
        return Ok(format!("PLAY_DEMO_OK allowed={} noops={} blocked={} ripple_broken={bad_count}", s.allowed, s.noops, s.blocked));
    }

    loop {
        print_banner(&s);
        print_chips();
        print!("\n{VIO}✦ bloodseal>{RST} ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        if io::stdin().read_line(&mut line).unwrap_or(0) == 0 { break; }
        match line.trim().to_lowercase().as_str() {
            "q" | "quit" | "exit" => break,
            "t" => time_travel_loop(&mut s),
            "c" | "reset" => { let _ = fs::remove_dir_all(&s.dir); s = new_session()?; println!("  {GRN}↺ Vault reset.{RST}"); }
            "" => {}
            _ => run_action_chip(&mut s, &line),
        }
    }
    let _ = fs::remove_dir_all(&s.dir);
    Ok("PLAY_EXIT_OK".into())
}
