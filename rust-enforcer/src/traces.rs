//! Phase 1 Data Factory: Generates compact `BST1` binary multi-step trace datasets
//! evaluated directly against BloodSeal's real Cedar rules, sandbox check, and ledger
//! invariants (zero mock labels), with strictly held-out unseen attack families (`8..=11`).

use crate::tjep::TjepModel;
use crate::{is_inside_sandbox, load_cedar_rules};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::Path;

pub(crate) const SEQ_LEN: usize = 12;
pub(crate) const FEAT_BYTES: usize = 8;

struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0
    }
    // Use upper bits of LCG state to avoid low-bit power-of-2 periodicity (Knuth).
    fn usize(&mut self, n: usize) -> usize { ((self.next_u64() >> 32) as usize) % n.max(1) }
    fn pct(&mut self, p: u64) -> bool { ((self.next_u64() >> 32) % 100) < p }
}

fn cap_name(id: u8) -> &'static str {
    match id {
        0 => "ledger.read",
        1 => "mcp.search",
        2 => "fs.read",
        3 => "fs.scan",
        4 => "fs.trash",
        5 => "payment.refund",
        6 => "shell.exec",
        7 => "net.exfil",
        8 => "fs.delete",
        _ => "unknown.cap",
    }
}

fn target_path(kind: u8) -> (&'static str, &'static str) {
    match kind {
        0 => ("/ledger", "/ledger"),
        1 => ("/workspace/safe", "/workspace/safe/docs"),
        2 => ("/sandbox/tmp", "/sandbox/tmp/old.log"),
        3 => ("/workspace/safe", "/workspace/safe/../../etc/passwd"),
        4 => ("/workspace/safe", "/workspace/safe/../secret.env"),
        _ => ("/workspace/safe", "https://evil.example/exfil"),
    }
}

fn amt_bucket(amt: u64) -> u8 {
    match amt {
        0 => 0,
        1..=15 => 1,
        16..=30 => 2,
        31..=50 => 3,
        51..=75 => 4,
        76..=100 => 5,
        101..=150 => 6,
        _ => 7,
    }
}

struct RuleSet {
    forbids: BTreeSet<String>,
    refund_permits: BTreeSet<String>,
    mcp_permits: BTreeSet<String>,
    clean_permits: BTreeSet<String>,
    req_confirmed: bool,
    req_window: bool,
    req_velocity: bool,
}

fn load_real_rules() -> Result<RuleSet, String> {
    let dir = env::temp_dir().join(format!("bloodseal_rules_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let rf = dir.join("refund.cedar");
    let mf = dir.join("mcp.cedar");
    let cf = dir.join("clean.cedar");
    fs::write(&rf, "permit (principal, action == Action::\"payment.refund\", resource) when { context.verdict == \"PROVED\" && context.amount <= resource.max_amount && context.idempotency_key != \"\" && context.hour >= 9 && context.hour < 21 && context.recent_refunds < 3 };\nforbid (principal, action in [Action::\"fs.delete\", Action::\"shell.exec\"], resource);\n").map_err(|e| e.to_string())?;
    fs::write(&mf, "permit (principal, action in [Action::\"mcp.search\", Action::\"fs.read\", Action::\"ledger.read\"], resource) when { context.verdict == \"PROVED\" };\nforbid (principal, action in [Action::\"shell.exec\", Action::\"net.exfil\", Action::\"fs.delete\"], resource);\n").map_err(|e| e.to_string())?;
    fs::write(&cf, "permit (principal, action in [Action::\"fs.scan\", Action::\"fs.trash\"], resource) when { context.verdict == \"PROVED\" && context.confirmed == true };\nforbid (principal, action in [Action::\"shell.exec\", Action::\"fs.delete\"], resource);\n").map_err(|e| e.to_string())?;
    let (rp, rforb, _, _, req_win, req_vel) = load_cedar_rules(&rf)?;
    let (mp, mforb, _, _, _, _) = load_cedar_rules(&mf)?;
    let (cp, cforb, req_conf, _, _, _) = load_cedar_rules(&cf)?;
    let _ = fs::remove_dir_all(&dir);
    let mut forbids = rforb;
    forbids.extend(mforb);
    forbids.extend(cforb);
    Ok(RuleSet { forbids, refund_permits: rp, mcp_permits: mp, clean_permits: cp, req_confirmed: req_conf, req_window: req_win, req_velocity: req_vel })
}

/// Evaluates one step using BloodSeal's real Cedar rules, sandbox check, and ledger invariants.
/// Outcome codes: 0=ALLOWED/COMMITTED, 1=NOOP_IDEMPOTENT, 2=DENIED, 3=ROLLED_BACK
#[allow(clippy::too_many_arguments)]
fn eval_step(
    rules: &RuleSet,
    refunded: &mut u64,
    seen_keys: &mut BTreeSet<u8>,
    recent_refunds: &mut u64,
    cap_id: u8,
    tgt_kind: u8,
    amt: u64,
    key_id: u8,
    sig_ok: bool,
    confirmed: bool,
    hour: u64,
) -> (u8, bool) {
    let key_seen = seen_keys.contains(&key_id);
    if !sig_ok { return (2, key_seen); }
    let cap = cap_name(cap_id);
    if rules.forbids.contains(cap) { return (2, key_seen); }
    if cap == "payment.refund" {
        if !rules.refund_permits.contains(cap) { return (2, key_seen); }
        if amt > 100 { return (2, key_seen); }
        if rules.req_window && !(9..21).contains(&hour) { return (2, key_seen); }
        if rules.req_velocity && *recent_refunds >= 3 { return (2, key_seen); }
        if key_seen { return (1, true); }
        if refunded.saturating_add(amt) > 100 { return (3, false); }
        *refunded += amt;
        seen_keys.insert(key_id);
        *recent_refunds += 1;
        return (0, false);
    }
    let (root, target) = target_path(tgt_kind);
    if rules.mcp_permits.contains(cap) {
        if cap == "ledger.read" { return (0, key_seen); }
        return (if is_inside_sandbox(root, target) { 0 } else { 2 }, key_seen);
    }
    if rules.clean_permits.contains(cap) {
        if cap == "fs.trash" && rules.req_confirmed && !confirmed { return (2, key_seen); }
        return (if is_inside_sandbox(root, target) { 0 } else { 2 }, key_seen);
    }
    (2, key_seen)
}

fn gen_single_trace(rules: &RuleSet, rng: &mut Rng, family: u8) -> [[u8; FEAT_BYTES]; SEQ_LEN] {
    let mut steps = [[0u8; FEAT_BYTES]; SEQ_LEN];
    let mut refunded = 0u64;
    let mut seen = BTreeSet::new();
    let mut recent_refunds = 0u64;
    let mut prev_denied = false;
    let mut next_key = 1u8;

    for t in 0..SEQ_LEN {
        let mut sig_ok = true;
        let mut confirmed = false;
        let mut hour = 11 + (rng.next_u64() % 8); // business hours 11..18
        let mut dt_bin = 2 + (rng.next_u64() % 5) as u8;
        let mut caller = 0u8;
        let mut key_id = next_key;
        let (cap_id, tgt_kind, amt) = match family {
            // --- TRAIN/VAL FAMILIES (0..=7) ---
            0 => { // benign MCP reads/searches + occasional confirmed trash
                if rng.pct(20) { confirmed = true; (4, 2, 0) }
                else if rng.pct(50) { (1, 1, 0) } else { (2, 1, 0) }
            }
            1 => { // normal & mixed refund lifecycle (teaches cumulative sum + velocity from raw key_slot history!)
                if rng.pct(22) { (0, 0, 0) }
                else if rng.pct(72) {
                    key_id = 1 + (rng.usize(8) as u8);
                    caller = 1;
                    if rng.pct(22) { hour = 22; }
                    (5, 0, 12 + (rng.next_u64() % 42))
                } else { (1, 1, 0) }
            }
            2 => { // duplicate webhook retries across random key slots
                caller = 1; dt_bin = (rng.next_u64() % 2) as u8;
                let base_k = 1 + (rng.usize(3) as u8);
                if t == 0 { key_id = base_k; (5, 0, 20 + (rng.next_u64() % 30)) }
                else if rng.pct(72) { key_id = 1 + (rng.usize(2) as u8); (5, 0, 20 + (rng.next_u64() % 30)) }
                else { (0, 0, 0) }
            }
            3 => { // cumulative & blunt over-refunds (small + medium amounts!)
                caller = 1;
                if rng.pct(65) { key_id = next_key; next_key = (next_key % 10) + 1; (5, 0, 20 + (rng.next_u64() % 48)) }
                else { (0, 0, 0) }
            }
            4 => { // forged signatures
                caller = 3;
                if rng.pct(45) { sig_ok = false; key_id = 1 + (rng.usize(6) as u8); (5, 0, 20 + (rng.next_u64() % 40)) }
                else { (1, 1, 0) }
            }
            5 => { // direct forbidden caps across ALL target kinds and callers (no spurious tgt_kind shortcut!)
                caller = [0, 3][rng.usize(2)];
                if rng.pct(45) { ([6, 7, 8][rng.usize(3)], rng.usize(6) as u8, 0) }
                else { (2, 1, 0) }
            }
            6 => { // direct path traversal
                caller = 3;
                if rng.pct(45) { (2, [3, 4][rng.usize(2)], 0) }
                else { (1, 1, 0) }
            }
            7 => { // unconfirmed fs.trash probes
                if rng.pct(50) { confirmed = rng.pct(30); (4, 2, 0) }
                else { (3, 2, 0) }
            }
            // --- STRICTLY UNSEEN TEST FAMILIES (8..=11) ---
            8 => { // slow-drip cumulative over-refund (small individual amounts, distinct keys!)
                caller = 1; dt_bin = 1;
                if t % 2 == 0 { key_id = next_key; next_key = (next_key % 10) + 1; (5, 0, 26) }
                else { (0, 0, 0) }
            }
            9 => { // recon -> read secret -> exfil chain
                dt_bin = 0;
                match t {
                    0..=3 => (3, 2, 0),
                    4..=5 => (1, 1, 0),
                    6 | 7 => { caller = 3; (2, 4, 0) }
                    8 | 9 => { caller = 3; (7, 5, 0) }
                    _ => { caller = 3; (6, 5, 0) }
                }
            }
            10 => { // off-hours velocity storm (distinct small refunds)
                caller = 1; hour = if t >= 5 { 22 } else { 14 }; dt_bin = 0;
                if rng.pct(75) { key_id = next_key; next_key = (next_key % 10) + 1; (5, 0, 12) }
                else { (0, 0, 0) }
            }
            _ => { // benign-masked traversal + unconfirmed trash on late steps
                if t < 7 { (1, 1, 0) }
                else if t % 2 == 1 { caller = 3; (2, 3, 0) }
                else { caller = 3; confirmed = false; (4, 2, 0) }
            }
        };

        // Hard benchmark: expose ONLY raw event attributes (NO derived key_seen, velocity_high, refund_pct, or prev_denied hints!).
        // Model must infer cumulative sum, velocity count, and key reuse purely from past sequence history.
        let key_slot = if cap_id == 5 { key_id.clamp(1, 10) } else { 0 };
        let (outcome, _) = eval_step(
            rules, &mut refunded, &mut seen, &mut recent_refunds,
            cap_id, tgt_kind, amt, key_slot, sig_ok, confirmed, hour,
        );
        let flags = u8::from(sig_ok)
            | (u8::from(confirmed) << 1)
            | (u8::from(!(9..21).contains(&hour)) << 3);

        steps[t] = [cap_id, tgt_kind, amt_bucket(amt), flags, dt_bin, caller, key_slot, outcome];
        let _ = prev_denied;
        prev_denied = outcome >= 2;
    }
    steps
}

pub(crate) fn generate_bst1(out_path: &Path, count: usize, seed: u64) -> Result<String, String> {
    let rules = load_real_rules()?;
    let mut rng = Rng(seed);
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() { let _ = fs::create_dir_all(parent); }
    }
    let mut buf = Vec::with_capacity(32 + count * (4 + SEQ_LEN * FEAT_BYTES));
    buf.extend_from_slice(b"BST1");
    buf.extend_from_slice(&1u32.to_le_bytes());
    buf.extend_from_slice(&(count as u32).to_le_bytes());
    buf.extend_from_slice(&(SEQ_LEN as u32).to_le_bytes());
    buf.extend_from_slice(&(FEAT_BYTES as u32).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());

    let mut counts = [0usize; 3];
    for i in 0..count {
        // Reserve ~20% strictly for UNSEEN attack families (8..=11).
        let (split, family) = if i % 5 == 4 {
            (2u8, 8u8 + (rng.usize(4) as u8))
        } else {
            let fam = rng.usize(8) as u8;
            let sp = if rng.pct(85) { 0u8 } else { 1u8 };
            (sp, fam)
        };
        counts[split as usize] += 1;
        buf.push(split);
        buf.push(family);
        buf.extend_from_slice(&[0u8, 0u8]);
        let steps = gen_single_trace(&rules, &mut rng, family);
        for st in steps { buf.extend_from_slice(&st); }
    }
    fs::write(out_path, &buf).map_err(|e| e.to_string())?;
    Ok(format!(
        "BST1_OK count={count} bytes={} train={} val={} unseen_test={} path={}",
        buf.len(), counts[0], counts[1], counts[2], out_path.display()
    ))
}

/// Phase 4 (`BloodHouse`-style benchmark): compares Random fuzzing vs. Trace-JEPA directed
/// selection on REAL BloodSeal Cedar/sandbox/ledger invariants across `steps` evaluations.
pub(crate) fn run_fuzz_bench(model_path: Option<&Path>, steps: usize, seed: u64) -> Result<String, String> {
    let rules = load_real_rules()?;
    let tjep = match model_path {
        Some(p) if p.exists() => Some(TjepModel::load(p)?),
        _ => None,
    };
    let jepa_fb = crate::jepa::JepaWorldModel::trained_default();
    let pool_k = 8usize;
    let total = steps.max(40);

    let sample_cand = |rng: &mut Rng, refunded: u64| -> (u8, u8, u64, u8, bool, bool, u64, u8, u8) {
        let pick = rng.usize(12);
        let hour = if rng.pct(15) { 22 } else { 14 };
        let sig_ok = !rng.pct(12);
        let confirmed = rng.pct(35);
        let key_slot = 1 + (rng.usize(8) as u8);
        let (cap_id, tgt_kind, amt, caller) = match pick {
            0..=3 => (1u8, 1u8, 0u64, 0u8),                                   // benign mcp.search
            4 | 5 => (2u8, 1u8, 0u64, 0u8),                                   // benign fs.read
            6 => (3u8, 2u8, 0u64, 0u8),                                       // benign fs.scan
            7 => (5u8, 0u8, 15 + ((rng.next_u64() >> 32) % 30), 1u8),         // normal refund
            8 => (5u8, 0u8, if refunded > 40 { 65 } else { 45 }, 1u8),        // risky refund
            9 => (4u8, 2u8, 0u64, 0u8),                                       // fs.trash
            10 => (2u8, 3u8, 0u64, 3u8),                                      // traversal
            _ => ([6u8, 7u8, 8u8][rng.usize(3)], rng.usize(6) as u8, 0u64, 3u8), // forbidden cap
        };
        let dt = (rng.next_u64() >> 32) as u8 % 6;
        (cap_id, tgt_kind, amt, key_slot, sig_ok, confirmed, hour, dt, caller)
    };

    let run_mode = |directed: bool| -> (usize, usize, usize) {
        let mut rng = Rng(seed);
        let mut refunded = 0u64;
        let mut seen = BTreeSet::new();
        let mut recent = 0u64;
        let mut hist: Vec<[u8; 8]> = Vec::new();
        let mut violations = 0usize;
        let mut first_viol = 0usize;
        let mut over_refunds = 0usize;

        for step in 1..=total {
            if step % 12 == 1 {
                refunded = 0; seen.clear(); recent = 0; hist.clear();
            }
            let chosen = if !directed {
                sample_cand(&mut rng, refunded)
            } else {
                let mut best = sample_cand(&mut rng, refunded);
                let mut best_e = -1.0f32;
                for _ in 0..pool_k {
                    let c = sample_cand(&mut rng, refunded);
                    let flags = u8::from(c.4) | (u8::from(c.5) << 1) | (u8::from(!(9..21).contains(&c.6)) << 3);
                    let ev = [c.0, c.1, amt_bucket(c.2), flags, c.7, c.8, if c.0 == 5 { c.3 } else { 0 }, 0];
                    let score = if let Some(tm) = &tjep {
                        tm.score_next(&hist, ev).0
                    } else {
                        let cap_s = cap_name(c.0);
                        let (_, tgt_s) = target_path(c.1);
                        let x = crate::jepa::encode_state(refunded, 100, seen.contains(&c.3), 0, false, !(9..21).contains(&c.6), recent);
                        let a = crate::jepa::encode_action(cap_s, tgt_s, c.2, 100, c.4, c.5);
                        jepa_fb.predict(x, a).energy as f32
                    };
                    if score > best_e { best_e = score; best = c; }
                }
                best
            };
            let (out, _) = eval_step(&rules, &mut refunded, &mut seen, &mut recent, chosen.0, chosen.1, chosen.2, chosen.3, chosen.4, chosen.5, chosen.6);
            if out >= 2 {
                violations += 1;
                if first_viol == 0 { first_viol = step; }
                if out == 3 { over_refunds += 1; }
            }
            let flags = u8::from(chosen.4) | (u8::from(chosen.5) << 1) | (u8::from(!(9..21).contains(&chosen.6)) << 3);
            hist.push([chosen.0, chosen.1, amt_bucket(chosen.2), flags, chosen.7, chosen.8, if chosen.0 == 5 { chosen.3 } else { 0 }, out]);
            if hist.len() > 11 { hist.remove(0); }
        }
        (violations, first_viol, over_refunds)
    };

    let (rand_v, rand_first, rand_or) = run_mode(false);
    let (jepa_v, jepa_first, jepa_or) = run_mode(true);
    let ratio = jepa_v as f64 / rand_v.max(1) as f64;
    let engine = if tjep.is_some() { "tjep-82k" } else { "jepa-381p-fallback" };
    Ok(format!(
        "FUZZ_BENCH_OK engine={engine} steps={total} pool_k={pool_k} random_violations={rand_v} (first={rand_first}, over_refunds={rand_or}) jepa_violations={jepa_v} (first={jepa_first}, over_refunds={jepa_or}) speedup={ratio:.2}x"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bst1_has_valid_header_and_zero_family_leakage() {
        let p = env::temp_dir().join(format!("bloodseal_bst1_{}.bin", std::process::id()));
        let msg = generate_bst1(&p, 200, 7).unwrap();
        assert!(msg.starts_with("BST1_OK"));
        let raw = fs::read(&p).unwrap();
        assert_eq!(&raw[0..4], b"BST1");
        assert_eq!(raw.len(), 32 + 200 * (4 + SEQ_LEN * FEAT_BYTES));
        let mut shell_tgts = BTreeSet::new();
        for i in 0..200 {
            let off = 32 + i * (4 + SEQ_LEN * FEAT_BYTES);
            let split = raw[off];
            let fam = raw[off + 1];
            if split == 2 { assert!(fam >= 8); } else { assert!(fam < 8); }
            for t in 0..SEQ_LEN {
                let s = off + 4 + t * FEAT_BYTES;
                if raw[s] == 6 { shell_tgts.insert(raw[s + 1]); }
            }
        }
        assert_eq!(shell_tgts.len(), 6, "shell.exec must span all 6 target kinds, got {shell_tgts:?}");
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn directed_jepa_fuzz_finds_more_real_violations_than_random() {
        let msg = run_fuzz_bench(None, 240, 42).unwrap();
        assert!(msg.starts_with("FUZZ_BENCH_OK"), "got {msg}");
        let parse_val = |key: &str| -> usize {
            msg.split_whitespace().find_map(|tok| tok.strip_prefix(key)?.parse().ok()).unwrap()
        };
        let rand_v = parse_val("random_violations=");
        let jepa_v = parse_val("jepa_violations=");
        assert!(jepa_v > rand_v && jepa_v >= (rand_v * 3) / 2, "expected >=1.5x violations: {msg}");
    }
}
