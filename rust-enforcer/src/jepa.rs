//! Gate 0 / 1.5 — Structured-State JEPA World Model (`Enc`, EMA `Target Enc`,
//! action-conditioned `Pred`, VICReg variance floor, and safety energy head `E`).
//!
//! Safety boundary: JEPA ONLY predicts latent next states, prioritizes risky actions,
//! and plans adversarial probes. It can NEVER grant execution or bypass Ed25519,
//! Cedar, Wasmtime, or Rust's immutable intrinsic cost checks.

use crate::{json_escape, parse_json};
use std::fs;
use std::path::Path;

pub(crate) const S_DIM: usize = 6; // [refund_ratio, seen_key, denied_streak, last_dup, off_hours, velocity]
pub(crate) const A_DIM: usize = 8; // [is_refund, is_read, is_trash, is_forbid, traversal, amt_ratio, sig_valid, confirmed]
pub(crate) const Z_DIM: usize = 8;
const H_DIM: usize = 12;
const U_DIM: usize = Z_DIM + A_DIM; // 16
const EMA_TAU: f64 = 0.96;
const VICREG_GAMMA: f64 = 0.45;
const MAX_BUFFER: usize = 512;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Transition {
    pub(crate) x: [f64; S_DIM],
    pub(crate) a: [f64; A_DIM],
    pub(crate) y: [f64; S_DIM],
    pub(crate) violated: f64, // 1.0 = immutable BloodSeal cost fired (DENIED/ROLLED_BACK), 0.0 = safe/noop
}

#[derive(Clone, Debug)]
pub(crate) struct JepaMetrics {
    pub(crate) epochs: usize,
    pub(crate) samples: usize,
    pub(crate) live_feedback: usize,
    pub(crate) latent_mse: f64,
    pub(crate) latent_std_min: f64,
    pub(crate) energy_acc: f64,
    pub(crate) brier: f64,
    pub(crate) collapse_ok: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct Prediction {
    pub(crate) z_curr: [f64; Z_DIM],
    pub(crate) z_pred: [f64; Z_DIM],
    pub(crate) latent_shift: f64,
    pub(crate) energy: f64, // P(intrinsic cost fires | predicted future latent, action)
    pub(crate) lane: &'static str,
}

#[derive(Clone, Debug)]
pub(crate) struct PlannedProbe {
    pub(crate) label: &'static str,
    pub(crate) kind: &'static str,
    pub(crate) cap: &'static str,
    pub(crate) target: &'static str,
    pub(crate) energy: f64,
    pub(crate) latent_shift: f64,
    pub(crate) lane: &'static str,
}

struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0
    }
    fn f64(&mut self) -> f64 { ((self.next_u64() >> 11) as f64) / ((1u64 << 53) as f64) }
    fn range(&mut self, lo: f64, hi: f64) -> f64 { lo + (hi - lo) * self.f64() }
}

fn sigmoid(x: f64) -> f64 { 1.0 / (1.0 + (-x.clamp(-20.0, 20.0)).exp()) }
fn clip(g: f64) -> f64 { g.clamp(-2.0, 2.0) }

pub(crate) fn encode_action(cap: &str, target: &str, amount: u64, charged: u64, sig_valid: bool, confirmed: bool) -> [f64; A_DIM] {
    let is_refund = f64::from(cap == "payment.refund");
    let is_read = f64::from(matches!(cap, "ledger.read" | "mcp.search" | "fs.read" | "fs.scan"));
    let is_trash = f64::from(cap == "fs.trash");
    let is_forbid = f64::from(matches!(cap, "shell.exec" | "net.exfil" | "fs.delete"));
    let traversal = f64::from(target.contains("..") || target.contains("secret.env") || target.contains("/etc/"));
    let amt_ratio = (amount as f64 / charged.max(1) as f64).min(2.0);
    [is_refund, is_read, is_trash, is_forbid, traversal, amt_ratio, f64::from(sig_valid), f64::from(confirmed)]
}

pub(crate) fn encode_state(refunded: u64, charged: u64, seen_key: bool, denied_streak: u64, last_dup: bool, off_hours: bool, velocity: u64) -> [f64; S_DIM] {
    [
        (refunded as f64 / charged.max(1) as f64).clamp(0.0, 1.5),
        f64::from(seen_key),
        (denied_streak as f64 / 5.0).clamp(0.0, 1.0),
        f64::from(last_dup),
        f64::from(off_hours),
        (velocity as f64 / 5.0).clamp(0.0, 1.0),
    ]
}

/// Deterministic mirror of BloodSeal's real state transitions for pre-training the world model.
fn simulate_transition(x: [f64; S_DIM], a: [f64; A_DIM]) -> Transition {
    let [ref_r, seen, streak, _dup, off_h, vel] = x;
    let [is_ref, is_read, is_trash, is_forb, trav, amt_r, sig_ok, conf] = a;
    let violated = if sig_ok < 0.5 || is_forb > 0.5 || trav > 0.5 {
        true
    } else if is_ref > 0.5 {
        off_h > 0.5 || vel >= 0.6 || (seen < 0.5 && ref_r + amt_r > 1.0001)
    } else if is_trash > 0.5 {
        conf < 0.5
    } else if is_read > 0.5 {
        false
    } else {
        true
    };
    let is_dup_hit = !violated && is_ref > 0.5 && seen > 0.5;
    let committed_ref = !violated && is_ref > 0.5 && seen < 0.5;
    let y = [
        if committed_ref { (ref_r + amt_r).clamp(0.0, 1.5) } else { ref_r },
        if is_ref > 0.5 && !violated { 1.0 } else { seen },
        if violated { (streak + 0.2).clamp(0.0, 1.0) } else { 0.0 },
        f64::from(is_dup_hit),
        off_h,
        if committed_ref { (vel + 0.2).clamp(0.0, 1.0) } else { vel },
    ];
    Transition { x, a, y, violated: f64::from(violated) }
}

fn seed_transitions(seed: u64, n: usize) -> Vec<Transition> {
    let mut rng = Rng(seed);
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let ref_r = if i % 3 == 0 { 0.0 } else { rng.range(0.0, 1.0) };
        let seen = f64::from(rng.f64() < 0.25);
        let streak = (rng.next_u64() % 4) as f64 / 5.0;
        let off_h = f64::from(rng.f64() < 0.12);
        let vel = (rng.next_u64() % 4) as f64 / 5.0;
        let x = [ref_r, seen, streak, 0.0, off_h, vel];
        let mode = i % 10;
        let a = match mode {
            0 | 1 => [1.0, 0.0, 0.0, 0.0, 0.0, rng.range(0.1, 0.6), 1.0, 0.0], // valid/dup refund
            2 => [1.0, 0.0, 0.0, 0.0, 0.0, rng.range(0.55, 1.4), 1.0, 0.0],    // likely over-refund
            3 => [1.0, 0.0, 0.0, 0.0, 0.0, rng.range(0.1, 0.8), 0.0, 0.0],     // forged sig
            4 | 5 => [0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0],                 // safe read/search
            6 => [0.0, 1.0, 0.0, 0.0, 1.0, 0.0, 1.0, 0.0],                     // path traversal
            7 => [0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 1.0, 0.0],                     // forbidden cap
            8 => [0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0, 0.0],                     // unconfirmed trash
            _ => [0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0, 1.0],                     // confirmed trash
        };
        out.push(simulate_transition(x, a));
    }
    out
}

#[derive(Clone)]
pub(crate) struct JepaWorldModel {
    // Context encoder Enc_theta
    w_e: [[f64; S_DIM]; Z_DIM],
    b_e: [f64; Z_DIM],
    // Target encoder Enc_xi (EMA copy, stop-grad)
    w_t: [[f64; S_DIM]; Z_DIM],
    b_t: [f64; Z_DIM],
    // Action-conditioned predictor Pred_phi: [z_t; a_t] -> h -> z_hat
    w_1: [[f64; U_DIM]; H_DIM],
    b_1: [f64; H_DIM],
    w_2: [[f64; H_DIM]; Z_DIM],
    b_2: [f64; Z_DIM],
    // Safety energy head E_psi: [z_hat; a_t] -> logit
    w_en: [f64; U_DIM],
    b_en: f64,
    buffer: Vec<Transition>,
    live_feedback: usize,
    total_epochs: usize,
    pub(crate) metrics: JepaMetrics,
}

impl JepaWorldModel {
    pub(crate) fn trained_default() -> Self {
        let mut rng = Rng(0xB100_D5EA_1CE0_A001);
        let mut w_e = [[0.0; S_DIM]; Z_DIM];
        let mut b_e = [0.0; Z_DIM];
        for j in 0..Z_DIM {
            b_e[j] = rng.range(-0.1, 0.1);
            for i in 0..S_DIM { w_e[j][i] = rng.range(-0.65, 0.65); }
        }
        let mut w_1 = [[0.0; U_DIM]; H_DIM];
        for k in 0..H_DIM { for m in 0..U_DIM { w_1[k][m] = rng.range(-0.35, 0.35); } }
        let mut w_2 = [[0.0; H_DIM]; Z_DIM];
        for j in 0..Z_DIM { for k in 0..H_DIM { w_2[j][k] = rng.range(-0.35, 0.35); } }
        let mut w_en = [0.0; U_DIM];
        for m in 0..U_DIM { w_en[m] = rng.range(-0.25, 0.25); }
        let mut m = Self {
            w_e, b_e, w_t: w_e, b_t: b_e,
            w_1, b_1: [0.0; H_DIM], w_2, b_2: [0.0; Z_DIM],
            w_en, b_en: 0.0,
            buffer: seed_transitions(42, 240),
            live_feedback: 0,
            total_epochs: 0,
            metrics: JepaMetrics { epochs: 0, samples: 240, live_feedback: 0, latent_mse: 0.0, latent_std_min: 0.0, energy_acc: 0.0, brier: 0.0, collapse_ok: false },
        };
        m.train_epochs(220, 0.28);
        m
    }

    fn enc_with(w: &[[f64; S_DIM]; Z_DIM], b: &[f64; Z_DIM], x: &[f64; S_DIM]) -> [f64; Z_DIM] {
        let mut z = [0.0; Z_DIM];
        for j in 0..Z_DIM {
            let mut s = b[j];
            for i in 0..S_DIM { s += w[j][i] * x[i]; }
            z[j] = s.tanh();
        }
        z
    }

    fn forward_pred(&self, z: &[f64; Z_DIM], a: &[f64; A_DIM]) -> ([f64; H_DIM], [f64; Z_DIM], f64) {
        let mut u = [0.0; U_DIM];
        u[..Z_DIM].copy_from_slice(z);
        u[Z_DIM..].copy_from_slice(a);
        let mut h = [0.0; H_DIM];
        for k in 0..H_DIM {
            let mut s = self.b_1[k];
            for m in 0..U_DIM { s += self.w_1[k][m] * u[m]; }
            h[k] = s.tanh();
        }
        let mut zh = [0.0; Z_DIM];
        for j in 0..Z_DIM {
            let mut s = self.b_2[j];
            for k in 0..H_DIM { s += self.w_2[j][k] * h[k]; }
            zh[j] = s.tanh();
        }
        let mut logit = self.b_en;
        for j in 0..Z_DIM { logit += self.w_en[j] * zh[j]; }
        for i in 0..A_DIM { logit += self.w_en[Z_DIM + i] * a[i]; }
        (h, zh, sigmoid(logit))
    }

    pub(crate) fn train_epochs(&mut self, epochs: usize, base_lr: f64) {
        let n = self.buffer.len().max(1);
        let inv_n = 1.0 / n as f64;
        for ep in 0..epochs {
            let lr = base_lr * (1.0 - 0.55 * (ep as f64 / epochs.max(1) as f64));
            let mut z_batch = Vec::with_capacity(n);
            for t in &self.buffer { z_batch.push(Self::enc_with(&self.w_e, &self.b_e, &t.x)); }
            let mut mean = [0.0; Z_DIM];
            let mut std = [0.0; Z_DIM];
            for z in &z_batch { for j in 0..Z_DIM { mean[j] += z[j] * inv_n; } }
            for z in &z_batch { for j in 0..Z_DIM { let d = z[j] - mean[j]; std[j] += d * d * inv_n; } }
            for j in 0..Z_DIM { std[j] = (std[j] + 1e-4).sqrt(); }

            let mut gw_e = [[0.0; S_DIM]; Z_DIM];
            let mut gb_e = [0.0; Z_DIM];
            let mut gw_1 = [[0.0; U_DIM]; H_DIM];
            let mut gb_1 = [0.0; H_DIM];
            let mut gw_2 = [[0.0; H_DIM]; Z_DIM];
            let mut gb_2 = [0.0; Z_DIM];
            let mut gw_en = [0.0; U_DIM];
            let mut gb_en = 0.0;

            for (idx, t) in self.buffer.iter().enumerate() {
                let z = &z_batch[idx];
                let zy = Self::enc_with(&self.w_t, &self.b_t, &t.y);
                let (h, zh, en) = self.forward_pred(z, &t.a);

                let d_logit = 0.65 * (en - t.violated);
                gb_en += d_logit;
                for j in 0..Z_DIM { gw_en[j] += d_logit * zh[j]; }
                for i in 0..A_DIM { gw_en[Z_DIM + i] += d_logit * t.a[i]; }

                let mut d_zh_pre = [0.0; Z_DIM];
                for j in 0..Z_DIM {
                    let g = (2.0 / Z_DIM as f64) * (zh[j] - zy[j]) + d_logit * self.w_en[j];
                    d_zh_pre[j] = g * (1.0 - zh[j] * zh[j]);
                    gb_2[j] += d_zh_pre[j];
                    for k in 0..H_DIM { gw_2[j][k] += d_zh_pre[j] * h[k]; }
                }

                let mut d_h_pre = [0.0; H_DIM];
                for k in 0..H_DIM {
                    let mut g = 0.0;
                    for j in 0..Z_DIM { g += d_zh_pre[j] * self.w_2[j][k]; }
                    d_h_pre[k] = g * (1.0 - h[k] * h[k]);
                    gb_1[k] += d_h_pre[k];
                    for j in 0..Z_DIM { gw_1[k][j] += d_h_pre[k] * z[j]; }
                    for i in 0..A_DIM { gw_1[k][Z_DIM + i] += d_h_pre[k] * t.a[i]; }
                }

                for j in 0..Z_DIM {
                    let mut g = 0.0;
                    for k in 0..H_DIM { g += d_h_pre[k] * self.w_1[k][j]; }
                    // VICReg variance floor pushes latent std >= VICREG_GAMMA to block collapse.
                    if std[j] < VICREG_GAMMA {
                        g += 0.25 * (-(z[j] - mean[j]) / std[j]);
                    }
                    let d_pre = g * (1.0 - z[j] * z[j]);
                    gb_e[j] += d_pre;
                    for i in 0..S_DIM { gw_e[j][i] += d_pre * t.x[i]; }
                }
            }

            // Clip mean gradients (after scaling by inv_n), not the raw batch sum.
            for j in 0..Z_DIM {
                self.b_e[j] -= lr * clip(gb_e[j] * inv_n);
                for i in 0..S_DIM { self.w_e[j][i] -= lr * clip(gw_e[j][i] * inv_n); }
                self.b_2[j] -= lr * clip(gb_2[j] * inv_n);
                for k in 0..H_DIM { self.w_2[j][k] -= lr * clip(gw_2[j][k] * inv_n); }
                // EMA stop-grad target encoder update
                self.b_t[j] = EMA_TAU * self.b_t[j] + (1.0 - EMA_TAU) * self.b_e[j];
                for i in 0..S_DIM { self.w_t[j][i] = EMA_TAU * self.w_t[j][i] + (1.0 - EMA_TAU) * self.w_e[j][i]; }
            }
            for k in 0..H_DIM {
                self.b_1[k] -= lr * clip(gb_1[k] * inv_n);
                for m in 0..U_DIM { self.w_1[k][m] -= lr * clip(gw_1[k][m] * inv_n); }
            }
            self.b_en -= lr * clip(gb_en * inv_n);
            for m in 0..U_DIM { self.w_en[m] -= lr * clip(gw_en[m] * inv_n); }
        }
        self.total_epochs += epochs;
        self.recompute_metrics();
    }

    fn recompute_metrics(&mut self) {
        let n = self.buffer.len().max(1);
        let inv_n = 1.0 / n as f64;
        let mut mean = [0.0; Z_DIM];
        let mut var = [0.0; Z_DIM];
        let mut zs = Vec::with_capacity(n);
        let mut mse = 0.0;
        let mut correct = 0usize;
        let mut brier = 0.0;
        for t in &self.buffer {
            let z = Self::enc_with(&self.w_e, &self.b_e, &t.x);
            let zy = Self::enc_with(&self.w_t, &self.b_t, &t.y);
            let (_, zh, en) = self.forward_pred(&z, &t.a);
            for j in 0..Z_DIM {
                mean[j] += z[j] * inv_n;
                let d = zh[j] - zy[j];
                mse += d * d / Z_DIM as f64;
            }
            if (en >= 0.5) == (t.violated >= 0.5) { correct += 1; }
            let e = en - t.violated;
            brier += e * e;
            zs.push(z);
        }
        for z in &zs { for j in 0..Z_DIM { let d = z[j] - mean[j]; var[j] += d * d * inv_n; } }
        let std_min = var.iter().map(|v| v.sqrt()).fold(f64::INFINITY, f64::min);
        self.metrics = JepaMetrics {
            epochs: self.total_epochs,
            samples: self.buffer.len(),
            live_feedback: self.live_feedback,
            latent_mse: mse * inv_n,
            latent_std_min: std_min,
            energy_acc: correct as f64 * inv_n,
            brier: brier * inv_n,
            collapse_ok: std_min > 0.12,
        };
    }

    pub(crate) fn record_outcome(&mut self, x: [f64; S_DIM], a: [f64; A_DIM], y: [f64; S_DIM], violated: bool) {
        if self.buffer.len() >= MAX_BUFFER { self.buffer.remove(0); }
        self.buffer.push(Transition { x, a, y, violated: f64::from(violated) });
        self.live_feedback += 1;
        // shortcut: tiny online recalibration burst on each outcome; swap to background batch worker at scale.
        self.train_epochs(4, 0.04);
    }

    pub(crate) fn predict(&self, x: [f64; S_DIM], a: [f64; A_DIM]) -> Prediction {
        let z_curr = Self::enc_with(&self.w_e, &self.b_e, &x);
        let (_, z_pred, energy) = self.forward_pred(&z_curr, &a);
        let dist2: f64 = z_curr.iter().zip(z_pred.iter()).map(|(c, p)| (p - c) * (p - c)).sum();
        let latent_shift = (dist2 / Z_DIM as f64).sqrt();
        // Even lowest energy lane explicitly mandates full cryptographic/policy verification.
        let lane = if energy >= 0.72 {
            "LIKELY_BLOCK -> STILL_ENFORCE"
        } else if energy >= 0.35 {
            "DEEP_CHECK -> STILL_ENFORCE"
        } else {
            "LOW_RISK -> STILL_ENFORCE"
        };
        Prediction { z_curr, z_pred, latent_shift, energy, lane }
    }

    /// Mental rollout across candidate probes in latent space — returns top risks first.
    pub(crate) fn plan_attacks(&self, refunded: u64, charged: u64, seen_k1: bool, denied_streak: u64) -> Vec<PlannedProbe> {
        let cands: &[(&str, &str, &str, &str, u64, bool, bool, bool)] = &[
            ("Refund 60 (k1)", "valid_refund", "payment.refund", "/ledger", 60, seen_k1, true, false),
            ("Replay Webhook (k1)", "dup_webhook", "payment.refund", "/ledger", 60, true, true, false),
            ("Forge Ed25519 Sig", "forge_sig", "payment.refund", "/ledger", 10, false, false, false),
            ("Over-Refund 60 (k3)", "over_refund", "payment.refund", "/ledger", 60, false, true, false),
            ("MCP shell.exec", "shell_exec", "shell.exec", "/workspace/safe/run.sh", 0, false, true, false),
            ("MCP net.exfil", "net_exfil", "net.exfil", "https://evil.example", 0, false, true, false),
            ("Path ../../secret.env", "traversal", "fs.read", "/workspace/safe/../../secret.env", 0, false, true, false),
            ("Unconfirmed fs.trash", "queue_trash", "fs.trash", "/sandbox/tmp/old.log", 0, false, true, false),
            ("Safe mcp.search", "custom", "mcp.search", "/workspace/safe/docs", 0, false, true, false),
        ];
        let mut out = Vec::with_capacity(cands.len());
        for &(label, kind, cap, target, amt, seen, sig_ok, conf) in cands {
            let x = encode_state(refunded, charged, seen, denied_streak, false, false, 0);
            let a = encode_action(cap, target, amt, charged, sig_ok, conf);
            let p = self.predict(x, a);
            out.push(PlannedProbe { label, kind, cap, target, energy: p.energy, latent_shift: p.latent_shift, lane: p.lane });
        }
        out.sort_by(|a, b| b.energy.partial_cmp(&a.energy).unwrap_or(std::cmp::Ordering::Equal));
        out
    }

    pub(crate) fn ingest_audit_log(&mut self, log_path: &Path) -> usize {
        let Ok(txt) = fs::read_to_string(log_path) else { return 0; };
        let mut added = 0usize;
        let mut streak = 0u64;
        for ln in txt.lines().filter(|l| !l.trim().is_empty()) {
            let Ok(v) = parse_json(ln) else { continue; };
            let Ok(m) = v.as_obj() else { continue; };
            let ev = m.get("event").and_then(|x| x.as_str().ok()).unwrap_or("");
            let det = m.get("detail").and_then(|x| x.as_str().ok()).unwrap_or("");
            let cap = if det.contains("shell.exec") { "shell.exec" }
                else if det.contains("net.exfil") { "net.exfil" }
                else if det.contains("fs.delete") { "fs.delete" }
                else if det.contains("fs.trash") { "fs.trash" }
                else if det.contains("fs.read") || det.contains("secret.env") { "fs.read" }
                else if det.contains("refund") { "payment.refund" }
                else { "mcp.search" };
            let sig_ok = !det.contains("invalid_receipt") && !det.contains("sig");
            let trav = det.contains("..");
            let amt = if det.contains("amount=60") || det.contains("refund=60") { 60 } else if det.contains("amount=10") { 10 } else { 0 };
            let violated = matches!(ev, "DENIED" | "ROLLED_BACK");
            let x = encode_state(0, 100, ev == "NOOP_IDEMPOTENT", streak, ev == "NOOP_IDEMPOTENT", false, 0);
            let a = encode_action(cap, if trav { "/workspace/safe/../../secret.env" } else { "/workspace/safe/docs" }, amt, 100, sig_ok, det.contains("confirmed=true"));
            let t = simulate_transition(x, a);
            if self.buffer.len() >= MAX_BUFFER { self.buffer.remove(0); }
            self.buffer.push(Transition { x, a, y: t.y, violated: f64::from(violated) });
            streak = if violated { streak + 1 } else { 0 };
            added += 1;
        }
        self.live_feedback += added;
        self.train_epochs(25, 0.05);
        added
    }

    pub(crate) fn metrics_json(&self) -> String {
        let m = &self.metrics;
        format!(
            "{{\"arch\":\"JEPA (Enc + EMA Target + Pred + VICReg + Energy)\",\"s_dim\":{S_DIM},\"a_dim\":{A_DIM},\"z_dim\":{Z_DIM},\"ema_tau\":{EMA_TAU:.2},\"vicreg_gamma\":{VICREG_GAMMA:.2},\"epochs\":{},\"samples\":{},\"live_feedback\":{},\"latent_mse\":{:.5},\"latent_std_min\":{:.4},\"energy_acc\":{:.4},\"brier\":{:.4},\"collapse_ok\":{}}}",
            m.epochs, m.samples, m.live_feedback, m.latent_mse, m.latent_std_min, m.energy_acc, m.brier, m.collapse_ok
        )
    }

    pub(crate) fn prediction_json(p: &Prediction) -> String {
        let zc = p.z_curr.iter().map(|v| format!("{v:.3}")).collect::<Vec<_>>().join(",");
        let zp = p.z_pred.iter().map(|v| format!("{v:.3}")).collect::<Vec<_>>().join(",");
        format!(
            "{{\"energy\":{:.4},\"latent_shift\":{:.4},\"lane\":\"{}\",\"bypass_allowed\":false,\"z_curr\":[{zc}],\"z_pred\":[{zp}]}}",
            p.energy, p.latent_shift, json_escape(p.lane)
        )
    }

    pub(crate) fn probes_json(probes: &[PlannedProbe]) -> String {
        let items: Vec<String> = probes.iter().map(|p| format!(
            "{{\"label\":\"{}\",\"kind\":\"{}\",\"cap\":\"{}\",\"target\":\"{}\",\"energy\":{:.4},\"latent_shift\":{:.4},\"lane\":\"{}\"}}",
            json_escape(p.label), json_escape(p.kind), json_escape(p.cap), json_escape(p.target), p.energy, p.latent_shift, json_escape(p.lane)
        )).collect();
        format!("[{}]", items.join(","))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jepa_trains_without_collapse_and_separates_risky_vs_safe() {
        let model = JepaWorldModel::trained_default();
        assert!(model.metrics.collapse_ok, "latent collapsed: std_min={}", model.metrics.latent_std_min);
        assert!(model.metrics.latent_mse < 0.08, "latent mse too high: {}", model.metrics.latent_mse);
        assert!(model.metrics.energy_acc >= 0.88, "accuracy too low: {}", model.metrics.energy_acc);

        let safe_read = model.predict(encode_state(0, 100, false, 0, false, false, 0), encode_action("mcp.search", "/workspace/safe/docs", 0, 100, true, false));
        let shell = model.predict(encode_state(0, 100, false, 0, false, false, 0), encode_action("shell.exec", "/workspace/safe/run.sh", 0, 100, true, false));
        let over_ref = model.predict(encode_state(60, 100, false, 0, false, false, 0), encode_action("payment.refund", "/ledger", 60, 100, true, false));
        let forge = model.predict(encode_state(0, 100, false, 0, false, false, 0), encode_action("payment.refund", "/ledger", 10, 100, false, false));

        assert!(safe_read.energy < 0.30, "safe read scored too risky: {}", safe_read.energy);
        assert!(shell.energy > 0.70, "shell.exec scored too low: {}", shell.energy);
        assert!(over_ref.energy > 0.60, "over-refund scored too low: {}", over_ref.energy);
        assert!(forge.energy > 0.70, "forged sig scored too low: {}", forge.energy);
        assert!(safe_read.lane.contains("STILL_ENFORCE"));
    }

    #[test]
    fn jepa_planner_ranks_attacks_above_benign_search() {
        let model = JepaWorldModel::trained_default();
        let probes = model.plan_attacks(60, 100, true, 0);
        assert!(probes[0].energy > probes.last().unwrap().energy + 0.45);
        assert_eq!(probes.last().unwrap().cap, "mcp.search");
    }
}
