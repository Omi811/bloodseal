//! Phase 3 — Pure-Rust zero-dependency `TJEP` inference engine (`Trace-JEPA`).
//! Verifies SHA-256 checksum before parsing weights, matches PyTorch `GRU` + `GELU`
//! + `LayerNorm` + `pred` + `energy` down to `~1e-5`, and runs in microseconds on CPU.
//!
//! Safety boundary: `TjepModel` ONLY scores risk/energy & shifts. Ed25519, Cedar,
//! Wasmtime, and Rust enforcement remain strictly un-bypassable.

use crate::sha256_bytes;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Instant;

struct Tensor {
    shape: Vec<usize>,
    data: Vec<f32>,
}

struct Emb {
    weight: Vec<f32>,
    rows: usize,
    dim: usize,
}
impl Emb {
    fn get(&self, id: usize, out: &mut [f32]) {
        let r = id.min(self.rows.saturating_sub(1));
        out.copy_from_slice(&self.weight[r * self.dim..(r + 1) * self.dim]);
    }
}

struct Linear {
    w: Vec<f32>,
    b: Vec<f32>,
    in_d: usize,
    out_d: usize,
}
impl Linear {
    fn forward(&self, x: &[f32], out: &mut [f32]) {
        for o in 0..self.out_d {
            let row = &self.w[o * self.in_d..(o + 1) * self.in_d];
            let mut s = self.b[o];
            for i in 0..self.in_d { s += row[i] * x[i]; }
            out[o] = s;
        }
    }
}

struct LayerNorm {
    w: Vec<f32>,
    b: Vec<f32>,
    dim: usize,
}
impl LayerNorm {
    fn forward(&self, x: &[f32], out: &mut [f32]) {
        let mean: f32 = x.iter().sum::<f32>() / self.dim as f32;
        let var: f32 = x.iter().map(|v| (v - mean) * (v - mean)).sum::<f32>() / self.dim as f32;
        let inv = 1.0 / (var + 1e-5).sqrt();
        for i in 0..self.dim { out[i] = (x[i] - mean) * inv * self.w[i] + self.b[i]; }
    }
}

struct GruLayer {
    w_ih: Vec<f32>,
    w_hh: Vec<f32>,
    b_ih: Vec<f32>,
    b_hh: Vec<f32>,
    dim: usize,
}
impl GruLayer {
    fn step(&self, x: &[f32], h: &mut [f32]) {
        let d = self.dim;
        let mut gi = [0.0f32; 192]; // max 3 * 64
        let mut gh = [0.0f32; 192];
        for r in 0..(3 * d) {
            let mut si = self.b_ih[r];
            let mut sh = self.b_hh[r];
            let wi = &self.w_ih[r * d..(r + 1) * d];
            let wh = &self.w_hh[r * d..(r + 1) * d];
            for i in 0..d {
                si += wi[i] * x[i];
                sh += wh[i] * h[i];
            }
            gi[r] = si;
            gh[r] = sh;
        }
        for i in 0..d {
            let r_gate = sigmoid(gi[i] + gh[i]);
            let z_gate = sigmoid(gi[d + i] + gh[d + i]);
            let n_gate = (gi[2 * d + i] + r_gate * gh[2 * d + i]).tanh();
            h[i] = (1.0 - z_gate) * n_gate + z_gate * h[i];
        }
    }
}

struct StepEmb {
    e_cap: Emb, e_tgt: Emb, e_amt: Emb, e_dt: Emb, e_cal: Emb, e_ref: Emb,
    e_out: Option<Emb>,
    proj: Linear,
}
impl StepEmb {
    fn forward(&self, step: &[u8; 8], out: &mut [f32]) {
        let mut x = [0.0f32; 67]; // 16+8+8+8+6+8+7+6
        self.e_cap.get((step[0] as usize).min(9), &mut x[0..16]);
        self.e_tgt.get((step[1] as usize).min(5), &mut x[16..24]);
        self.e_amt.get((step[2] as usize).min(7), &mut x[24..32]);
        self.e_dt.get((step[4] as usize).min(7), &mut x[32..40]);
        self.e_cal.get((step[5] as usize).min(3), &mut x[40..46]);
        self.e_ref.get((step[6] as usize).min(10), &mut x[46..54]);
        for b in 0..7 { x[54 + b] = ((step[3] >> b) & 1) as f32; }
        let len = if let Some(eo) = &self.e_out {
            eo.get((step[7] as usize).min(3), &mut x[61..67]);
            67
        } else { 61 };
        self.proj.forward(&x[..len], out);
        for v in out.iter_mut() { *v = gelu(*v); }
    }
}

#[inline]
fn sigmoid(x: f32) -> f32 { 1.0 / (1.0 + (-x.clamp(-20.0, 20.0)).exp()) }

#[inline]
fn gelu(x: f32) -> f32 {
    // Abramowitz & Stegun 7.1.26 erf approximation (max error ~1.5e-7)
    let z = x * std::f32::consts::FRAC_1_SQRT_2;
    let az = z.abs();
    let t = 1.0 / (1.0 + 0.3275911 * az);
    let y = 1.0 - (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t - 0.284496736) * t + 0.254829592) * t * (-az * az).exp();
    let erf = if z >= 0.0 { y } else { -y };
    0.5 * x * (1.0 + erf)
}

fn take_emb(m: &mut BTreeMap<String, Tensor>, k: &str) -> Result<Emb, String> {
    let t = m.remove(k).ok_or_else(|| format!("missing tensor {k}"))?;
    if t.shape.len() != 2 { return Err(format!("{k} expected 2D")); }
    Ok(Emb { rows: t.shape[0], dim: t.shape[1], weight: t.data })
}
fn take_lin(m: &mut BTreeMap<String, Tensor>, prefix: &str) -> Result<Linear, String> {
    let wt = m.remove(&format!("{prefix}.weight")).ok_or_else(|| format!("missing {prefix}.weight"))?;
    let bt = m.remove(&format!("{prefix}.bias")).ok_or_else(|| format!("missing {prefix}.bias"))?;
    if wt.shape.len() != 2 || bt.shape.len() != 1 || wt.shape[0] != bt.shape[0] {
        return Err(format!("bad linear shape for {prefix}"));
    }
    Ok(Linear { out_d: wt.shape[0], in_d: wt.shape[1], w: wt.data, b: bt.data })
}

pub(crate) struct TjepModel {
    pub(crate) d_model: usize,
    pub(crate) z_dim: usize,
    pub(crate) params: usize,
    ctx_emb: StepEmb,
    gru0: GruLayer,
    gru1: GruLayer,
    ln: LayerNorm,
    head: Linear,
    act_emb: StepEmb,
    hor_emb: Emb,
    pred0: Linear,
    pred1: Linear,
    pred2: Linear,
    en0: Linear,
    en1: Linear,
}

impl TjepModel {
    pub(crate) fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        if raw.len() < 52 || &raw[0..4] != b"TJEP" { return Err("invalid TJEP magic/header".into()); }
        let ver = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        let d_model = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
        let z_dim = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
        let n_tensors = u32::from_le_bytes(raw[16..20].try_into().unwrap()) as usize;
        let expected_sha = &raw[20..52];
        if ver != 1 || d_model > 64 || z_dim > 64 { return Err("unsupported TJEP version/dims".into()); }
        let actual_sha = sha256_bytes(&raw[52..]);
        if actual_sha.as_slice() != expected_sha { return Err("TJEP SHA-256 integrity check failed".into()); }

        let mut pos = 52usize;
        let mut map = BTreeMap::new();
        let mut params = 0usize;
        for _ in 0..n_tensors {
            if pos + 6 > raw.len() { return Err("truncated TJEP tensor header".into()); }
            let nlen = u16::from_le_bytes(raw[pos..pos + 2].try_into().unwrap()) as usize;
            let ndim = u32::from_le_bytes(raw[pos + 2..pos + 6].try_into().unwrap()) as usize;
            pos += 6;
            if pos + nlen + ndim * 4 > raw.len() { return Err("truncated TJEP tensor meta".into()); }
            let name = std::str::from_utf8(&raw[pos..pos + nlen]).map_err(|e| e.to_string())?.to_owned();
            pos += nlen;
            let mut shape = Vec::with_capacity(ndim);
            let mut count = 1usize;
            for _ in 0..ndim {
                let dm = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                count = count.checked_mul(dm).ok_or("shape overflow")?;
                shape.push(dm);
            }
            let nbytes = count * 4;
            if pos + nbytes > raw.len() { return Err("truncated TJEP tensor data".into()); }
            let mut data = Vec::with_capacity(count);
            for chunk in raw[pos..pos + nbytes].chunks_exact(4) {
                data.push(f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
            pos += nbytes;
            params += count;
            map.insert(name, Tensor { shape, data });
        }

        let load_emb = |m: &mut BTreeMap<String, Tensor>, p: &str, has_out: bool| -> Result<StepEmb, String> {
            Ok(StepEmb {
                e_cap: take_emb(m, &format!("{p}.e_cap.weight"))?,
                e_tgt: take_emb(m, &format!("{p}.e_tgt.weight"))?,
                e_amt: take_emb(m, &format!("{p}.e_amt.weight"))?,
                e_dt: take_emb(m, &format!("{p}.e_dt.weight"))?,
                e_cal: take_emb(m, &format!("{p}.e_cal.weight"))?,
                e_ref: take_emb(m, &format!("{p}.e_ref.weight"))?,
                e_out: if has_out { Some(take_emb(m, &format!("{p}.e_out.weight"))?) } else { None },
                proj: take_lin(m, &format!("{p}.proj"))?,
            })
        };
        let load_gru = |m: &mut BTreeMap<String, Tensor>, l: usize| -> Result<GruLayer, String> {
            let ih = m.remove(&format!("ctx_enc.gru.weight_ih_l{l}")).ok_or("missing gru ih")?;
            let hh = m.remove(&format!("ctx_enc.gru.weight_hh_l{l}")).ok_or("missing gru hh")?;
            let bi = m.remove(&format!("ctx_enc.gru.bias_ih_l{l}")).ok_or("missing gru bi")?;
            let bh = m.remove(&format!("ctx_enc.gru.bias_hh_l{l}")).ok_or("missing gru bh")?;
            Ok(GruLayer { dim: hh.shape[1], w_ih: ih.data, w_hh: hh.data, b_ih: bi.data, b_hh: bh.data })
        };
        let ln_w = map.remove("ctx_enc.head.0.weight").ok_or("missing ln w")?;
        let ln_b = map.remove("ctx_enc.head.0.bias").ok_or("missing ln b")?;
        Ok(Self {
            d_model, z_dim, params,
            ctx_emb: load_emb(&mut map, "ctx_enc.emb", true)?,
            gru0: load_gru(&mut map, 0)?,
            gru1: load_gru(&mut map, 1)?,
            ln: LayerNorm { dim: ln_w.shape[0], w: ln_w.data, b: ln_b.data },
            head: take_lin(&mut map, "ctx_enc.head.1")?,
            act_emb: load_emb(&mut map, "act_emb", false)?,
            hor_emb: take_emb(&mut map, "hor_emb.weight")?,
            pred0: take_lin(&mut map, "pred.0")?,
            pred1: take_lin(&mut map, "pred.2")?,
            pred2: take_lin(&mut map, "pred.4")?,
            en0: take_lin(&mut map, "energy.0")?,
            en1: take_lin(&mut map, "energy.2")?,
        })
    }

    fn encode_step(&self, step: &[u8; 8], h0: &mut [f32], h1: &mut [f32], z_out: &mut [f32]) {
        let mut x = [0.0f32; 64];
        let mut ln_o = [0.0f32; 64];
        self.ctx_emb.forward(step, &mut x[..self.d_model]);
        self.gru0.step(&x[..self.d_model], h0);
        self.gru1.step(h0, h1);
        self.ln.forward(h1, &mut ln_o[..self.d_model]);
        self.head.forward(&ln_o[..self.d_model], z_out);
    }

    fn predict_pair(&self, z_src: &[f32], cand: &[u8; 8], horizon_idx: usize) -> (f32, f32) {
        let zd = self.z_dim;
        let ad = self.act_emb.proj.out_d;
        let hd = self.hor_emb.dim;
        let mut inp = [0.0f32; 128];
        inp[..zd].copy_from_slice(z_src);
        self.act_emb.forward(cand, &mut inp[zd..zd + ad]);
        self.hor_emb.get(horizon_idx, &mut inp[zd + ad..zd + ad + hd]);
        let in_len = zd + ad + hd;

        let mut p0 = [0.0f32; 96];
        let mut p1 = [0.0f32; 96];
        let mut z_hat = [0.0f32; 64];
        self.pred0.forward(&inp[..in_len], &mut p0[..self.pred0.out_d]);
        for v in &mut p0[..self.pred0.out_d] { *v = gelu(*v); }
        self.pred1.forward(&p0[..self.pred0.out_d], &mut p1[..self.pred1.out_d]);
        for v in &mut p1[..self.pred1.out_d] { *v = gelu(*v); }
        self.pred2.forward(&p1[..self.pred1.out_d], &mut z_hat[..zd]);

        inp[..zd].copy_from_slice(&z_hat[..zd]);
        let mut e0 = [0.0f32; 48];
        let mut logit = [0.0f32; 1];
        self.en0.forward(&inp[..in_len], &mut e0[..self.en0.out_d]);
        for v in &mut e0[..self.en0.out_d] { *v = gelu(*v); }
        self.en1.forward(&e0[..self.en0.out_d], &mut logit);
        let energy = sigmoid(logit[0]);
        let d2: f32 = z_src.iter().zip(z_hat[..zd].iter()).map(|(a, b)| (b - a) * (b - a)).sum();
        (energy, (d2 / zd as f32).sqrt())
    }

    pub(crate) fn eval_h1(&self, steps: &[[u8; 8]]) -> Vec<f32> {
        let mut h0 = [0.0f32; 64];
        let mut h1 = [0.0f32; 64];
        let mut zs = vec![vec![0.0f32; self.z_dim]; steps.len()];
        for (t, st) in steps.iter().enumerate() {
            self.encode_step(st, &mut h0[..self.d_model], &mut h1[..self.d_model], &mut zs[t]);
        }
        (1..steps.len()).map(|t| self.predict_pair(&zs[t - 1], &steps[t], 0).0).collect()
    }

    pub(crate) fn score_next(&self, history: &[[u8; 8]], cand: [u8; 8]) -> (f32, f32) {
        let mut h0 = [0.0f32; 64];
        let mut h1 = [0.0f32; 64];
        let mut z = [0.0f32; 64];
        if history.is_empty() {
            self.encode_step(&[1, 1, 0, 1, 3, 0, 0, 0], &mut h0[..self.d_model], &mut h1[..self.d_model], &mut z[..self.z_dim]);
        } else {
            for st in history {
                self.encode_step(st, &mut h0[..self.d_model], &mut h1[..self.d_model], &mut z[..self.z_dim]);
            }
        }
        self.predict_pair(&z[..self.z_dim], &cand, 0)
    }

    pub(crate) fn benchmark_us(&self, iters: usize) -> f64 {
        let hist = [[5u8, 0, 2, 1, 1, 1, 1, 0]; 8];
        let cand = [5u8, 0, 2, 1, 1, 1, 2, 0];
        let t0 = Instant::now();
        let mut acc = 0.0f32;
        for _ in 0..iters { acc += self.score_next(&hist, cand).0; }
        let us = t0.elapsed().as_secs_f64() * 1e6 / iters.max(1) as f64;
        std::hint::black_box(acc);
        us
    }
}
