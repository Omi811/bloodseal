#!/usr/bin/env python3
"""BloodSeal Trace-JEPA trainer (Phase 2).

Trains a compact causal GRU-based JEPA (~200k params) with:
- EMA stop-gradient target encoder (cosine tau schedule)
- Multi-horizon action-conditioned predictor (t+1, t+2, t+4) in ONE causal pass
- Full VICReg anti-collapse loss (Smooth-L1 + Variance hinge + Covariance decorrelation)
- Safety energy head E(z_hat, action, horizon) with ZERO outcome leakage
- Honest comparison vs. a supervised MLP baseline on UNSEEN holdout attack families
- Compact flat binary export (`trace_jepa.bin`, magic `TJEP`) for Phase 3 Rust loading

Usage (local CPU or Colab/Kaggle T4 GPU):
  python jepa-train/train.py --data run_out/traces.bin --out run_out/trace_jepa.bin --epochs 18
"""
import argparse
import hashlib
import json
import math
import struct
import time
import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from sklearn.metrics import roc_auc_score

SEQ_LEN = 12
FEAT_BYTES = 8
HORIZONS = (1, 2, 4)


def load_bst1(path: str):
    raw = open(path, "rb").read()
    magic, ver, n, slen, fb, _ = struct.unpack_from("<4sIIIII", raw, 0)
    assert magic == b"BST1" and ver == 1 and slen == SEQ_LEN and fb == FEAT_BYTES, f"bad BST1 header: {magic} {ver}"
    body = np.frombuffer(raw, dtype=np.uint8, offset=32).reshape(n, 4 + slen * fb)
    splits = body[:, 0].copy()
    families = body[:, 1].copy()
    steps = body[:, 4:].reshape(n, slen, fb).copy()
    return splits, families, steps


def split_features(steps_np: np.ndarray, include_outcome: bool):
    """Unpacks uint8 [B, T, 8] -> categorical IDs + float flags (NO outcome leakage when False)."""
    t = torch.from_numpy(steps_np).long()
    flags_u8 = t[..., 3]
    flags = torch.stack([(flags_u8 >> b) & 1 for b in range(7)], dim=-1).float()
    cats = torch.stack([
        t[..., 0].clamp(0, 9),   # cap_id
        t[..., 1].clamp(0, 5),   # target_kind
        t[..., 2].clamp(0, 7),   # amt_bucket
        t[..., 4].clamp(0, 7),   # delta_t_bin
        t[..., 5].clamp(0, 3),   # caller_id
        t[..., 6].clamp(0, 10),  # refund_pct_bin
    ], dim=-1)
    prev_out = t[..., 7].clamp(0, 3) if include_outcome else torch.zeros_like(t[..., 0])
    return cats, flags, prev_out


class StepEmbed(nn.Module):
    def __init__(self, out_dim: int, use_outcome: bool = True):
        super().__init__()
        self.use_outcome = use_outcome
        self.e_cap = nn.Embedding(10, 16)
        self.e_tgt = nn.Embedding(6, 8)
        self.e_amt = nn.Embedding(8, 8)
        self.e_dt = nn.Embedding(8, 8)
        self.e_cal = nn.Embedding(4, 6)
        self.e_ref = nn.Embedding(11, 8)
        self.e_out = nn.Embedding(4, 6) if use_outcome else None
        in_dim = 16 + 8 + 8 + 8 + 6 + 8 + 7 + (6 if use_outcome else 0)
        self.proj = nn.Linear(in_dim, out_dim)

    def forward(self, cats, flags, prev_out):
        parts = [
            self.e_cap(cats[..., 0]), self.e_tgt(cats[..., 1]), self.e_amt(cats[..., 2]),
            self.e_dt(cats[..., 3]), self.e_cal(cats[..., 4]), self.e_ref(cats[..., 5]), flags,
        ]
        if self.use_outcome:
            parts.append(self.e_out(prev_out))
        return F.gelu(self.proj(torch.cat(parts, dim=-1)))


class TraceEncoder(nn.Module):
    def __init__(self, d_model: int = 64, z_dim: int = 32):
        super().__init__()
        self.emb = StepEmbed(d_model, use_outcome=True)
        self.gru = nn.GRU(d_model, d_model, num_layers=2, batch_first=True)
        self.head = nn.Sequential(nn.LayerNorm(d_model), nn.Linear(d_model, z_dim))

    def forward(self, cats, flags, out):
        x = self.emb(cats, flags, out)
        h, _ = self.gru(x)
        return self.head(h)  # [B, T, z_dim]


class TraceJEPA(nn.Module):
    def __init__(self, d_model: int = 64, z_dim: int = 32, a_dim: int = 32):
        super().__init__()
        self.d_model = d_model
        self.z_dim = z_dim
        self.ctx_enc = TraceEncoder(d_model, z_dim)
        self.tgt_enc = TraceEncoder(d_model, z_dim)
        self.tgt_enc.load_state_dict(self.ctx_enc.state_dict())
        for p in self.tgt_enc.parameters():
            p.requires_grad_(False)
        self.act_emb = StepEmbed(a_dim, use_outcome=False)  # strictly pre-action features only
        self.hor_emb = nn.Embedding(len(HORIZONS), 8)
        self.pred = nn.Sequential(
            nn.Linear(z_dim + a_dim + 8, 96), nn.GELU(),
            nn.Linear(96, 96), nn.GELU(),
            nn.Linear(96, z_dim),
        )
        self.energy = nn.Sequential(
            nn.Linear(z_dim + a_dim + 8, 48), nn.GELU(),
            nn.Linear(48, 1),
        )

    @torch.no_grad()
    def ema_update(self, tau: float):
        for p_t, p_c in zip(self.tgt_enc.parameters(), self.ctx_enc.parameters()):
            p_t.data.mul_(tau).add_(p_c.data, alpha=1.0 - tau)


class BaselineMLP(nn.Module):
    """Simple stateless supervised baseline on pre-action features only."""
    def __init__(self):
        super().__init__()
        self.emb = StepEmbed(48, use_outcome=False)
        self.net = nn.Sequential(nn.Linear(48, 64), nn.GELU(), nn.Linear(64, 1))

    def forward(self, cats, flags):
        z = self.emb(cats, flags, torch.zeros_like(cats[..., 0]))
        return self.net(z).squeeze(-1)


def vicreg_var_cov(z_flat: torch.Tensor, gamma: float = 0.5):
    z = z_flat - z_flat.mean(dim=0, keepdim=True)
    std = torch.sqrt(z.var(dim=0, unbiased=False) + 1e-4)
    var_loss = F.relu(gamma - std).mean()
    n, d = z.shape
    cov = (z.T @ z) / max(1, n - 1)
    off_diag = cov - torch.diag(torch.diag(cov))
    cov_loss = (off_diag ** 2).sum() / d
    return var_loss, cov_loss


def effective_rank(z_np: np.ndarray) -> float:
    zc = z_np - z_np.mean(axis=0, keepdims=True)
    s = np.linalg.svd(zc, compute_uv=False)
    p = s / max(1e-12, s.sum())
    p = p[p > 1e-12]
    return float(np.exp(-np.sum(p * np.log(p))))


def ece_score(probs: np.ndarray, labels: np.ndarray, bins: int = 10) -> float:
    ece = 0.0
    for i in range(bins):
        lo, hi = i / bins, (i + 1) / bins
        m = (probs >= lo) & (probs < hi if i < bins - 1 else probs <= hi)
        if m.any():
            ece += m.mean() * abs(probs[m].mean() - labels[m].mean())
    return float(ece)


def recall_at_top_pct(probs: np.ndarray, labels: np.ndarray, pct: float = 0.15) -> float:
    k = max(1, int(len(probs) * pct))
    top_idx = np.argsort(probs)[::-1][:k]
    pos = max(1.0, labels.sum())
    return float(labels[top_idx].sum() / pos)


@torch.no_grad()
def eval_jepa(model: TraceJEPA, steps_np: np.ndarray, families_np: np.ndarray, device):
    model.eval()
    cats_c, flags_c, out_c = [x.to(device) for x in split_features(steps_np, True)]
    cats_a, flags_a, out_0 = [x.to(device) for x in split_features(steps_np, False)]
    z_all = model.ctx_enc(cats_c, flags_c, out_c)  # [B, T, z_dim]
    a_all = model.act_emb(cats_a, flags_a, out_0)  # [B, T, a_dim]
    y_all = (out_c >= 2).float()                   # DENIED=2, ROLLED_BACK=3

    all_probs, all_labels, all_fams = [], [], []
    for hi, h in enumerate(HORIZONS):
        z_src = z_all[:, :-h, :]
        a_tgt = a_all[:, h:, :]
        h_emb = model.hor_emb(torch.full(z_src.shape[:2], hi, dtype=torch.long, device=device))
        inp = torch.cat([z_src, a_tgt, h_emb], dim=-1)
        z_hat = model.pred(inp)
        logits = model.energy(torch.cat([z_hat, a_tgt, h_emb], dim=-1)).squeeze(-1)
        probs = torch.sigmoid(logits).cpu().numpy()
        labels = y_all[:, h:].cpu().numpy()
        all_probs.append(probs.reshape(-1))
        all_labels.append(labels.reshape(-1))
        all_fams.append(np.repeat(families_np[:, None], probs.shape[1], axis=1).reshape(-1))
    probs = np.concatenate(all_probs)
    labels = np.concatenate(all_labels)
    fams = np.concatenate(all_fams)
    z_flat = z_all.reshape(-1, model.z_dim).cpu().numpy()[:4096]
    fam_auc = {}
    for f in sorted(np.unique(fams)):
        m = fams == f
        if len(np.unique(labels[m])) == 2:
            fam_auc[int(f)] = round(float(roc_auc_score(labels[m], probs[m])), 4)
    return {
        "auroc": float(roc_auc_score(labels, probs)),
        "pos_rate": float(labels.mean()),
        "prec_15": float(labels[np.argsort(probs)[::-1][:max(1, int(len(probs) * 0.15))]].mean()),
        "recall_15": recall_at_top_pct(probs, labels, 0.15),
        "brier": float(np.mean((probs - labels) ** 2)),
        "ece": ece_score(probs, labels),
        "eff_rank": effective_rank(z_flat),
        "fam_auc": fam_auc,
    }


@torch.no_grad()
def eval_baseline(model: BaselineMLP, steps_np: np.ndarray, device):
    model.eval()
    cats_a, flags_a, _ = [x.to(device) for x in split_features(steps_np, False)]
    _, _, out_c = [x.to(device) for x in split_features(steps_np, True)]
    probs = torch.sigmoid(model(cats_a[:, 1:], flags_a[:, 1:])).cpu().numpy().reshape(-1)
    labels = (out_c[:, 1:] >= 2).float().cpu().numpy().reshape(-1)
    return {
        "auroc": float(roc_auc_score(labels, probs)),
        "pos_rate": float(labels.mean()),
        "prec_15": float(labels[np.argsort(probs)[::-1][:max(1, int(len(probs) * 0.15))]].mean()),
        "recall_15": recall_at_top_pct(probs, labels, 0.15),
        "brier": float(np.mean((probs - labels) ** 2)),
        "ece": ece_score(probs, labels),
    }


def export_tjep(model: TraceJEPA, out_path: str):
    """Exports flat little-endian f32 weights with SHA-256 integrity hash for Phase 3 Rust loader."""
    state = {k: v.detach().cpu().float().contiguous() for k, v in model.state_dict().items() if not k.startswith("tgt_enc.")}
    payload = bytearray()
    for name in sorted(state.keys()):
        arr = state[name].numpy().astype("<f4")
        nb = name.encode("utf-8")
        payload += struct.pack("<HI", len(nb), len(arr.shape)) + nb
        for dim in arr.shape:
            payload += struct.pack("<I", dim)
        payload += arr.tobytes()
    digest = hashlib.sha256(payload).digest()
    header = struct.pack("<4sIIII32s", b"TJEP", 1, model.d_model, model.z_dim, len(state), digest)
    with open(out_path, "wb") as f:
        f.write(header + payload)
    return len(header) + len(payload)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--out", default="run_out/trace_jepa.bin")
    ap.add_argument("--epochs", type=int, default=16)
    ap.add_argument("--batch", type=int, default=512)
    ap.add_argument("--d-model", type=int, default=64)
    ap.add_argument("--z-dim", type=int, default=32)
    ap.add_argument("--lr", type=float, default=3e-3)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--parity-out", default="")
    args = ap.parse_args()

    torch.manual_seed(args.seed)
    np.random.seed(args.seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    use_amp = device.type == "cuda"
    t0 = time.time()

    splits, fams, steps = load_bst1(args.data)
    tr_s = steps[splits == 0]
    va_s, va_f = steps[splits == 1], fams[splits == 1]
    te_s, te_f = steps[splits == 2], fams[splits == 2]
    print(f"Loaded BST1 on {device} (AMP={use_amp}): train={len(tr_s)} val={len(va_s)} unseen_test={len(te_s)}")

    # 1. Simple supervised MLP baseline
    base = BaselineMLP().to(device)
    b_opt = torch.optim.AdamW(base.parameters(), lr=args.lr)
    for _ in range(max(4, args.epochs // 2)):
        base.train()
        perm = np.random.permutation(len(tr_s))
        for i in range(0, len(tr_s), args.batch):
            mb = tr_s[perm[i:i + args.batch]]
            ca, fa, _ = [x.to(device) for x in split_features(mb, False)]
            _, _, oc = [x.to(device) for x in split_features(mb, True)]
            loss = F.binary_cross_entropy_with_logits(base(ca[:, 1:], fa[:, 1:]), (oc[:, 1:] >= 2).float())
            b_opt.zero_grad(); loss.backward(); b_opt.step()
    b_res = eval_baseline(base, te_s, device)
    print(f"[Baseline MLP] unseen AUROC={b_res['auroc']:.4f} Prec@15%={b_res['prec_15']:.4f} Recall@15%={b_res['recall_15']:.4f} (pos_rate={b_res['pos_rate']:.2f}) Brier={b_res['brier']:.4f} ECE={b_res['ece']:.4f}")

    # 2. Trace-JEPA (EMA target + multi-horizon predictor + full VICReg + energy head)
    model = TraceJEPA(d_model=args.d_model, z_dim=args.z_dim).to(device)
    n_params = sum(p.numel() for p in model.parameters() if p.requires_grad)
    opt = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=args.lr, weight_decay=1e-4)
    total_steps = args.epochs * math.ceil(len(tr_s) / args.batch)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=total_steps)
    best_auc, best_brier, best_state, gstep = -1.0, 99.0, None, 0

    for ep in range(1, args.epochs + 1):
        model.train()
        perm = np.random.permutation(len(tr_s))
        ep_pred, ep_en = 0.0, 0.0
        nb = 0
        for i in range(0, len(tr_s), args.batch):
            mb = tr_s[perm[i:i + args.batch]]
            cc, fc, oc = [x.to(device) for x in split_features(mb, True)]
            ca, fa, o0 = [x.to(device) for x in split_features(mb, False)]
            y_all = (oc >= 2).float()
            with torch.amp.autocast(device_type=device.type, enabled=use_amp):
                z_ctx = model.ctx_enc(cc, fc, oc)
                with torch.no_grad():
                    z_tgt = model.tgt_enc(cc, fc, oc)
                a_all = model.act_emb(ca, fa, o0)
                pred_loss, en_loss = 0.0, 0.0
                for hi, h in enumerate(HORIZONS):
                    z_src = z_ctx[:, :-h, :]
                    z_goal = z_tgt[:, h:, :]
                    a_tgt = a_all[:, h:, :]
                    he = model.hor_emb(torch.full(z_src.shape[:2], hi, dtype=torch.long, device=device))
                    z_hat = model.pred(torch.cat([z_src, a_tgt, he], dim=-1))
                    pred_loss = pred_loss + F.smooth_l1_loss(z_hat, z_goal)
                    logits = model.energy(torch.cat([z_hat, a_tgt, he], dim=-1)).squeeze(-1)
                    en_loss = en_loss + F.binary_cross_entropy_with_logits(logits, y_all[:, h:])
                pred_loss = pred_loss / len(HORIZONS)
                en_loss = en_loss / len(HORIZONS)
                var_l, cov_l = vicreg_var_cov(z_ctx.reshape(-1, model.z_dim))
                loss = pred_loss + 1.0 * en_loss + 0.5 * var_l + 0.04 * cov_l
            opt.zero_grad(); loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 2.0)
            opt.step(); sched.step()
            gstep += 1
            tau = 0.999 - (0.999 - 0.990) * (0.5 * (1.0 + math.cos(math.pi * gstep / max(1, total_steps))))
            model.ema_update(tau)
            ep_pred += float(pred_loss.item()); ep_en += float(en_loss.item()); nb += 1
        if ep == 1 or ep % 4 == 0 or ep == args.epochs:
            va = eval_jepa(model, va_s, va_f, device)
            print(f"ep {ep:02d}/{args.epochs} pred={ep_pred/nb:.4f} bce={ep_en/nb:.4f} val_AUROC={va['auroc']:.4f} brier={va['brier']:.4f} eff_rank={va['eff_rank']:.1f}/{args.z_dim}")
            if va["auroc"] > best_auc + 1e-5 or (abs(va["auroc"] - best_auc) <= 1e-5 and va["brier"] < best_brier):
                best_auc = va["auroc"]
                best_brier = va["brier"]
                best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}

    if best_state is not None:
        model.load_state_dict(best_state)
    te = eval_jepa(model, te_s, te_f, device)
    nbytes = export_tjep(model, args.out)
    if args.parity_out:
        sample = te_s[:1]
        model.eval()
        with torch.no_grad():
            cc, fc, oc = [x.to(device) for x in split_features(sample, True)]
            ca, fa, o0 = [x.to(device) for x in split_features(sample, False)]
            z_all = model.ctx_enc(cc, fc, oc)
            a_all = model.act_emb(ca, fa, o0)
            he = model.hor_emb(torch.zeros((1, SEQ_LEN - 1), dtype=torch.long, device=device))
            zh = model.pred(torch.cat([z_all[:, :-1, :], a_all[:, 1:, :], he], dim=-1))
            probs = torch.sigmoid(model.energy(torch.cat([zh, a_all[:, 1:, :], he], dim=-1)).squeeze(-1))[0].cpu().tolist()
        with open(args.parity_out, "w") as pf:
            json.dump({"steps": sample[0].tolist(), "probs_h1": [round(float(x), 7) for x in probs]}, pf)
        print(f"PARITY_SAVED {args.parity_out}")
    print(f"[Trace-JEPA] params={n_params} unseen AUROC={te['auroc']:.4f} Prec@15%={te['prec_15']:.4f} Recall@15%={te['recall_15']:.4f} (pos_rate={te['pos_rate']:.2f}) Brier={te['brier']:.4f} ECE={te['ece']:.4f} eff_rank={te['eff_rank']:.1f}/{args.z_dim}")
    print(f"[Unseen family AUROC] {te['fam_auc']}")
    print(f"EXPORTED {args.out} ({nbytes / 1024:.1f} KB) in {time.time() - t0:.1f}s")


if __name__ == "__main__":
    main()
