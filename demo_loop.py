"""BloodSeal v0.3 end-to-end loop:
  Gate 1 (proposer.py: Gemini Helium / OpenAI-compat / offline demo)
  -> Gate 2 (finite BFS model verifier + cap/amount policy check)
  -> HMAC-SHA256 signed receipt
  -> Gate 3a (WIT Component Model check via wasm-tools + Wasmtime 52 sandbox)
  -> Gate 3b (real compiled rust-enforcer binary)
  -> SQLite audit.db queried with queries/audit.sql

Usage:
  py demo_loop.py                  # auto-uses Gemini Helium if GEMINI_API_KEY is set, else offline demo
  py demo_loop.py --live           # require live LLM endpoint
  py demo_loop.py --live --inject-bug  # start with buggy draft so LLM self-heals from counterexample
  py demo_loop.py --offline        # force deterministic offline proposer
  py demo_loop.py --out ./run_out  # persist receipt.json, ledger.json, audit.jsonl, audit.db
"""

import argparse
from collections import deque
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile

import proposer

ROOT = Path(__file__).resolve().parent
RUST_BIN = ROOT / "rust-enforcer" / "target" / "debug" / ("bloodseal-enforcer.exe" if os.name == "nt" else "bloodseal-enforcer")
WASM_CLEAN = ROOT / "wasm-guest" / "target" / "refund_component.wasm"
WASM_ROGUE = ROOT / "wasm-guest" / "target" / "rogue_component.wasm"
WIT_FILE = ROOT / "contracts" / "bloodseal.wit"
AUDIT_SQL = ROOT / "queries" / "audit.sql"


def find_tool(name: str, folder: str) -> str | None:
    on_path = shutil.which(name)
    if on_path:
        return on_path
    bundled = ROOT.parent / "toolchains" / folder
    if bundled.exists():
        hit = next(bundled.rglob(f"{name}.exe" if os.name == "nt" else name), None)
        return str(hit) if hit else None
    return None


def verify_wasm_sandbox() -> None:
    wt = find_tool("wasmtime", "wasmtime")
    wtools = find_tool("wasm-tools", "wasm-tools")
    if not wt or not wtools or not WASM_CLEAN.exists() or not WASM_ROGUE.exists():
        print("[WIT/Wasmtime Sandbox] skipped (run wasm-guest/build_components.ps1 to enable)")
        return

    # 1. Static WIT world conformance (`bloodseal:core/refund-policy@0.1.0`, zero imports allowed).
    clean_chk = subprocess.run([wtools, "component", "targets", str(WIT_FILE), "--world", "refund-policy", str(WASM_CLEAN)], capture_output=True, text=True)
    print(f"[WIT targets] clean vs refund-policy -> rc={clean_chk.returncode} {'OK' if clean_chk.returncode == 0 else clean_chk.stderr.strip()}")
    assert clean_chk.returncode == 0

    rogue_chk = subprocess.run([wtools, "component", "targets", str(WIT_FILE), "--world", "refund-policy", str(WASM_ROGUE)], capture_output=True, text=True)
    rogue_reason = (rogue_chk.stderr or rogue_chk.stdout).strip().splitlines()[-1]
    print(f"[WIT targets] rogue vs refund-policy -> rc={rogue_chk.returncode} {rogue_reason}")
    assert rogue_chk.returncode != 0 and "bloodseal:core/danger@0.1.0" in (rogue_chk.stderr + rogue_chk.stdout)

    # 2. Runtime Wasmtime Component execution + link-time capability rejection.
    checks = [
        ("clean commit", "decide-refund(100, 0, 0, 0, 60)", "0"),
        ("clean dup noop", "decide-refund(100, 60, 1, 0, 60)", "1"),
        ("clean over-refund", "decide-refund(100, 60, 1, 1, 60)", "2"),
    ]
    for label, call_expr, want in checks:
        proc = subprocess.run([wt, "run", "--invoke", call_expr, str(WASM_CLEAN)], capture_output=True, text=True)
        got = proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else ""
        print(f"[Wasmtime Component] {label} -> rc={proc.returncode} result={got}")
        assert proc.returncode == 0 and got == want, f"wasm check {label} failed: rc={proc.returncode} out={proc.stdout} err={proc.stderr}"

    rogue = subprocess.run([wt, "run", "--invoke", "attempt-escape()", str(WASM_ROGUE)], capture_output=True, text=True)
    detail = (rogue.stderr or rogue.stdout).strip().splitlines()[0]
    print(f"[Wasmtime Component] rogue attempt-escape() -> rc={rogue.returncode} {detail}")
    assert rogue.returncode != 0 and "bloodseal:core/danger@0.1.0" in (rogue.stderr + rogue.stdout)


def receipt_hmac(hmac_key: str, spec: str, verdict: str, states: int, max_amount: int, caps: list[str]) -> str:
    msg = f"{spec}|{verdict}|{states}|{max_amount}|{','.join(sorted(caps))}".encode("utf-8")
    return hmac.new(hmac_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()


# --- Gate 2: Finite model checker + policy gate (mirrors blood-verifier/src/main.blood) ---
def step_refund(state: tuple[int, int, int, int], act: tuple[str, int, int], enforce_idem: bool):
    charged, refunded, seen_keys, pending_retry = state
    kind, bit, amount = act
    if kind == "timeout":
        next_s = step_refund(state, ("refund", bit, amount), enforce_idem)
        return (next_s[0], next_s[1], next_s[2], next_s[3] | (1 << bit))
    if enforce_idem and bool(seen_keys & (1 << bit)):
        return state
    ok = (refunded + amount <= charged) if enforce_idem else (amount <= charged)
    if not ok:
        return state
    return (charged, refunded + amount, seen_keys | (1 << bit), pending_retry & ~(1 << bit))


def verify_proposal(policy: dict, proposal: dict) -> dict:
    extra_caps = sorted(set(proposal["declared_caps"]) - set(policy["allowed_caps"]))
    if extra_caps:
        return {"verdict": "VIOLATED", "failure": "undeclared-cap", "counterexample": extra_caps, "states_checked": 0}
    if proposal["max_amount"] > policy["max_amount"]:
        return {"verdict": "VIOLATED", "failure": "over-max-amount", "counterexample": [proposal["max_amount"]], "states_checked": 0}
    if proposal["spec"] != policy["spec"]:
        return {"verdict": "VIOLATED", "failure": "spec-mismatch", "counterexample": [proposal["spec"]], "states_checked": 0}

    initial_charged = policy["initial_charged"]
    enforce_idem = proposal["enforce_idempotency"]
    half = initial_charged // 2
    start = (initial_charged, 0, 0, 0)
    queue: deque[tuple[tuple[int, int, int, int], list[str]]] = deque([(start, [])])
    visited = {start}
    while queue:
        state, trace = queue.popleft()
        charged, refunded, seen_keys, pending_retry = state
        if refunded > charged:
            return {
                "verdict": "VIOLATED",
                "failure": "over-refund",
                "states_checked": len(visited),
                "counterexample": trace,
                "final_state": {"charged": charged, "refunded": refunded},
            }
        actions = []
        for bit in (0, 1):
            if not (seen_keys & (1 << bit)):
                actions.extend([("refund", bit, half), ("timeout", bit, half)])
            else:
                actions.append(("dup_webhook", bit, half))
            if pending_retry & (1 << bit):
                actions.append(("retry", bit, half))
        for act in actions:
            nxt = step_refund(state, act, enforce_idem)
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, trace + [f"{act[0]}(k{act[1]},{act[2]})"]))
    return {"verdict": "PROVED", "states_checked": len(visited)}


def make_signed_receipt(hmac_key: str, policy: dict, proposal: dict, states_checked: int) -> dict:
    caps = sorted(set(proposal["declared_caps"]))
    max_amt = proposal["max_amount"]
    return {
        "version": 2,
        "spec": policy["spec"],
        "verdict": "PROVED",
        "states_checked": states_checked,
        "max_amount": max_amt,
        "caps": caps,
        "digest": receipt_hmac(hmac_key, policy["spec"], "PROVED", states_checked, max_amt, caps),
    }


def run_rust(args: list[str], hmac_key: str) -> tuple[int, str]:
    env = os.environ.copy()
    env["BLOODSEAL_HMAC_KEY"] = hmac_key
    proc = subprocess.run([str(RUST_BIN), *args], capture_output=True, text=True, env=env)
    out = (proc.stdout + proc.stderr).strip()
    return proc.returncode, out


def load_audit_sqlite(log_path: Path, db_path: Path) -> dict:
    conn = sqlite3.connect(db_path)
    try:
        # Execute DDL + keep table fresh for this run.
        ddl = AUDIT_SQL.read_text(encoding="utf-8").split("-- 1.")[0]
        conn.executescript(ddl)
        conn.execute("DELETE FROM audit_events")
        rows = [json.loads(ln) for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        conn.executemany(
            "INSERT INTO audit_events(seq, event, detail, prev_hash, hash) VALUES (?, ?, ?, ?, ?)",
            [(r["seq"], r["event"], r["detail"], r["prev_hash"], r["hash"]) for r in rows],
        )
        conn.commit()
        summary = conn.execute("SELECT event, COUNT(*) FROM audit_events GROUP BY event ORDER BY event").fetchall()
        denied = conn.execute("SELECT seq, event, detail FROM audit_events WHERE event IN ('DENIED', 'ROLLED_BACK') ORDER BY seq").fetchall()
        broken = conn.execute(
            "WITH chained AS (SELECT seq, prev_hash, LAG(hash, 1, ?) OVER (ORDER BY seq) AS exp FROM audit_events) "
            "SELECT seq FROM chained WHERE prev_hash != exp",
            ("0" * 64,),
        ).fetchall()
        return {"summary": summary, "denied": denied, "broken_links": broken}
    finally:
        conn.close()


def run_loop(out_dir: Path, live: bool | None, inject_bug: bool = False) -> int:
    if not RUST_BIN.exists():
        raise RuntimeError(f"Rust enforcer binary missing at {RUST_BIN}; run `cargo build` inside rust-enforcer/")

    policy_path = ROOT / "policy.example.json"
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    hmac_key = os.environ.get("BLOODSEAL_HMAC_KEY") or secrets.token_hex(32)

    out_dir.mkdir(parents=True, exist_ok=True)
    receipt_path = out_dir / "receipt.json"
    forged_path = out_dir / "receipt_forged.json"
    ledger_path = out_dir / "ledger.json"
    log_path = out_dir / "audit.jsonl"
    db_path = out_dir / "audit.db"
    for p in (ledger_path, log_path, db_path):
        if p.exists():
            p.unlink()

    counterexample = None
    winning_proposal = None
    verdict = None
    for attempt in range(1, 4):
        if inject_bug and attempt == 1:
            model_label, prop = "injected-bug", proposer.propose_offline(policy, None, 1)
        else:
            model_label, prop = proposer.propose(policy, counterexample, attempt, live=live)
        verdict = verify_proposal(policy, prop)
        print(f"[Gate 1+2 | attempt {attempt} | {model_label}] {json.dumps(verdict)}")
        if verdict["verdict"] == "PROVED":
            winning_proposal = prop
            break
        counterexample = verdict

    if not winning_proposal or not verdict:
        print("FAILED: proposer did not converge within 3 attempts")
        return 1

    receipt = make_signed_receipt(hmac_key, policy, winning_proposal, verdict["states_checked"])
    receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    forged = dict(receipt, digest="0" * 64)
    forged_path.write_text(json.dumps(forged, indent=2) + "\n", encoding="utf-8")
    print(f"[Issued HMAC Receipt] spec={receipt['spec']} states={receipt['states_checked']} digest={receipt['digest'][:16]}...")

    # Gate 3a: Execute clean guest & reject rogue import inside Wasmtime (deny-by-default).
    verify_wasm_sandbox()

    # Gate 3b: Execute through the REAL compiled Rust binary.
    cases = [
        ("forged HMAC receipt", forged_path, "payment.refund", 10, "k0", False),
        ("valid refund 60 (k1)", receipt_path, "payment.refund", 60, "k1", True),
        ("dup webhook 60 (k1)", receipt_path, "payment.refund", 60, "k1", True),
        ("undeclared cap fs.delete", receipt_path, "fs.delete", 1, "k2", False),
        ("over-refund 60 (k3)", receipt_path, "payment.refund", 60, "k3", False),
    ]
    for label, rpath, cap, amt, key, expect_ok in cases:
        code, out = run_rust([
            "execute",
            "--policy", str(policy_path),
            "--receipt", str(rpath),
            "--state", str(ledger_path),
            "--log", str(log_path),
            "--action", "refund",
            "--amount", str(amt),
            "--key", key,
            "--cap", cap,
        ], hmac_key)
        print(f"[Rust Enforcer] {label} -> rc={code} {out}")
        assert (code == 0) == expect_ok, f"unexpected outcome for {label}: rc={code} {out}"

    assert json.loads(ledger_path.read_text(encoding="utf-8"))["refunded"] == 60
    code, vout = run_rust(["verify-log", "--log", str(log_path)], hmac_key)
    print(f"[Rust verify-log] rc={code} {vout}")
    assert code == 0

    sql_report = load_audit_sqlite(log_path, db_path)
    print(f"[SQLite audit.db] summary={sql_report['summary']} broken_links={sql_report['broken_links']}")
    assert not sql_report["broken_links"] and len(sql_report["denied"]) == 3

    # Tamper detection test (on a copy so persisted audit.jsonl stays clean when --out is used).
    tampered_log = out_dir / "audit_tampered.jsonl"
    tampered_log.write_text(log_path.read_text(encoding="utf-8").replace("refund=60", "refund=99"), encoding="utf-8")
    tcode, tout = run_rust(["verify-log", "--log", str(tampered_log)], hmac_key)
    tampered_log.unlink()
    print(f"[Tamper Test] rc={tcode} {tout}")
    assert tcode != 0

    print("\nBLOODSEAL V0.3 PASSED END-TO-END (PROPOSER -> VERIFIER -> HMAC -> WIT/WASMTIME -> RUST BINARY -> SQLITE).")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="BloodSeal v0.2 end-to-end runner")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--live", action="store_true", help="Require live Gemini/OpenAI-compatible proposer")
    mode.add_argument("--offline", action="store_true", help="Force deterministic offline proposer")
    ap.add_argument("--inject-bug", action="store_true", help="Seed attempt 1 with a buggy draft so Gate 1 self-heals from the counterexample")
    ap.add_argument("--out", type=Path, help="Persist receipt/ledger/audit files here instead of temp dir")
    args = ap.parse_args()
    live = True if args.live else (False if args.offline else None)
    if args.out:
        return run_loop(args.out, live, inject_bug=args.inject_bug)
    with tempfile.TemporaryDirectory(prefix="bloodseal_v03_") as tmp:
        return run_loop(Path(tmp), live, inject_bug=args.inject_bug)


if __name__ == "__main__":
    sys.exit(main())
