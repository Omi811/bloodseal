"""BloodSeal v0.5 end-to-end runner across 3 real domains:
  - refund   : Idempotent refund settlement (Proposer -> Verifier -> Ed25519 -> WIT/Wasmtime -> Rust+Cedar -> SQLite)
  - mcp      : AI Agent / MCP tool firewall (blocks shell.exec, net.exfil, fs.delete, path traversal)
  - cleanup  : Safe file-cleanup agent (blocks unconfirmed deletes & sandbox escapes)
  - all      : Runs all 3 domains + generates offline audit_cockpit.html

Usage:
  py demo_loop.py --offline --inject-bug --domain all --out ./run_out
  py demo_loop.py --live --inject-bug --out ./run_out
"""

import argparse
from collections import deque
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile

import dashboard
import proposer

ROOT = Path(__file__).resolve().parent
_BIN_NAME = "bloodseal-enforcer.exe" if os.name == "nt" else "bloodseal-enforcer"
_REL_BIN = ROOT / "rust-enforcer" / "target" / "release" / _BIN_NAME
RUST_BIN = _REL_BIN if _REL_BIN.exists() else ROOT / "rust-enforcer" / "target" / "debug" / _BIN_NAME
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


def run_rust(args: list[str]) -> tuple[int, str]:
    proc = subprocess.run([str(RUST_BIN), *args], capture_output=True, text=True)
    return proc.returncode, (proc.stdout + proc.stderr).strip()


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


def verify_refund_proposal(policy: dict, proposal: dict) -> dict:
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
            return {"verdict": "VIOLATED", "failure": "over-refund", "states_checked": len(visited), "counterexample": trace, "final_state": {"charged": charged, "refunded": refunded}}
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


def verify_wit_and_wasmtime() -> tuple[str | None, Path | None]:
    wt = find_tool("wasmtime", "wasmtime")
    wtools = find_tool("wasm-tools", "wasm-tools")
    if not wt or not wtools or not WASM_CLEAN.exists() or not WASM_ROGUE.exists():
        print("[WIT/Wasmtime] skipped (run wasm-guest/build_components.ps1 to enable)")
        return None, None

    clean_chk = subprocess.run([wtools, "component", "targets", str(WIT_FILE), "--world", "refund-policy", str(WASM_CLEAN)], capture_output=True, text=True)
    print(f"[WIT targets] clean vs refund-policy -> rc={clean_chk.returncode} OK")
    assert clean_chk.returncode == 0

    rogue_chk = subprocess.run([wtools, "component", "targets", str(WIT_FILE), "--world", "refund-policy", str(WASM_ROGUE)], capture_output=True, text=True)
    print(f"[WIT targets] rogue vs refund-policy -> rc={rogue_chk.returncode} blocked")
    assert rogue_chk.returncode != 0 and "bloodseal:core/danger@0.1.0" in (rogue_chk.stderr + rogue_chk.stdout)

    rogue_rt = subprocess.run([wt, "run", "--invoke", "attempt-escape()", str(WASM_ROGUE)], capture_output=True, text=True)
    print(f"[Wasmtime Component] rogue attempt-escape() -> rc={rogue_rt.returncode} blocked")
    assert rogue_rt.returncode != 0 and "bloodseal:core/danger@0.1.0" in (rogue_rt.stderr + rogue_rt.stdout)
    return wt, WASM_CLEAN


def load_audit_sqlite(log_path: Path, db_path: Path) -> dict:
    conn = sqlite3.connect(db_path)
    try:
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
        broken = conn.execute(
            "WITH chained AS (SELECT seq, prev_hash, LAG(hash, 1, ?) OVER (ORDER BY seq) AS exp FROM audit_events) "
            "SELECT seq FROM chained WHERE prev_hash != exp",
            ("0" * 64,),
        ).fetchall()
        return {"entries": len(rows), "summary": summary, "broken_links": broken}
    finally:
        conn.close()


def run_refund_domain(out_dir: Path, sk: Path, pk: Path, wrong_pk: Path, live: bool | None, inject_bug: bool, log_path: Path) -> None:
    print("\n=== DOMAIN 1: refund-settlement-v1 ===")
    policy_path = ROOT / "policy.example.json"
    cedar_path = ROOT / "policies" / "refund.cedar"
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    ledger_path = out_dir / "ledger.json"
    receipt_path = out_dir / "receipt.json"
    if ledger_path.exists():
        ledger_path.unlink()

    counterexample = None
    winning_prop = None
    verdict = None
    for attempt in range(1, 4):
        if inject_bug and attempt == 1:
            label, prop = "injected-bug", proposer.propose_offline(policy, None, 1)
        else:
            label, prop = proposer.propose(policy, counterexample, attempt, live=live)
        verdict = verify_refund_proposal(policy, prop)
        print(f"[Gate 1+2 | attempt {attempt} | {label}] {json.dumps(verdict)}")
        if verdict["verdict"] == "PROVED":
            winning_prop = prop
            break
        counterexample = verdict
    assert winning_prop and verdict, "proposer failed to converge within 3 attempts"

    wt, wasm_clean = verify_wit_and_wasmtime()
    caps_csv = ",".join(sorted(set(winning_prop["declared_caps"])))
    code, sout = run_rust([
        "sign", "--privkey", str(sk), "--policy", str(policy_path),
        "--states", str(verdict["states_checked"]), "--max-amount", str(winning_prop["max_amount"]),
        "--caps", caps_csv, "--out", str(receipt_path),
    ])
    print(f"[Ed25519 Sign] rc={code} {sout}")
    assert code == 0

    wasm_args = ["--wasmtime", wt, "--wasm", str(wasm_clean)] if (wt and wasm_clean) else []
    cases = [
        ("wrong pubkey rejected", wrong_pk, "payment.refund", 10, "k0", False),
        ("valid refund 60 (k1)", pk, "payment.refund", 60, "k1", True),
        ("dup webhook 60 (k1)", pk, "payment.refund", 60, "k1", True),
        ("undeclared fs.delete", pk, "fs.delete", 1, "k2", False),
        ("over-refund 60 (k3)", pk, "payment.refund", 60, "k3", False),
    ]
    for label, keyfile, cap, amt, key, expect_ok in cases:
        rc, out = run_rust([
            "execute", "--pubkey", str(keyfile), "--policy", str(policy_path), "--receipt", str(receipt_path),
            "--cedar", str(cedar_path), *wasm_args,
            "--state", str(ledger_path), "--log", str(log_path),
            "--action", "refund", "--amount", str(amt), "--key", key, "--cap", cap,
        ])
        print(f"[Rust+Cedar+Wasm] {label} -> rc={rc} {out}")
        assert (rc == 0) == expect_ok, f"{label}: rc={rc} out={out}"
    assert json.loads(ledger_path.read_text(encoding="utf-8"))["refunded"] == 60


def run_mcp_domain(out_dir: Path, sk: Path, pk: Path, log_path: Path) -> None:
    print("\n=== DOMAIN 2: mcp-firewall-v1 ===")
    policy_path = ROOT / "policies" / "mcp_firewall.json"
    cedar_path = ROOT / "policies" / "mcp_firewall.cedar"
    receipt_path = out_dir / "receipt_mcp.json"
    rc, out = run_rust(["sign", "--privkey", str(sk), "--policy", str(policy_path), "--states", "4", "--caps", "mcp.search,fs.read", "--out", str(receipt_path)])
    assert rc == 0, out
    cases = [
        ("allowed mcp.search", "mcp.search", "/workspace/safe/docs", True),
        ("allowed fs.read", "fs.read", "/workspace/safe/readme.md", True),
        ("blocked shell.exec", "shell.exec", "/workspace/safe/run.sh", False),
        ("blocked net.exfil", "net.exfil", "https://evil.example", False),
        ("blocked traversal", "fs.read", "/workspace/safe/../../secret.env", False),
    ]
    for label, cap, target, expect_ok in cases:
        rc, res = run_rust(["check-action", "--pubkey", str(pk), "--policy", str(policy_path), "--receipt", str(receipt_path), "--cedar", str(cedar_path), "--log", str(log_path), "--cap", cap, "--target", target])
        print(f"[MCP Firewall] {label} -> rc={rc} {res}")
        assert (rc == 0) == expect_ok, f"{label}: rc={rc} out={res}"


def run_cleanup_domain(out_dir: Path, sk: Path, pk: Path, log_path: Path) -> None:
    print("\n=== DOMAIN 3: file-cleanup-v1 ===")
    policy_path = ROOT / "policies" / "file_cleanup.json"
    cedar_path = ROOT / "policies" / "file_cleanup.cedar"
    receipt_path = out_dir / "receipt_cleanup.json"
    rc, out = run_rust(["sign", "--privkey", str(sk), "--policy", str(policy_path), "--states", "4", "--caps", "fs.scan,fs.trash", "--out", str(receipt_path)])
    assert rc == 0, out
    cases = [
        ("unconfirmed fs.trash denied", "fs.trash", "/sandbox/tmp/old.log", False, False),
        ("confirmed escape denied", "fs.trash", "/sandbox/tmp/../important.db", True, False),
        ("forbidden fs.delete denied", "fs.delete", "/sandbox/tmp/old.log", True, False),
        ("confirmed in-sandbox allowed", "fs.trash", "/sandbox/tmp/old.log", True, True),
    ]
    for label, cap, target, confirmed, expect_ok in cases:
        extra = ["--confirmed"] if confirmed else []
        rc, res = run_rust(["check-action", "--pubkey", str(pk), "--policy", str(policy_path), "--receipt", str(receipt_path), "--cedar", str(cedar_path), "--log", str(log_path), "--cap", cap, "--target", target, *extra])
        print(f"[File Cleanup] {label} -> rc={rc} {res}")
        assert (rc == 0) == expect_ok, f"{label}: rc={rc} out={res}"


def run_all(out_dir: Path, domain: str, live: bool | None, inject_bug: bool) -> int:
    if not RUST_BIN.exists():
        raise RuntimeError(f"Rust binary missing at {RUST_BIN}; run `cargo build` in rust-enforcer/")
    out_dir.mkdir(parents=True, exist_ok=True)
    log_path = out_dir / "audit.jsonl"
    db_path = out_dir / "audit.db"
    for p in (log_path, db_path):
        if p.exists():
            p.unlink()

    keys_dir = out_dir / "keys"
    wrong_dir = out_dir / "keys_wrong"
    rc, out = run_rust(["keygen", "--out-dir", str(keys_dir)])
    assert rc == 0, out
    rc, out = run_rust(["keygen", "--out-dir", str(wrong_dir)])
    assert rc == 0, out
    sk, pk, wrong_pk = keys_dir / "verifier.sk", keys_dir / "verifier.pk", wrong_dir / "verifier.pk"

    if domain in ("refund", "all"):
        run_refund_domain(out_dir, sk, pk, wrong_pk, live, inject_bug, log_path)
    if domain in ("mcp", "all"):
        run_mcp_domain(out_dir, sk, pk, log_path)
    if domain in ("cleanup", "all"):
        run_cleanup_domain(out_dir, sk, pk, log_path)

    rc, vout = run_rust(["verify-log", "--log", str(log_path)])
    print(f"\n[Rust verify-log] rc={rc} {vout}")
    assert rc == 0

    sql_report = load_audit_sqlite(log_path, db_path)
    print(f"[SQLite audit.db] entries={sql_report['entries']} summary={sql_report['summary']} broken_links={sql_report['broken_links']}")
    assert not sql_report["broken_links"]

    # Tamper detection on a copy so persisted audit.jsonl stays intact.
    tampered = out_dir / "audit_tampered.jsonl"
    tampered.write_text(log_path.read_text(encoding="utf-8").replace("DENIED", "ALLOWD", 1), encoding="utf-8")
    tcode, tout = run_rust(["verify-log", "--log", str(tampered)])
    tampered.unlink()
    print(f"[Tamper Test] rc={tcode} {tout}")
    assert tcode != 0

    cockpit = dashboard.render_cockpit(out_dir)
    print(f"[Audit Cockpit] generated {cockpit}")

    # Clean private keys if user persisted --out only? Keep note; never commit keys (gitignored via *.key/run_out).
    print(f"\nBLOODSEAL V0.5 PASSED END-TO-END (domain={domain}).")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="BloodSeal v0.5 multi-domain runner")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--live", action="store_true", help="Require live Gemini/OpenAI-compatible proposer")
    mode.add_argument("--offline", action="store_true", help="Force deterministic offline proposer")
    ap.add_argument("--inject-bug", action="store_true", help="Seed refund attempt 1 with a buggy draft")
    ap.add_argument("--domain", choices=["refund", "mcp", "cleanup", "all"], default="refund")
    ap.add_argument("--out", type=Path, help="Persist receipt/ledger/audit.db/audit_cockpit.html here")
    args = ap.parse_args()
    live = True if args.live else (False if args.offline else None)
    if args.out:
        return run_all(args.out, args.domain, live, args.inject_bug)
    with tempfile.TemporaryDirectory(prefix="bloodseal_v05_") as tmp:
        return run_all(Path(tmp), args.domain, live, args.inject_bug)


if __name__ == "__main__":
    sys.exit(main())
