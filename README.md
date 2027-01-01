# BloodSeal v1.0 — JEPA World Model + Proof-Carrying Runtime

![BloodSeal Concept](assets/bloodseal-concept.jpg)

**JEPA predicts. AI proposes. Blood proves. Wasmtime cages. Cedar permits. Rust enforces.**

One zero-framework Rust binary (`bloodseal-enforcer serve --port 7777`) serving an **interactive dark-obsidian command center** on `http://127.0.0.1:7777`:

0. **🧠 JEPA World Model (`src/jepa.rs`, `src/traces.rs`, `jepa-train/train.py`):**
   - Live in-binary structured-state **JEPA** (381 params, EMA target encoder + VICReg variance floor + Energy head) running *in front of* the vault — **never bypasses Ed25519/Cedar/Wasmtime/Rust.**
   - **Trace-JEPA Phase 1–3 (`src/traces.rs`, `jepa-train/train.py`, `src/tjep.rs`):** `gen-traces --count 50000` packs real Cedar/sandbox/ledger transitions into `BST1` binary shards (`5.0 MB`, raw event features only, unseen attack families `8..=11` held out). `train.py` trains an 82,385-param causal GRU **Trace-JEPA** (`unseen AUROC=0.9987` vs MLP `0.9995`, **`Brier=0.0427` vs `0.0736`**, **`ECE=0.0576` vs `0.1019`**, `eff_rank=22.1/32`) and exports SHA-256-verified `TJEP` weights (`323 KB`). `src/tjep.rs` loads & runs it in pure Rust with **zero ML crates** (`max_abs_err=0.0000001` vs PyTorch, `235–256 µs` full 8-step rollout in `--release`).
   - **Phase 4 Directed Fuzzing (`jepa-fuzz`):** Benchmarks random vs. Trace-JEPA-directed probing against real Cedar/sandbox/ledger rules (`--steps 1000`).
   - **Ecosystem Hardening (`v1.0.0`):** `bemd`-style hard `--max-us` budget gate on `tjep-bench`, **`Sesame`-style blind secret-injection gate** (HTTPS + exact-host guard, human click gate, zero plaintext returned), **`BloodShell`-style live `.cedar` hot-reload**, pure-Rust **RFC 2104 HMAC-SHA256 `webhook-verify`** (`webhook-hub` parity), **`gateway-selftest`** concurrent loopback stress check (`llm-gateway` parity), and `docs/REGISTRY.md`.

1. **🛡 Agent Firewall:** Clickable attack simulator (`shell.exec`, `net.exfil`, `../../secret.env`, forged Ed25519 sig, rogue WIT component), custom policy runner, and **live Approve/Kill human confirmation queue**.
2. **⚡ Fintech Chaos Gate:** Fires real 8-event UPI/webhook storms (duplicate retries, forged receipt, over-refund via Wasmtime, undeclared `fs.delete`) with live ledger meter & Ed25519 pubkey receipt card.
3. **🕵 Flight Recorder & Audit:** Search bar, event filter pills, **time-travel `Seq A` vs `Seq B` diff**, live **`Tamper Seq #2` → `CHAIN: BROKEN @ #2`**, **`Restore Chain`**, and `audit.jsonl` download.
4. **⚙ Runtime Standard:** 5-tier / 10-language map + copy-paste CLI reference.

> Looking for the soft-body physics & mod workshop game engine? It now lives as its own standalone sibling project: **[Omi811/rustyblood](https://github.com/Omi811/rustyblood)** (`..\rustyblood\`), reusing BloodSeal's core crypto, hash chain, and Wasmtime sandbox primitives.

## Stack

1. **Gate 1 — Proposer (`proposer.py`, `proposer/refund.baml`):** Zero-dep **Gemini Helium (`gemini-helium`)** / OpenAI-compatible client (also works with LM Studio over Vulkan on AMD RX 580, or Ollama) returning strictly typed JSON proposals.
2. **Gate 2 — Verifier (`blood-verifier/` + `specs/`):** Real **Blood `v0.0.28`** `verify.Model` finite model checker proving no over-refund/double-refund under duplicate webhooks and timeouts, plus **Quint** distributed spec (`specs/refund_dist.qnt`) and **Lean 4** infinite theorem (`specs/refund_infinite.lean`).
3. **Gate 3a — WIT Component Sandbox (`wasm-guest/` + `contracts/bloodseal.wit`):** Real **WebAssembly Component Model** binaries (`714 B` clean `refund-policy` vs `1,259 B` rogue `rogue-policy`). Enforced statically via **`wasm-tools component targets`** and at runtime by **Wasmtime `52.0.1`**.
4. **Gate 3b — Rust Vault + Ed25519 + Cedar (`rust-enforcer/`):** Unified `v0.5.0` Rust binary using **RustCrypto Ed25519 asymmetric signing** (`keygen`/`sign`/`execute`/`check-action`), a compact **Cedar policy evaluator** (`forbid` always overrides `permit`), **Rust-invoked Wasmtime checks**, atomic ledger rollback, sandbox path-traversal defense, and SHA-256 hash-chained `audit.jsonl`.
5. **Memory & Cockpit (`queries/audit.sql`, `dashboard.py`):** **SQLite `audit.db`** with chain-adjacency SQL verification + single-file offline dark-obsidian **`audit_cockpit.html`**.
6. **Pure Blood UI / UX:**
   - `blood-ui/` — native GPU desktop cockpit built 100% in Blood (`pkg/ui` + `motion` spring progress bar, squircle cards, `ui.kit.switch`, domain & filter pills, obsidian/crimson/emerald/cyan theme; passes `blood check`).
   - `blood-tui/` — zero-C terminal cockpit built 100% in Blood (`pkg/tui` + `terminal`, passes `blood check` + pure VM logic test + `tui.TestApp` headless tests).
7. **Three Real Domains (`--domain all`):**
   - `refund-settlement-v1` — idempotent refunds, duplicate webhooks, over-refund rollback
   - `mcp-firewall-v1` — blocks `shell.exec`, `net.exfil`, and `../` path traversal for AI/MCP tools
   - `file-cleanup-v1` — blocks unconfirmed `fs.trash`, forbidden `fs.delete`, and sandbox escapes

## Quick Start

> If keeping toolchains off `C:`, dot-source `..\use-toolchains.ps1` first.

### Build & test
```powershell
cd rust-enforcer
cargo test    # 3/3 passed (SHA-256, Ed25519 + Cedar + tamper, MCP + file-cleanup boundaries)
cargo build
cd ..\wasm-guest
powershell -NoProfile -ExecutionPolicy Bypass -File .\build_components.ps1
cd ..
```

### Play **"Break the Vault"** (interactive Rust arcade + time-travel tamper scrubber)
```powershell
.\rust-enforcer\target\debug\bloodseal-enforcer.exe play
# or non-interactive showcase:
.\rust-enforcer\target\debug\bloodseal-enforcer.exe play --demo
# deterministic Bloodshot-style SVG audit snapshot (--at rewinds to any seq):
.\rust-enforcer\target\release\bloodseal-enforcer.exe snapshot-audit --log .\run_out\live_sandbox.jsonl --at 15 --svg snap.svg --assert-intact
```
Supports quick chips `[1]`–`[8]` (valid refund, duplicate webhook, forged Ed25519 sig, over-refund, `shell.exec`, `../../secret.env`, unconfirmed `fs.trash`, rogue WIT component), Gemini-style step traces + `[g]` explanations, natural-language commands (`refund 25 key k4`, `exec whoami`, `read ../../.env`, `trash confirm`, `tamper 2`), and `[t]` time-travel tamper-ripple scrubbing.

### Run **all 3 domains** offline + generate `audit_cockpit.html`
```powershell
py demo_loop.py --offline --inject-bug --domain all --out .\run_out
```
Open `.\run_out\audit_cockpit.html` in any browser (zero server, zero network).

### Run live with **Gemini Helium** (self-healing loop)
```powershell
$env:GEMINI_API_KEY = "YOUR_KEY_FROM_AI_STUDIO"
py demo_loop.py --live --inject-bug --domain all --out .\run_out
```

### Run live with a **local model (LM Studio / Ollama)**
```powershell
$env:BLOODSEAL_LLM_URL = "http://localhost:1234/v1/chat/completions"
$env:BLOODSEAL_LLM_MODEL = "qwen2.5-coder-7b-instruct"
py demo_loop.py --live --inject-bug --domain all --out .\run_out
```

### Individual verifier & spec checks
```powershell
cd blood-verifier; blood check; blood test --engine vm; cd ..
quint typecheck specs\refund_dist.qnt
quint run --invariant=neverOverRefunded --max-steps=12 --max-samples=200 specs\refund_dist.qnt
wasm-tools component wit contracts\bloodseal.wit
protoc --proto_path=contracts --descriptor_set_out=bloodseal.desc contracts\bloodseal.proto
```

## Wire Format (v4 Ed25519 Receipts)

```text
payload = "v4|{spec}|{verdict}|{states_checked}|{max_amount}|{caps_sorted_csv}"
```

Signed by the verifier (`keygen` → `verifier.sk`). The enforcer only needs `verifier.pk`. Every audit row chains `hash = sha256("{prev_hash}|{seq}|{event}|{detail}")` from genesis (`0`×64).

## Known v0.5 Limits

- **Compact Cedar subset evaluator:** `rust-enforcer` parses `permit`/`forbid` `Action::"..."` blocks and `verdict`/`amount`/`idempotency_key`/`confirmed` clauses directly from `.cedar` files without pulling the full `cedar-policy` SDK.
- **Wasmtime key bitmask is a 64-bucket pre-check:** `rust-enforcer` enforces exact `BTreeSet` key deduplication after Wasmtime returns `0` (`COMMIT`).
- **Stateful `world proposal` host embedding & Lean 4 CI:** `contracts/bloodseal.wit` defines `world proposal`, and `specs/refund_infinite.lean` holds unbounded `Nat` proofs; runtime embedding of `wasmtime` crate and live Lean compilation are planned for **v1.0**.
- **Pre-alpha Blood & Linux-only eBPF:** Keep security/crypto/persistence in Rust while Blood is `0.x`. Blood's 3rd host-effect test runs in Linux CI (`.github/workflows/ci.yml`); on Windows it needs MSVC Build Tools + Windows SDK + `lld-link.exe`.

## All 20 Features Across 10 Languages (`v0.6.0`)

| Language | # | Feature | Status |
|---|---|---|---|
| **Blood** | 1 | Live `audit.jsonl` parser (`parse_audit_line` / `load_audit_events`) in `blood-tui` & `blood-ui` | Verified (`blood check` + VM test) |
| **Blood** | 2 | Shrinking counterexample JSON bridge (`counterexample_json`) in `blood-verifier` | Verified (`blood check` + VM test) |
| **Rust** | 3 | Daily CLI wrapper (`bloodseal-enforcer guard -- <cmd>`) with `[y/N]` prompt | Verified (`GUARD_OK rc=0`) |
| **Rust** | 4 | Embedded live HTTP cockpit (`bloodseal-enforcer serve --port 7777`) + `/api/events` | Verified (`SERVE_SMOKE_OK`) |
| **Wasm/WIT** | 5 | Wasmtime `-W fuel=50000 -W max-memory-size=4194304` kill switch + `loop_guest.wasm` | Verified (traps infinite loop, rc=3) |
| **Wasm/WIT** | 6 | Stateful `world proposal` host dispatcher (`proposal-host`) | Verified (`refund` + `read-refunded` + `audit`) |
| **Lean 4** | 7 | `lean_proof_sha256` bound into Ed25519 receipt signature (`--lean-proof` / `--verify-lean-proof`) | Verified (`cargo test` 4/4) |
| **Lean 4** | 8 | Unbounded theorems (`partial_refund_conserves_total`, `multi_key_no_over_refund`) in `specs/refund_infinite.lean` | Source ready (needs Lean 4 via `elan-init`) |
| **Quint** | 9 | 3-service chaos matrix (`specs/chaos_matrix.qnt` — rail + ledger + email + clock skew + dropped ACKs) | Verified (`typecheck` + 200 traces) |
| **Quint** | 10 | Seed/trace-to-replay exporter (`tools/quint_to_replay.py`) | Verified (`REPLAY_EXPORTED`) |
| **Cedar** | 11 | Policy hot-reload impact preview (`bloodseal-enforcer policy-diff --old A --new B --log L`) | Verified (`4/4` diffs shown) |
| **Cedar** | 12 | Business-hour window (`09–21`) & spend-velocity (`< 3`) rules (`--hour`, `--velocity`) | Verified (`cargo test` 4/4) |
| **Protobuf** | 13 | Schema compatibility CI gate (`tools/proto_compat.py` + `contracts/bloodseal.proto.baseline.json`) | Verified (`PROTO_COMPAT_OK`) |
| **Protobuf** | 14 | Binary `.bsr` receipt export (`export-bsr`, decoded via `protoc --decode`) | Verified (`262 B`, `BSR_DECODE_RC=0`) |
| **BAML** | 15 | Multi-model arena (`py proposer.py --arena`, ranks by least privilege & latency) | Verified (offline + live ready) |
| **BAML** | 16 | 10-case adversarial prompt regression suite (`tests/test_regressions.py`) | Verified (`10/10 passed`) |
| **SQL** | 17 | Anomaly views (`v_summary`, `v_denied_streaks`, `v_cap_escalations`, `v_dup_webhook_storms`, `v_chain_breaks`) | Verified (`SQL_VIEWS_OK`) |
| **SQL** | 18 | Interactive Snapshot Diff (`Seq A` vs `Seq B`) in `audit_cockpit.html` | Verified (`dashboard.py`) |
| **eBPF** | 19 | Linux CO-RE LSM firewall (`ebpf/bloodseal_lsm.c` — `path_unlink` + `socket_connect`) | Linux kernel 5.7+ only |
| **eBPF** | 20 | Ringbuf → hash-chained `audit.jsonl` flight recorder (`ebpf/flight_recorder.py`) | Verified ingest + `verify-log` |

## License

MIT — © 2026 Om Panchal
