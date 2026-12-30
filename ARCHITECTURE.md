# BloodSeal — 11-Slot Architecture

![BloodSeal Concept](assets/bloodseal-concept.jpg)

**Tagline:** *AI proposes. Blood proves. Rust enforces.*

```text
  [1. BAML] + [2. Any AI Model]        PROPOSER   (creative, untrusted, typed)
                │
                ▼  (typed proposal)
  [3. Blood] [4. Lean 4] [5. Quint]    VERIFIER   (proofs, invariants, policies)
             [6. Cedar]
                │  ◄── counterexample feedback loop on FAIL
                ▼  (signed capability receipt)
  [7. WIT / Protobuf] + [8. Wasm]      SANDBOX    (zero-trust import boundary)
                │
                ▼
  [9. Rust] + [10. eBPF (Linux)]       ENFORCER   (crypto, rollback, kernel guard)
                │
                ▼
  [11. SQL (SQLite)]                   MEMORY     (queryable time-travel audit log)
```

## Slot Status (G:\Chai UPI\blood seal\)

| # | Slot | Starter File | Toolchain Status (`G:\Chai UPI\blood seal\toolchains\`) | Role |
|---|---|---|---|---|
| 1 | **BAML** | `proposer/refund.baml` | Skipped (417 MB nightly zip; no small stable Win binary) | Typed LLM prompt contract (replaces fragile string prompts) |
| 2 | **Any AI Model** | `demo_loop.py` | Plug-in API / Ollama | Creative proposer that self-heals from counterexamples |
| 3 | **Blood** | `blood-verifier/src/main.blood` | **Installed & verified** (`0.0.28`, `ok: check`, `2/2` VM tests) | Fast finite model checker (`verify.Model`) + explicit `needs` effects |
| 4 | **Lean 4** | `specs/refund_infinite.lean` | **`elan-init.exe` v4.5.0 installed** (run to fetch ~800 MB Lean toolchain when ready) | Infinite theorem proving (`refunded <= charged` for all `Nat`) |
| 5 | **Quint** | `specs/refund_dist.qnt` | **Installed & verified** (`0.35.1`, typechecked, 200-trace `neverOverRefunded` simulation passed) | Distributed webhook/retry protocol spec (modern TLA+) |
| 6 | **Cedar** | `policies/refund.cedar` | Skipped (no prebuilt Win binary on `cedar` v4.16.0 release) | Human-readable, analyzable capability policies |
| 7 | **WIT / Protobuf** | `contracts/bloodseal.wit`, `contracts/bloodseal.proto` | **Installed & verified** (`wasm-tools 1.264.0`, `protoc 37.1`) | Strict cross-language capability & receipt wire schemas |
| 8 | **WebAssembly** | `wasm-guest/build_components.ps1` | **Installed & verified** (`wasmtime 52.0.1` + `wasm-tools 1.264.0`, 714 B WIT component runs, 1,259 B rogue blocked statically & at runtime) | Capability-isolated Component Model sandbox |
| 9 | **Rust** | `rust-enforcer/src/main.rs` | **Installed & verified** (`1.101.0`, `cargo test` `2/2`) | Zero-dep vault: SHA-256 digest check, atomic writes, rollback, audit log |
| 10 | **eBPF** | *(Linux / WSL2 phase)* | Linux-only kernel feature (N/A on native Windows) | Unbypassable OS syscall enforcement (`aya` / kernel LSM) |
| 11 | **SQL** | `queries/audit.sql` | **Verified** via Python 3.12 built-in `sqlite3` (`SQL_OK`) | SQLite schema & time-travel audit queries |

## Roadmap

- **v0.1 (done):** Blood finite model check + zero-dep Rust enforcer + runnable 3-gate harness + portable G: toolchains.
- **v0.2 (done):** Live Gemini proposer (`proposer.py`), HMAC-SHA256 signed receipts, compiled Rust binary, SQLite `audit.db`.
- **v0.3 (done):** Real WebAssembly Component Model (`refund_component.wasm` 714 B + `rogue_component.wasm` 1,259 B), static `wasm-tools component targets` conformance + runtime Wasmtime 52.0.1 rejection, `--inject-bug` self-healing test flag.
- **v0.4 (next):** Embed `wasmtime` host crate for stateful `world proposal` (`ledger` + `audit` imports) + Cedar policy evaluation + Ed25519 signatures.
- **v1.0:** Optional Linux eBPF syscall guard + Lean 4 infinite proofs wired into CI + SQL audit cockpit.
