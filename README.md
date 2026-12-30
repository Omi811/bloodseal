# BloodSeal v0.3 — Proof-Carrying Execution Kernel

![BloodSeal Concept](assets/bloodseal-concept.jpg)

**AI proposes. Blood proves. Wasmtime cages. Rust enforces.**

A minimal, runnable vertical slice of a **proof-carrying execution kernel** sitting between *any* AI model and the real world:

1. **Gate 1 — Proposer (`proposer.py`, `proposer/refund.baml`):** Zero-dep **Gemini Helium (`gemini-helium`)** / OpenAI-compatible client (works with Google AI Studio, LM Studio over Vulkan on AMD RX 580, or Ollama) returning strictly typed JSON proposals.
2. **Gate 2 — Verifier (`blood-verifier/` + `specs/`):** Real **Blood `v0.0.28`** `verify.Model` finite model checker proving no over-refund or double-refund under duplicate webhooks and ambiguous timeout retries, plus **Quint** distributed spec (`specs/refund_dist.qnt`) and **Lean 4** infinite theorem (`specs/refund_infinite.lean`).
3. **Gate 3a — WIT Component Sandbox (`wasm-guest/` + `contracts/bloodseal.wit`):** Real **WebAssembly Component Model** binaries (`714 B` clean `refund-policy` vs `1,259 B` rogue `rogue-policy`). Validated statically by **`wasm-tools component targets`** (rejects rogue `bloodseal:core/danger@0.1.0`) *and* enforced at runtime by **Wasmtime `52.0.1`** (`decide-refund(...)` runs cleanly; `attempt-escape()` fails to instantiate).
4. **Gate 3b — Enforcer (`rust-enforcer/`):** Zero-external-crate **Rust** vault checking RFC 2104 **HMAC-SHA256** receipts in constant time, enforcing capabilities & amount caps, deduplicating idempotency keys, writing state atomically with rollback, and sealing every decision into a SHA-256 hash-chained `audit.jsonl`.
5. **Memory (`queries/audit.sql`):** Loads and audits every event inside **SQLite `audit.db`** with chain-adjacency SQL checks.

## Layout

```text
bloodseal/
├── ARCHITECTURE.md           11-slot stack blueprint + status table
├── assets/bloodseal-concept.jpg  Architectural concept poster
├── policy.example.json       Shared capability policy (caps, max refund, spec id)
├── proposer.py               Gate 1: Zero-dep Gemini Helium / OpenAI-compatible client
├── demo_loop.py              End-to-end v0.3 runner (Wasmtime + Rust binary + SQLite)
├── blood-verifier/           Gate 2: Real Blood v0.0.28 model checker
├── wasm-guest/               Gate 3a: Clean + rogue Rust -> Wasm guests
├── rust-enforcer/            Gate 3b: Zero-dep Rust vault (HMAC-SHA256 + rollback + audit.jsonl)
├── contracts/                bloodseal.wit + bloodseal.proto
├── policies/                 refund.cedar
├── proposer/                 refund.baml
├── specs/                    refund_infinite.lean + refund_dist.qnt
└── queries/                  audit.sql
```

## Quick Start

> If keeping toolchains off `C:`, dot-source `use-toolchains.ps1` first (e.g. `. "..\use-toolchains.ps1"`).

### Build Gate 3a (WIT Wasm components) & Gate 3b (Rust vault)
```powershell
cd rust-enforcer
cargo test
cargo build
cd ..\wasm-guest
powershell -NoProfile -ExecutionPolicy Bypass -File .\build_components.ps1
cd ..
```

### Run end-to-end with **Gemini Helium** (live self-healing demo)
```powershell
$env:GEMINI_API_KEY = "YOUR_KEY_FROM_AI_STUDIO"
py demo_loop.py --live --inject-bug --out .\run_out
```

### Run end-to-end with a **local model (LM Studio / Ollama)**
```powershell
$env:BLOODSEAL_LLM_URL = "http://localhost:1234/v1/chat/completions"
$env:BLOODSEAL_LLM_MODEL = "qwen2.5-coder-7b-instruct"
py demo_loop.py --live --out .\run_out
```

### Run end-to-end offline (zero API key needed)
```powershell
py demo_loop.py --offline
```

### Test individual specs & verifiers
```powershell
# Blood v0.0.28 finite model checker (pure VM tests)
cd blood-verifier; blood test --engine vm; cd ..

# Quint distributed webhook/retry simulation
quint typecheck specs\refund_dist.qnt
quint run --invariant=neverOverRefunded --max-steps=12 --max-samples=200 specs\refund_dist.qnt

# Contracts (WIT & Protobuf)
wasm-tools component wit contracts\bloodseal.wit
protoc --proto_path=contracts --descriptor_set_out=bloodseal.desc contracts\bloodseal.proto
```

## Wire Format

Receipt MAC (lowercase hex **HMAC-SHA256** keyed by `BLOODSEAL_HMAC_KEY`):

```text
hmac_sha256(key, "{spec}|{verdict}|{states_checked}|{max_amount}|{caps_sorted_csv}")
```

Audit log (`audit.jsonl`): each line links `prev_hash` (`0`×64 for line 1) and `hash = sha256("{prev_hash}|{seq}|{event}|{detail}")`, so any 1-byte edit fails both `bloodseal-enforcer verify-log` and `queries/audit.sql`.

## Known v0.3 Limits

- **Pure scalar WIT world vs stateful host embedding:** `refund-policy` proves real Component Model conformance & link-time blocking; wiring the stateful `world proposal` (`ledger` + `audit` host imports) inside a Rust `wasmtime` crate host is the next step (v0.4).
- **Shared-secret HMAC (not asymmetric yet):** Upgrade to Ed25519 signatures for multi-host trust.
- **Finite model bounds:** `blood-verifier/` checks a bounded 2-key state space; `specs/refund_infinite.lean` covers the unbounded proof (requires Lean 4 installed via `elan-init`).
- **Pre-alpha Blood:** Keep security/crypto/persistence in Rust while Blood is `0.x`. Blood's 3rd host-effect test requires MSVC Build Tools + Windows SDK + `lld-link.exe` on Windows (or Linux/macOS/WSL2).
- **eBPF syscall guard:** Linux kernel only; not active on native Windows.

## License

MIT — © 2026 Om Panchal
