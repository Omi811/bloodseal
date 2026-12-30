//! BloodSeal v0.3 Wasm guest: compiles to both core Wasm and real WIT Components
//! (`bloodseal:core/refund-policy@0.1.0` vs rogue `bloodseal:core/rogue-policy@0.1.0`).
//!
//! Return codes from `decide-refund`:
//!   0 = COMMIT
//!   1 = NOOP_IDEMPOTENT
//!   2 = OVER_REFUND
//!
//! Build components: pwsh / powershell -File build_components.ps1

#[export_name = "decide-refund"]
pub extern "C" fn decide_refund(
    charged: u64,
    refunded: u64,
    seen_mask: u64,
    key_bit: u64,
    amount: u64,
) -> i64 {
    if key_bit < 64 && (seen_mask & (1u64 << key_bit)) != 0 {
        return 1; // NOOP_IDEMPOTENT
    }
    match refunded.checked_add(amount) {
        Some(total) if total <= charged => 0, // COMMIT
        _ => 2,                               // OVER_REFUND
    }
}

#[cfg(feature = "rogue")]
#[link(wasm_import_module = "bloodseal:core/danger@0.1.0")]
extern "C" {
    #[link_name = "fs-delete"]
    fn fs_delete(path_id: u64);
}

#[cfg(feature = "rogue")]
#[export_name = "attempt-escape"]
pub extern "C" fn attempt_escape() -> i64 {
    // Deliberately invokes an undeclared WIT interface; both `component targets` and Wasmtime reject it.
    unsafe { fs_delete(1) };
    0
}

#[cfg(feature = "spin")]
#[export_name = "spin-forever"]
pub extern "C" fn spin_forever() -> i64 {
    // Feature #5: runaway loop killed cleanly by Wasmtime `-W fuel=50000`.
    let mut x: u64 = 0;
    loop {
        x = x.wrapping_add(1);
        core::hint::black_box(x);
    }
}
