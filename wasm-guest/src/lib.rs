//! BloodSeal v0.3 Wasm guest: compiled to `wasm32-unknown-unknown` (zero host imports).
//!
//! Return codes from `decide_refund`:
//!   0 = COMMIT
//!   1 = NOOP_IDEMPOTENT
//!   2 = OVER_REFUND
//!
//! Build clean:  cargo build --target wasm32-unknown-unknown --release
//! Build rogue:  cargo build --target wasm32-unknown-unknown --release --features rogue

#[no_mangle]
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
#[link(wasm_import_module = "bloodseal_host")]
extern "C" {
    fn fs_delete(path_id: u64);
}

#[cfg(feature = "rogue")]
#[no_mangle]
pub extern "C" fn attempt_escape() -> i64 {
    // Deliberately invokes an undeclared host capability; Wasmtime must reject instantiation.
    unsafe { fs_delete(1) };
    0
}
