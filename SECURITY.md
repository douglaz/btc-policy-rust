# Security Policy (`btc-policy-rust`)

## Experimental Status

This repository is experimental, pre-mainnet software implementing Protocol v2 (schema revision 5) of the Bitcoin Policy soft vault in **Lean 4 + Rust**. It has not undergone an external cryptographic or security audit. **Do not use it with real mainnet funds.**

Both `btc-policy-node-rs` and `btc-policy-operator-rs` explicitly refuse `network = "mainnet"` (`V9` gate).

## Security Boundaries & Guarantees

1. **Formal Policy Core (`lean/`):**
   - Zero-Mathlib Lean 4.30.0 executable kernel (`PolicyCore` + `BtcCodec`) checked by 49 audited theorems (`PolicyAudit` + `leanchecker --fresh`, standard axioms only, zero `sorry`) and 15 planted negative-control mutations (`tools/check-controls.py`).
2. **FFI & Secret Isolation (`crates/policy-ffi/`, `crates/policy-crypto/`):**
   - Raw PINs and secp256k1 private keys live strictly in Rust `ZeroizeOnDrop` buffers (`#![forbid(unsafe_code)]`) and **never cross into the Lean runtime**.
   - All Lean FFI calls execute on a single dedicated OS thread with `LEAN_ABORT_ON_PANIC=1`.
3. **Fail-Closed Persistence (`crates/policy-wal/`):**
   - Encrypted, hash-chained WAL (`0o600`, `fsync`). Any tamper, truncation, or key mismatch latches permanent `Poison` (`DUR-9`).
4. **Out of Scope / Known Limits:**
   - Pure-Rust `secp256k1` scalar multiplication has not been side-channel audited against local power/cache-timing attackers; use hardware custody before any production deployment.
   - Pre-horizon `SILENCE` is formally proved for the discrete observational model and empirically measured on loopback HTTP (`f22_silence.rs`), not proved against hardware timing channels.
