# Trust Boundary (`btc-policy-rust`)

## Machine-Checked (Verified in Lean 4 Kernel)
- Guardian policy state transitions, refusal ordering (`SPN-26`), fee-inclusive Hot caps, reorg budget non-amplification, pre-horizon `SILENCE`, irreversible `Poison`/`Lockdown`/`Armed`, `t`-of-`n` duress blocking quorum, `NCH-21` 512-byte carrier length, BIP-68 CSV recovery lock checks, Bitcoin Core script-specific dust, and BIP-143 preimage construction.

## Trusted Computing Base (Auditable, Minimal)
- Lean 4.30.0 compiler/runtime (`libleanshared.so`) with `LEAN_ABORT_ON_PANIC=1`.
- Thin C11 wire-bytes shim (`lean/PolicyFfi/shim.c`, <180 lines) and single-threaded Rust FFI owner (`crates/policy-ffi/`).
- Memory-safe Rust (`#![forbid(unsafe_code)]`) crates: `policy-crypto` (Argon2id + pure-Rust `secp256k1` + `zeroize` + `subtle`), `policy-wal` (Encrypt-then-MAC hash-chained WAL), `policy-btc` (JSON-RPC + PSBT + P2WSH), `policy-fed` (carrier + pinned transport), `policy-node`, `policy-operator`, `policy-verify`.
- Host OS kernel, RNG/secret files (`0o600`), and connected Bitcoin Core node (`bitcoind`).
