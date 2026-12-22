# btc-policy-rust

Greenfield proof-of-concept **Rust + Lean 4** formally verified Bitcoin Policy soft-vault guardian node.

The policy state machine, Bitcoin wire codec, script-specific dust rules, and BIP-143 sighash construction are written and machine-checked in **Lean 4** (zero Mathlib, zero `sorry`, standard axioms only). Memory-safe **Rust** handles RAM-only Argon2id PIN custody, constant-time secret zeroization, bounded HTTP/1.1 transport, and a single-threaded C11 wire-bytes FFI bridge into the verified Lean kernel.

## Architecture

| Layer | Location | Responsibility & Safety Boundary |
| --- | --- | --- |
| **Verified Bitcoin Codec** | `lean/packages/btc-codec-lean/` | Zero-Mathlib SegWit/legacy wire codec, BIP-143 preimage soundness, Bitcoin Core script-specific dust (`P2WPKH=294`, `P2WSH/P2TR=330`, `P2SH=540`, `P2PKH=546`, `OP_RETURN=0`). |
| **Verified Policy Kernel** | `lean/PolicyCore/` | Pure deterministic Protocol v2 state machine (`NodeState`, `Action`, `PublicObs`, `Effect`): Hot per-tx & rolling fee-inclusive caps, reorg non-amplification, `SPN-26` fee-before-dust refusal ordering, Duress hold + horizon Lockdown, and `Poison` fail-closed. |
| **Machine-Checked Proofs** | `lean/PolicyProofs/` | 20 audited theorems (`PolicyAudit` + `leanchecker --fresh`): Law 1 pre-horizon trace `SILENCE`, Law 2 `Poison`/`Lockdown`/`Armed` irreversibility & zero Hot authorization while armed, Law 4 reorg non-amplification, fee-inclusive Hot caps, `SPN-26` ordering, and exact dust thresholds. |
| **C11 Wire-Bytes FFI** | `lean/PolicyFfi/`, `crates/policy-ffi/` | Static Lean archives + C11 shim (`LEAN_ABORT_ON_PANIC=1`) owned by one dedicated Rust OS thread (`OnceLock` + `mpsc::sync_channel`). Supports O(1) persistent `speculative_step` dry-runs without mutating committed state. |
| **RAM-Only Crypto** | `crates/policy-crypto/` (`#![forbid(unsafe_code)]`) | `ZeroizeOnDrop` Argon2id PIN slots (constant-work dual-slot evaluation; double-match classifies as `Duress` per `SPN-16`) and signing authority key. **Raw PINs and private keys never enter Lean.** |
| **Guardian HTTP Node** | `crates/policy-node/` (`#![forbid(unsafe_code)]`) | Bounded HTTP/1.1 server (`MAX_BODY_BYTES = 64 KiB`, `GET /healthz`, `GET /events`, `POST /sign`, `POST /tick`, `POST /reorg`) and `btc-policy-node-rs` binary. |

## Verification Gate

Run the full unpiped verification gate (Lean build, static archives, axiom audit, `leanchecker --fresh`, Rust unit/integration/live twin-node HTTP tests, and 5 planted negative-control mutations):

```bash
nix develop --command bash tools/check-all.sh
```

## Running the Local PoC Node

```bash
nix develop --command cargo run -p policy-node --bin btc-policy-node-rs
```

## Proof-of-Concept Scope

This repository is an experimental local proof of concept demonstrating the end-to-end **Lean 4 verified kernel + Rust systems runtime** architecture. It intentionally omits production deployment components (Bitcoin Core RPC settlement, multi-node federation transport, mTLS client certificates, encrypted WAL durability, and hardware custody). Do not use with real mainnet funds.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
