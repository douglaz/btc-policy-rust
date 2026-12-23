# btc-policy-rust

Greenfield **Rust + Lean 4** formally verified Bitcoin Policy soft-vault implementation.

The Protocol v2 policy state machine, multi-node federation laws, Bitcoin wire codec, script-specific dust rules, and BIP-143 sighash construction are written and machine-checked in **Lean 4** (zero Mathlib, zero `sorry`, standard axioms only). Memory-safe **Rust** (`#![forbid(unsafe_code)]` across every systems crate) handles RAM-only Argon2id PIN custody, encrypted hash-chained WAL durability, fixed-size authenticated carrier gossip, Bitcoin Core JSON-RPC + reorg tracking, operator ceremony/recovery tooling, and bounded HTTP/1.1 transport. Policy calls cross a single-threaded C11 wire-bytes FFI bridge.

Protocol v2 revision-5 Rust guardians interoperate with pure-Lean guardians over plaintext loopback or the routable F74 TLS 1.3 profile. The transport uses rustls and authenticates peers against the sealed federation manifest.

## Architecture

| Layer | Location | Responsibility & Safety Boundary |
| --- | --- | --- |
| **Verified Bitcoin Codec** | `lean/packages/btc-codec-lean/` | Zero-Mathlib SegWit/legacy wire codec, BIP-143 preimage soundness, Bitcoin Core script-specific dust (`P2WPKH=294`, `P2WSH/P2TR=330`, `P2SH=540`, `P2PKH=546`, `OP_RETURN=0`). |
| **Verified Policy & Federation Kernel** | `lean/PolicyCore/` | Deterministic single-node & `t`-of-`n` federation state machine (`Types`, `Machine`, `Federation`): fee-inclusive Hot caps, reorg non-amplification, `SPN-26` fee-before-dust ordering, Duress hold + Lockdown, `NCH-21` 512-byte carrier framing, BIP-68 CSV recovery check, and `Poison` fail-closed. |
| **Machine-Checked Proofs** | `lean/PolicyProofs/` | 61 audited theorems (`PolicyAudit` + `leanchecker --fresh`): Law 1 single-node & federation pre-horizon `SILENCE`, Law 2 `Poison`/`Lockdown`/`Armed` irreversibility & `t`-of-`n` duress blocking quorum, Law 4 reorg non-amplification, Hot caps, `SPN-26`, `NCH-21` constant wire length, CSV lock soundness, and exact dust floors. |
| **C11 Wire-Bytes FFI** | `lean/PolicyFfi/`, `crates/policy-ffi/` | Static Lean archives + C11 shim (`LEAN_ABORT_ON_PANIC=1`) owned by one dedicated Rust OS thread (`OnceLock` + `mpsc::sync_channel`). Supports O(1) persistent `speculative_step` dry-runs without mutating committed state. |
| **RAM-Only Crypto** | `crates/policy-crypto/` | `ZeroizeOnDrop` Argon2id dual-slot PIN evaluation (`SPN-16`), pure-Rust `secp256k1` RFC 6979 low-S DER ECDSA signing, and PoP enrollment / echo-restore. **Raw PINs and private keys never enter Lean.** |
| **Encrypted WAL** | `crates/policy-wal/` | Encrypt-then-MAC (SHA-256-CTR + HMAC-SHA256) hash-chained append-only WAL (`0o600`, `fsync`), deterministic startup replay, and fail-closed `Poison` (`DUR-9`) on tamper/truncation. |
| **Bitcoin Core RPC, P2WSH & Escape** | `crates/policy-btc/` | Pure-std JSON-RPC 1.0 client (`scantxoutset` fallback), `ReorgTracker`, SegWit BIP-141/143 tx builder, P2WSH vault script + Bech32 + witness assembler, and Escape CPFP (`--max-child-fee`) builder. |
| **Carrier & Quorum** | `crates/policy-fed/` | Fixed-size 512-byte HMAC-SHA256 `CarrierWire` (`NCH-21`) with monotonic `(sender_id, epoch)` replay guard and serial-pass `t`-of-`n` `QuorumCoordinator`. |
| **Guardian Node** | `crates/policy-node/` | Bounded HTTP/1.1 server (`MAX_BODY_BYTES = 64 KiB`, `/healthz`, `/events`, `/sign`, `/tick`, `/reorg`, `/carrier`, `/poison`), WAL persistence, V9 mainnet refusal, and `btc-policy-node-rs` binary. |
| **Offline Verifier** | `crates/policy-verify/` | `btc-policy-verify-rs`: offline 5-file ceremony verifier & signing-request validator (schema rev 5, `WIR-43`, allowlist, `SPN-26`, Lean dust/CSV). |
| **Operator Kit** | `crates/policy-operator/` | Ceremony sealing, strict `WIR-43` `descriptor-backup.json` (`vault_descriptor` + `network`), V9 mainnet refusal, `test-sign` pre-validation, BIP-68 CSV recovery planning, and `btc-policy-operator-rs` binary. |

## Verification Gate

Run the full unpiped verification gate (Lean build, static archives, 61-theorem axiom audit, `leanchecker --fresh`, Rust workspace tests, and 19 planted negative-control mutations):

```bash
nix develop --command bash tools/check-all.sh
```

## Running Locally

```bash
nix develop --command cargo run -p policy-node --bin btc-policy-node-rs -- --network regtest --bind 127.0.0.1:8787
```

## Status

Experimental regtest/signet/testnet4 implementation; mainnet is explicitly refused (V9 gate). Do not use with real mainnet funds.

## Documentation

- [Revision-five guardian transport](docs/revision-five-transport.md)
- [Operator Guide](docs/operator-guide.md)
- [Protocol v2 Conformance Matrix](docs/conformance-matrix.md)
- [Formal Core](docs/formal-core.md)
- [Trust Boundary](docs/trust-boundary.md)
- [Security Policy](SECURITY.md)

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
