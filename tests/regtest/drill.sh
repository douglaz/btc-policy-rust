#!/usr/bin/env bash
set -euo pipefail

# End-to-end Bitcoin Core regtest drill harness for btc-policy-rust.
# Runs ceremony sealing, WIR-43 backup verification, guardian startup with encrypted WAL,
# 3-of-5 federation tests, and F22 empirical silence verification.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export LEAN_ABORT_ON_PANIC=1

echo "=== [1/4] Operator ceremony & WIR-43 backup verification ==="
cargo test -p policy-operator --locked

echo "=== [2/4] End-to-end cryptographic P2WSH BIP-143 signing & CSV recovery ==="
cargo test -p policy-node --test p2wsh_signing_e2e --locked

echo "=== [3/4] 3-of-5 live twin-federation drill & carrier quorum block ==="
cargo test -p policy-node --test federation_drill --locked

echo "=== [4/4] F22 interleaved 8-pair zero-byte-divergence SILENCE & ECDSA audit ==="
cargo test -p policy-node --test f22_silence --locked

echo "REGTEST DRILL HARNESS PASS."
