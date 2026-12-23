#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
for path in Node Operator S25Core S25Proofs Verifier PolicyFfi/node.c PolicyFfi/secp.c PolicyFfi/v2_wire.c; do
  if [[ -e "$ROOT/lean/$path" || -L "$ROOT/lean/$path" ]]; then
    echo "Forbidden Lean source path: lean/$path" >&2
    exit 1
  fi
done
for crate in policy-crypto policy-wal policy-btc policy-fed policy-node policy-operator policy-verify; do
  for name in lib main; do
    path="$ROOT/crates/$crate/src/$name.rs"
    if [[ -f "$path" ]] && ! grep -Fxq '#![forbid(unsafe_code)]' "$path"; then
      echo "Missing unsafe-code prohibition: crates/$crate/src/$name.rs" >&2
      exit 1
    fi
  done
done

export LEAN_ABORT_ON_PANIC=1
export TMPDIR="${TMPDIR:-/tmp}"
mkdir -p "$TMPDIR"

echo "=== [1/7] Lean build (PolicyCore, PolicyProofs, PolicyFfi, PolicyAudit) ==="
(cd "$ROOT/lean" && lake build)

echo "=== [2/7] Lean static FFI archives ==="
(cd "$ROOT/lean" && lake build BtcCodec:static PolicyCore:static PolicyFfi:static)

echo "=== [3/7] Lean axiom & theorem audit ==="
(cd "$ROOT/lean" && lake exe policy-audit)

echo "=== [4/7] Independent kernel replay (leanchecker --fresh) ==="
(
  cd "$ROOT/lean"
  lake env leanchecker --fresh PolicyProofs
  lake env leanchecker --fresh PolicyFfi
)

echo "=== [5/7] Rust workspace tests (FFI, Argon2id crypto, live twin-node HTTP) ==="
(cd "$ROOT" && cargo test --workspace --locked)

echo "=== [6/7] Rust executable dynamic linkage ==="
(
  cd "$ROOT"
  cargo build --workspace --bins --locked
  target=$(cargo metadata --locked --no-deps --format-version 1 |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')
  for name in btc-policy-node-rs btc-policy-operator-rs btc-policy-verify-rs; do
    linkage=$(LC_ALL=C ldd "$target/debug/$name")
    if [[ "$linkage" =~ (^|[[:space:]/])lib(ssl|crypto|secp256k1|argon2)\.so([[:space:].]|$) ]]; then
      echo "Forbidden dynamic library in $name" >&2
      exit 1
    fi
    echo "Dynamic linkage PASS: $name"
  done
)

echo "=== [7/7] Planted negative controls ==="
python3 "$ROOT/tools/check-controls.py"

echo "ALL GATES PASSED."
