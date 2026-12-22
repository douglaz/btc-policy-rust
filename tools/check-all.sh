#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export LEAN_ABORT_ON_PANIC=1
export TMPDIR="${TMPDIR:-/tmp}"
mkdir -p "$TMPDIR"

echo "=== [1/6] Lean build (PolicyCore, PolicyProofs, PolicyFfi, PolicyAudit) ==="
(cd "$ROOT/lean" && lake build)

echo "=== [2/6] Lean static FFI archives ==="
(cd "$ROOT/lean" && lake build BtcCodec:static PolicyCore:static PolicyFfi:static)

echo "=== [3/6] Lean axiom & theorem audit ==="
(cd "$ROOT/lean" && lake exe policy-audit)

echo "=== [4/6] Independent kernel replay (leanchecker --fresh) ==="
(
  cd "$ROOT/lean"
  lake env leanchecker --fresh PolicyProofs
  lake env leanchecker --fresh PolicyFfi
)

echo "=== [5/6] Rust workspace tests (FFI, Argon2id crypto, live twin-node HTTP) ==="
(cd "$ROOT" && cargo test --workspace --locked)

echo "=== [6/6] Planted negative controls ==="
python3 "$ROOT/tools/check-controls.py"

echo "ALL GATES PASSED."
