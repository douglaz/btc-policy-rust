#!/usr/bin/env bash
set -euo pipefail

# The ceremony and backup tests, then a Recovery without guardians and whole guardians on a live
# Bitcoin Core regtest.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
export LEAN_ABORT_ON_PANIC=1

echo "=== [1/3] Operator ceremony, backup verification and watch ==="
cargo test -p policy-operator --locked

export BTC_POLICY_REGTEST_BITCOIND=1
echo "=== [2/3] Live Bitcoin Core: a Recovery with every guardian gone ==="
cargo test -p policy-operator --locked --test recover

echo "=== [3/3] Live Bitcoin Core: scans, Escape, reorganizations and the vault wallet ==="
cargo test -p policy-node --locked --lib live_bitcoind_ -- --test-threads=1

echo "REGTEST DRILL HARNESS PASS."
