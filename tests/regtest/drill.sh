#!/usr/bin/env bash
set -euo pipefail

# The ceremony and backup tests, then whole guardians on a live Bitcoin Core regtest.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
export LEAN_ABORT_ON_PANIC=1

echo "=== [1/2] Operator ceremony, backup verification and watch ==="
cargo test -p policy-operator --locked

echo "=== [2/2] Live Bitcoin Core: scans, Escape, reorganizations and the vault wallet ==="
export BTC_POLICY_REGTEST_BITCOIND=1
cargo test -p policy-node --locked --lib live_bitcoind_ -- --test-threads=1

echo "REGTEST DRILL HARNESS PASS."
