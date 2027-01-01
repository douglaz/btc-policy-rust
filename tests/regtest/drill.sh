#!/usr/bin/env bash
set -euo pipefail

# Backups, coordinator setup, Recovery and serving guardians on Bitcoin Core regtest.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
export LEAN_ABORT_ON_PANIC=1

echo "=== [1/4] The operator's program ==="
cargo test -p policy-operator --locked

echo "=== [2/4] Live Bitcoin Core: coordinator setup ==="
cargo build --locked -p policy-node -p policy-operator
target=$(cargo metadata --locked --no-deps --format-version 1 |
  python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')
cargo test -p policy-node --locked --test guardian_start --no-run
python3 -B tests/regtest/setup.py "$target/debug" "${BITCOIND_BIN:-bitcoind}"
unshare --user --map-root-user --net --fork --kill-child bash -euc '
    ip link set lo up
    hosts=(192.0.2.11 192.0.2.12 192.0.2.13 192.0.2.14 192.0.2.15)
    for host in "${hosts[@]}"; do
        ip addr add "$host/32" dev lo
    done
    cargo test -p policy-node --locked --offline --test guardian_start -- --ignored
    exec python3 -B tests/regtest/setup.py "$1" "$2" "${hosts[@]}"
' isolated-regtest "$target/debug" "${BITCOIND_BIN:-bitcoind}"

export BTC_POLICY_REGTEST_BITCOIND=1
echo "=== [3/4] Live Bitcoin Core: a Recovery with every guardian gone ==="
cargo test -p policy-operator --locked --test recover

echo "=== [4/4] Live Bitcoin Core: scans, Escape, reorganizations and the vault wallet ==="
cargo test -p policy-node --locked --lib live_bitcoind_ -- --test-threads=1

echo "REGTEST DRILL HARNESS PASS."
