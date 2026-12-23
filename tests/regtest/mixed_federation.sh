#!/usr/bin/env bash
# Exercise mixed revision-five guardians over loopback and routable transports.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
work=${BTC_POLICY_M1_WORK:-"$repo/../btc-policy-rust-m1"}
work=$(realpath -m -- "$work")
reference=${BTC_POLICY_LEAN_REF_BIN:-"$work/lean-ref/.lake/build/bin"}
reference=$(realpath -- "$reference")
source=$(cd -- "$reference/../../.." && pwd)
bitcoind=$(realpath -- "${BITCOIND_BIN:-/run/current-system/sw/bin/bitcoind}")
mkdir -p -- "$work/tmp" "$work/cargo" "$work/cache"
export TMPDIR="$work/tmp"
export CARGO_HOME=${CARGO_HOME:-"$work/cargo"}
export XDG_CACHE_HOME=${XDG_CACHE_HOME:-"$work/cache"}
cd -- "$repo"
cargo build --locked -p policy-node -p policy-operator -p policy-verify
binaries=$(realpath -- "${CARGO_TARGET_DIR:-"$repo/target"}/debug")
for name in btc-policy-node btc-policy-operator btc-policy-verify; do
    test -x "$reference/$name"
done
test -x "$bitcoind"
private=$(mktemp -d -- "$work/mixed.XXXXXXXX")
# The mount point and all cache paths live in the work folder. The private PID namespace
# provides a final cleanup fence when either the test or its supervising unit is interrupted.
exec nix develop "path:$source" --no-update-lock-file --command \
    unshare --user --map-root-user --mount --propagation private --net --pid \
    --fork --kill-child --forward-signals \
    bash -eu -c '
        mount -t tmpfs -o mode=0700,nodev,nosuid tmpfs "$1"
        ip link set lo up
        export TMPDIR="$1"
        exec python3 -B -I "$2" "$1" "$3" "$4" "$5" "$6"
    ' mixed-federation "$private" "$repo/tests/regtest/mixed_federation.py" \
    "$source" "$reference" "$binaries" "$bitcoind"
