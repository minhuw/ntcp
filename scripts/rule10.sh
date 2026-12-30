#!/usr/bin/env bash
set -euo pipefail

usage='Usage: nix develop -i -c scripts/rule10.sh [--wire]'
wire=0
case $#:${1-} in
    0:) ;;
    1:--wire) wire=1 ;;
    1:--help) echo "$usage"; exit 0 ;;
    *) echo "$usage" >&2; exit 2 ;;
esac
: "${IN_NIX_SHELL:?$usage}"
cd "$(dirname "$0")/.."

# Split the caller's CPU allowance between the lanes that build Rust code.
jobs=$(( $(nproc) / (2 + wire) ))
export CARGO_BUILD_JOBS=$((jobs > 0 ? jobs : 1))
export NEXTEST_TEST_THREADS=$CARGO_BUILD_JOBS NEXTEST_STATUS_LEVEL=slow

run() {
    echo "+ $*"
    "$@" || { failed=$?; echo "FAILED ($failed) $*" >&2; }
}

debug() {
    run cargo nextest run --workspace
    run cargo clippy --workspace --lib -- -D clippy::debug_assert_with_mut_call
}

release() {
    run cargo nextest run --workspace --cargo-profile test-release
    run cargo nextest run -p ntcp-io-dpdk --features test-pmd --cargo-profile test-release
    if ((wire)); then
        run python3 crates/adapters/ntcp-socket/tests/run.py --cargo-profile test-release
    fi
}

duvet() {
    # The checker also saves the full report in workbench/rfc-annotation-gap/current/outcome.json.
    python3 duvet/check_annotation_inventory.py --generate | python3 -c '
import json, sys
if data := sys.stdin.read():
    report = json.loads(data)
    print(json.dumps({k: report[k] for k in ("complete", "strict_coverage", "totals")}))
    sys.exit(report["strict_exit"])'
}

rfc() {
    run duvet
    if ((wire)); then
        run python3 integration/rfc_host/run.py --require-netns --cargo-profile test-release
    fi
}

lane() {
    local failed=0
    export CARGO_TARGET_DIR="$PWD/target/rule10/$1"
    { "$1"; exit "$failed"; } 2>&1 | sed -u "s/^/[$1] /"
}

trap 'trap - TERM; kill 0' INT TERM
pids=()
for name in debug release rfc; do
    lane "$name" &
    pids+=("$!")
done

status=0
for pid in "${pids[@]}"; do
    wait "$pid" || status=$?
done
exit "$status"
