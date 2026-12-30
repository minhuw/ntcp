#!/usr/bin/env bash
# The acceptance gate: every step runs even after another failed, except the wire cases, which
# need their build. Commit mode compiles one debug feature set once; deep mode tests what ships.
set -euo pipefail

usage='Usage: nix develop -i -c scripts/gate.sh [deep]'
case $#:${1-} in
    0:) mode=commit ;;
    1:deep) mode=deep ;;
    1:--help) echo "$usage"; exit 0 ;;
    *) echo "$usage" >&2; exit 2 ;;
esac
: "${IN_NIX_SHELL:?$usage}"
root=$(dirname "$(dirname "$(realpath "$0")")")
CARGO_TARGET_DIR=$(realpath -m "${CARGO_TARGET_DIR:-$root/target/gate}")
export CARGO_TARGET_DIR
cd "$root"

# The DPDK PMD and TX acceptance tests (test-native-tx-acceptance implies test-pmd), the
# recorders, and what the wire suites' binaries need. The second line repeats what dev-dependencies
# turn on: without it the plain build would see other features than the tests and compile ntcp again.
features=ntcp-io-dpdk/test-native-tx-acceptance,ntcp-io-dpdk/arrival-log,ntcp-io-dpdk/rx-poll-window
features+=,ntcp-native/tx-acceptance,ntcp-native/arrival-log,ntcp-host/test-support,ntcp-io/example-support
features+=,ntcp-io-mlx5/native,ntcp-socket/tfo-linux-cookie

trap 'trap - TERM; kill 0' INT TERM
status=0
summary=()

# Run a step in the background: bash handles a signal during `wait`, but not during a
# foreground command.
step() {
    local name=$1 code=0 start=$SECONDS
    shift
    echo "+ $*"
    "$@" &
    wait "$!" || code=$?
    summary+=("$(printf '%-7s %5ds  exit %d' "$name" $((SECONDS - start)) "$code")")
    if ((code)); then
        status=1
        echo "FAILED ($code) $*" >&2
        return "$code"
    fi
}

# Each wire case mostly waits, so more run than a small host has CPUs. They also measure time, which
# too many at once disturb on any host.
wire() {
    local jobs=$((2 * $(nproc)))
    step wire cargo nextest run --locked "$@" -E 'binary(wire)' -j "$((jobs < 8 ? jobs : 8))" || :
}

commit() {
    local scope=(--workspace --lib --bins --tests --features "$features" -P commit)
    step clippy cargo clippy --locked --workspace --lib --features "$features" -- \
        -D clippy::debug_assert_with_mut_call || :
    step unit cargo nextest run --locked "${scope[@]}" -E 'not binary(wire)' || :
    step build cargo build --locked --workspace --lib --bins --features "$features" && wire "${scope[@]}"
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

release() {
    # Cargo runs no LTO on a crate that builds an rlib besides a cdylib: see ntcp-socket's [lib].
    cargo rustc --locked --release -p ntcp-socket --lib --crate-type cdylib &&
        cargo build --locked --release -p ntcp-rfc-host -p ntcp-path-control --bins
}

deep() {
    step unit cargo nextest run --locked --workspace --cargo-profile test-release -P deep \
        -E 'not binary(wire)' || :
    step pmd cargo nextest run --locked -p ntcp-io-dpdk --features test-native-tx-acceptance \
        --cargo-profile test-release -P deep || :
    step duvet duvet || :
    step build release &&
        wire -p ntcp-rfc-host -p ntcp-path-control --test wire --cargo-profile release -P deep
}

"$mode" || :
printf '%s\n' '' "$mode gate at $(git rev-parse HEAD)$([[ -z $(git status --porcelain) ]] || echo ' + local changes')" "${summary[@]}"
exit "$status"
