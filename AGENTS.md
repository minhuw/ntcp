# Agent instructions

## Documents
- `docs/` and READMEs hold only durable usage, design decisions and compatibility behaviour: no run totals, progress or diagnostics.

## Code
- Production code needs a purpose of its own, never just a passing test: no fixture-specific behaviour, arbitrary constants or special cases. If a test contradicts a justified implementation, keep its original result and record the difference.
- Optimize hot paths for the common case, as Linux does: a rare case that costs one dropped or stale packet must not add per-packet work. Keep the checks on remote input, memory safety and buffer memory (`BufferMemory`).
- Never change state inside `debug_assert!`; builds without debug assertions skip it. Bind the result first, then assert it.
- A `stateright` proof runs `Model` with `spawn_bfs()` over real production state, or replays real production code with snapshots that keep distinct states distinct. It checks safety and bounded progress, and shows with `Property::sometimes` that every regime is reached. Hand-written loops, random fuzzers and abstract models are tests; call them that. `stateright` stays a dev-dependency.

## Builds
- Dev and test tools come from Nix; scripts must not use host-installed ones. The host provides only what Nix can't: KVM, VFIO/SR-IOV, hugepages, user namespaces, sudo, sysctls and the Docker daemon.
- Give every checkout its own Cargo target directory and reuse it there. Two checkouts sharing one can link each other's libraries and fail falsely. Delete the build output and temporary files you or your tests created before you finish.

## Rule 10: acceptance
A change is done when it violates no RFC and the existing tests pass; behaviour need not match the old code. Verify a change set once, on the commit that gets pushed:
- `cargo nextest run --workspace`
- `cargo nextest run --workspace --cargo-profile test-release`
- `cargo clippy --workspace --lib -- -D clippy::debug_assert_with_mut_call`
- `cargo nextest run -p ntcp-io-dpdk --features test-pmd --cargo-profile test-release`
- when `ntcp-socket` or wire behaviour changes: `crates/adapters/ntcp-socket/tests/run.py --cargo-profile test-release` and `integration/rfc_host/run.py --require-netns --cargo-profile test-release`

Report raw totals, with skips and failures that existed before listed separately. Don't add twin-connection tests, shadow comparisons or debug checks that recompute the old path, unless they are the cheapest way to find a real bug.

## Releases
- One designated owner handles ntcp in `#netstackbench`: pushes, acceptance records and the revisions that Stackbench and xylem pin.
- Stackbench and xylem move to a newer ntcp when a batch is worth it, not at every commit. A results table keeps one server and one client revision throughout, unless it compares revisions on purpose.
- Fix regressions forward instead of rolling back. Measure performance on the latest master from time to time, not per commit, and bisect only after a regression.
