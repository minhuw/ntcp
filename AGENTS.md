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

## RFC annotations
- Pay attention to the Duvet tests: `//=` / `//#` annotations and the `duvet/` ledgers are claims that must be accurate and true. When you change or delete RFC-annotated behaviour or its tests, update the annotations and their matching ledger entries in the same commit; never leave a claim about code that is gone. Duvet checks quotes and links, not whether a claim is true: read it against the code yourself.
- When you touch RFC-facing code or tests, run `python3 duvet/check_annotation_inventory.py --generate`; the commit gate does not.

## Acceptance
A change is done when it violates no RFC and the existing tests pass; behaviour need not match the old code.
- Run `nix develop -i -c scripts/gate.sh` once, on the commit that gets pushed. It builds in the checkout's own `target/gate` unless `CARGO_TARGET_DIR` is set.
- `scripts/gate.sh deep` adds the `stateright` models, the seeded stress run, Duvet and the shipped release builds. It runs nightly on GitHub Actions and before freezing a version for a formal measurement (one green GitHub Actions `deep.yml` run on that SHA covers all downstream repos; routine stream pins do not block on `deep`).
- A commit-gate test finishes well within 60 seconds, where it is killed, and waits for observable state instead of sleeping. Slower tests belong in the deep gate: exclude them in `.config/nextest.toml`, don't delete them.
- The gates run on any Linux host with Nix: no host names, host paths or host timers.

Report raw totals, with skips and failures that existed before listed separately. Don't add twin-connection tests, shadow comparisons or debug checks that recompute the old path, unless they are the cheapest way to find a real bug.

## Releases
- Measure performance on the latest master from time to time, not per commit, and bisect only after a regression.
