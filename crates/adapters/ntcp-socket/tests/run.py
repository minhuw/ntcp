#!/usr/bin/env python3
"""Unified L3 C ABI / LD_PRELOAD + L4 TUN/netem socket test runner."""
import argparse, platform, re, subprocess, sys, time
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from harness import VALID_PROFILES, build_adapter, clean_env, library_path, zerocopy_refused


def kernel_major_minor():
    match = re.match(r'^(\d+)\.(\d+)', platform.release())
    if not match:
        return (0, 0)
    return int(match.group(1)), int(match.group(2))


def build_plan(*, skip_netem=False):
    kernel = kernel_major_minor()
    ts_modern = kernel >= (6, 13)
    ts_args = ['--backend', 'both'] if ts_modern else ['--backend', 'tun']
    ts_label = 'linux-tun + ntcp-loopback' if ts_modern else 'linux-tun'
    ts_skip_note = (
        None if ts_modern else
        f'AF_PACKET explicit TX IDs [ntcp-loopback] skipped (kernel {platform.release()} < 6.13)'
    )

    prebuild = [
        ('test_socket_config.py', 'native', [], None),
        ('boundary_mask.py', 'native', [], None),
        ('redis.py', 'native', ['--self-check'], None),
    ]
    adapter = [
        ('preload.py', 'native', [], None),
        ('descriptors.py', 'linux-tun', [], None),
        ('socket_features.py', 'linux-tun', [], None),
        ('stream_controls.py', 'linux-tun', [], None),
        ('linux_semantics.py', 'linux-tun', [], None),
        ('large_write.py', 'linux-tun', [], 'MSG_ZEROCOPY over Linux TCP skipped (RLIMIT_MEMLOCK too low)' if zerocopy_refused(150000) else None),
        ('file_transfer.py', 'linux-tun', [], None),
        ('linux_boundary.py', 'linux-tun', [], None),
        ('abi_safety.py', 'linux-tun', [], None),
        ('pacing.py', 'linux-tun + ntcp-loopback', [], None),
        ('egress.py', 'linux-tun + ntcp-loopback', [], None),
        ('gso.py', 'linux-tun + ntcp-loopback', [], None),
        ('pmtud_live.py', 'linux-tun + ntcp-loopback', [], None),
        ('timestamping.py', 'linux-tun + ntcp-loopback', [], None),
        ('timestamping_phases.py', ts_label, ts_args, ts_skip_note),
        ('redis.py', 'linux-tun', [], None),
    ]
    if not skip_netem:
        adapter.append(('redis.py', 'linux-tun', ['--netem'], None))
    return prebuild, adapter


def display_name(script, extra_args):
    return f'{script} {" ".join(extra_args)}' if extra_args else script


def matches_filter(name, filters):
    if not filters:
        return True
    return any(token in name for token in filters)


def run_entry(script, label, extra_args, env, skip_note):
    name = display_name(script, extra_args)
    print(f'=== [{label}] {name} ===', flush=True)
    if skip_note:
        print(f'NOTE [{label}] {script}: {skip_note}', flush=True)
    cmd = [sys.executable, str(HERE / script), *extra_args]
    t0 = time.monotonic()
    proc = subprocess.run(cmd, env=env)
    elapsed = time.monotonic() - t0
    ok = proc.returncode == 0
    status = 'PASS' if ok else f'FAIL(rc={proc.returncode})'
    print(f'--- {status} [{label}] {name} ({elapsed:.2f}s) ---', flush=True)
    return {'name': name, 'label': label, 'ok': ok, 'rc': proc.returncode, 'elapsed': elapsed, 'skip_note': skip_note}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cargo-profile', choices=VALID_PROFILES, default='debug',
                        help='Cargo profile for libntcp_socket.so (default: debug)')
    parser.add_argument('--filter', action='append', default=[],
                        help='Run only entries containing this substring (repeatable)')
    parser.add_argument('--skip-netem', action='store_true',
                        help='Skip redis.py --netem bidirectional TUN+IFB chaos test')
    parser.add_argument('--no-build', action='store_true',
                        help='Test the libntcp_socket.so already in the target directory')
    args = parser.parse_args()

    prebuild, adapter = build_plan(skip_netem=args.skip_netem)
    selected_pre = [entry for entry in prebuild if matches_filter(display_name(entry[0], entry[2]), args.filter)]
    selected_adapter = [entry for entry in adapter if matches_filter(display_name(entry[0], entry[2]), args.filter)]
    if not selected_pre and not selected_adapter:
        raise SystemExit(f'no L3/L4 socket tests matched --filter {args.filter!r}')

    started = time.monotonic()
    base_env = clean_env() | {'NTCP_CARGO_PROFILE': args.cargo_profile, 'PYTHONDONTWRITEBYTECODE': '1'}
    base_env.pop('NTCP_SKIP_BUILD', None)
    if args.no_build:
        base_env['NTCP_SKIP_BUILD'] = '1'

    results = []
    for script, label, extra_args, skip_note in selected_pre:
        results.append(run_entry(script, label, extra_args, base_env, skip_note))

    if selected_adapter:
        t_build = time.monotonic()
        lib = build_adapter(base_env, profile=args.cargo_profile)
        if not lib.is_file():
            raise RuntimeError(f'build did not produce {lib}')
        print(f'=== {"using" if args.no_build else "built"} {lib} (profile={args.cargo_profile}, {time.monotonic() - t_build:.2f}s) ===', flush=True)
        run_env = base_env | {'NTCP_SKIP_BUILD': '1'}
        for script, label, extra_args, skip_note in selected_adapter:
            results.append(run_entry(script, label, extra_args, run_env, skip_note))

    total = time.monotonic() - started
    passed = sum(1 for r in results if r['ok'])
    failed = [r for r in results if not r['ok']]
    skips = [r for r in results if r['skip_note']]

    print('\n=== L3/L4 Socket ABI Summary ===', flush=True)
    print(f'profile={args.cargo_profile} library={library_path(args.cargo_profile, base_env)} kernel={platform.release()}', flush=True)
    for r in results:
        tag = 'PASS' if r['ok'] else f'FAIL({r["rc"]})'
        note = f' | {r["skip_note"]}' if r['skip_note'] else ''
        print(f'  {tag:8s} [{r["label"]:25s}] {r["name"]:38s} {r["elapsed"]:6.2f}s{note}', flush=True)
    print(f'TOTAL: {passed}/{len(results)} passed, {len(failed)} failed, {len(skips)} partial-backend skip note(s), {total:.2f}s', flush=True)
    if failed:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
