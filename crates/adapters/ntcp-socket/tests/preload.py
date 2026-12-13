#!/usr/bin/env python3
import subprocess, tempfile
from pathlib import Path
from harness import LIBRARY, build_adapter, clean_env, compile_c


def main():
    env = clean_env(); build_adapter(env); assert LIBRARY.is_file(), LIBRARY
    with tempfile.TemporaryDirectory(prefix='ntcp-preload-') as directory:
        exe = Path(directory) / 'preload'
        compile_c(Path(__file__).with_suffix('.c'), exe, extra=('-D_FORTIFY_SOURCE=2',), env=env)
        for run_env in (env, env | {'LD_PRELOAD': str(LIBRARY)}):
            subprocess.run([exe], env=run_env, check=True, timeout=15)
    print('PASS: native file/socket/UDP, vectored I/O, readiness, fcntl, dup, and fork passthrough')


if __name__ == '__main__': main()
