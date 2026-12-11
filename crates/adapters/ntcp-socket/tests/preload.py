#!/usr/bin/env python3
from pathlib import Path
import subprocess
import tempfile

from harness import LIBRARY, build_adapter, clean_env, compile_c


def main():
    env = clean_env()
    build_adapter(env)
    assert LIBRARY.is_file(), LIBRARY
    with tempfile.TemporaryDirectory(prefix='ntcp-preload-') as directory:
        executable = Path(directory) / 'preload'
        compile_c(Path(__file__).with_suffix('.c'), executable, extra=('-D_FORTIFY_SOURCE=2',), env=env)
        subprocess.run([executable], env=env, check=True, timeout=15)
        subprocess.run([executable], env=env | {'LD_PRELOAD': str(LIBRARY)}, check=True, timeout=15)
    print('PASS: native file/socket/UDP, vectored I/O, readiness, fcntl, dup, and fork passthrough')


if __name__ == '__main__':
    main()
