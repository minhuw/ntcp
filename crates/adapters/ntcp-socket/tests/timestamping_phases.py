#!/usr/bin/env python3
"""Live software phases, never injected completions or a hardware claim."""
import argparse
from pathlib import Path
import platform
import sys
import tempfile

from harness import build_adapter, compile_c, unshare_run
import timestamping


def main():
    if len(sys.argv) == 4 and sys.argv[1] == '--isolated':
        timestamping.isolated(sys.argv[2], sys.argv[3])
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--backend', choices=['tun', 'af-packet', 'both'], default='both')
    args = parser.parse_args()
    backends = ['tun', 'af-packet'] if args.backend == 'both' else [args.backend]
    if 'af-packet' in backends and tuple(map(int, platform.release().split('.')[:2])) < (6, 13):
        parser.error('AF_PACKET explicit TX IDs require Linux >=6.13; run in the modern-kernel VM')
    build_adapter(locked=True)
    with tempfile.TemporaryDirectory(prefix='ntcp-timestamp-phases-') as directory:
        binary = Path(directory) / 'timestamping-phases'
        compile_c(Path(__file__).with_suffix('.c'), binary)
        for backend in backends:
            unshare_run(__file__, '--isolated', binary, backend, timeout=40)
            print(f'PASS {backend}: live software SCHED/SND/ACK, no physical HW claim')


if __name__ == '__main__':
    main()
