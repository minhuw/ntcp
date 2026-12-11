#!/usr/bin/env python3
"""Scalar/software-range native transfer differential; no hardware offload."""
from pathlib import Path
import sys
import tempfile

from harness import build_adapter, compile_c, unshare_run
from pacing import isolated


def main():
    if len(sys.argv) == 6 and sys.argv[1] == '--isolated':
        isolated(sys.argv[2], sys.argv[3], 'false', int(sys.argv[4]), sys.argv[5] == 'range')
        return
    build_adapter()
    with tempfile.TemporaryDirectory(prefix='ntcp-gso-') as directory:
        binary = Path(directory) / 'egress'
        compile_c(Path(__file__).with_name('egress.c'), binary, extra=('-pthread',))
        for backend in ('tun', 'af-packet'):
            for capacity in (1, 32):
                for mode in ('scalar', 'range'):
                    unshare_run(__file__, '--isolated', binary, backend, capacity, mode)
                    print(f'PASS {backend} capacity={capacity} {mode}: identical checked bidirectional payloads')


if __name__ == '__main__':
    main()
