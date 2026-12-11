#!/usr/bin/env python3
"""Serial native paced multiflow smoke; copying backends, not GSO/wire timing."""
from pathlib import Path
import sys
import tempfile

from harness import build_adapter, compile_c, unshare_run
from pacing import isolated


def main():
    if len(sys.argv) == 5 and sys.argv[1] == '--isolated':
        isolated(sys.argv[2], sys.argv[3], 'true', int(sys.argv[4]))
        return
    build_adapter()
    with tempfile.TemporaryDirectory(prefix='ntcp-egress-') as directory:
        binary = Path(directory) / 'egress'
        compile_c(Path(__file__).with_suffix('.c'), binary, extra=('-pthread',))
        for backend in ('tun', 'af-packet'):
            for capacity in (1, 32):
                unshare_run(__file__, '--isolated', binary, backend, capacity)
                print(f'PASS {backend} capacity={capacity}: 4 paced flows, bounded pool, checked bidirectional payloads')


if __name__ == '__main__':
    main()
