#!/usr/bin/env python3
import subprocess, sys, tempfile
from pathlib import Path
from harness import LIBRARY, build_adapter, compile_c, environment, preload_env, run_server_client, setup_backend, unshare_run


def isolated(binary, backend, pacing, egress_capacity=32, gso=False):
    extra = {'io_egress_capacity': egress_capacity}
    if gso: extra |= {'io_gso_max_bytes': 65536, 'io_gso_max_segments': 16}
    if pacing != 'unset': extra['tcp_pacing'] = pacing
    client_env, server_env, _ = setup_backend(backend, Path(binary).parent, extra)
    run_server_client([binary, '--server'], server_env, [binary], client_env, timeout=30)


def main():
    if len(sys.argv) == 5 and sys.argv[1] == '--isolated': isolated(*sys.argv[2:]); return
    env = environment(); build_adapter(env)
    with tempfile.TemporaryDirectory(prefix='ntcp-pacing-') as directory:
        binary = Path(directory) / 'pacing'
        compile_c(Path(__file__).with_suffix('.c'), binary, env=env)
        for value in ('', 'TRUE', '01', '2'):
            subprocess.run([str(binary), '--invalid'], env=preload_env(directory, virtual=True, tcp_pacing=value), check=True, timeout=10)
        for backend in ('tun', 'af-packet'):
            for pacing in ('unset', 'false', 'true'):
                unshare_run(__file__, '--isolated', binary, backend, pacing, env=env, timeout=50)
                print(f'PASS {backend} pacing={pacing}: bidirectional transfer, idle, half-close')


if __name__ == '__main__': main()
