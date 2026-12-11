#!/usr/bin/env python3
from pathlib import Path
import subprocess
import sys
import tempfile

from harness import LIBRARY, ROOT, environment, setup_backend, wait_line
from socket_config import config_env


def isolated(binary, backend, pacing, egress_capacity=32, gso=False):
    env = environment()
    extra = {'io_egress_capacity': egress_capacity}
    if gso:
        extra |= {'io_gso_max_bytes': 65536, 'io_gso_max_segments': 16}
    if pacing != 'unset':
        extra['tcp_pacing'] = pacing
    settings, server_env, _ = setup_backend(backend, Path(binary).parent, extra, env)
    with subprocess.Popen([binary, '--server'], env=server_env,
                          stdout=subprocess.PIPE, text=True) as server:
        try:
            wait_line(server, 'READY')
            subprocess.run([binary], env=env | {'LD_PRELOAD': str(LIBRARY)} | config_env(
                               Path(binary).parent, **settings), check=True, timeout=30)
            assert server.wait(timeout=10) == 0
        finally:
            if server.poll() is None:
                server.kill()


def main():
    if len(sys.argv) == 5 and sys.argv[1] == '--isolated':
        isolated(*sys.argv[2:])
        return
    env = environment()
    subprocess.run(['cargo', 'build', '-p', 'ntcp-socket'], cwd=ROOT, env=env, check=True, timeout=180)
    with tempfile.TemporaryDirectory(prefix='ntcp-pacing-') as directory:
        binary = str(Path(directory) / 'pacing')
        subprocess.run(['cc', '-Wall', '-Wextra', '-Werror', '-O2',
                        str(Path(__file__).with_suffix('.c')), '-o', binary],
                       env=env, check=True, timeout=30)
        for value in ('', 'TRUE', '01', '2'):
            subprocess.run([binary, '--invalid'], env=env | {
                'LD_PRELOAD': str(LIBRARY), **config_env(
                    directory, io_interface='ntcp0', io_address='10.73.0.2', tcp_pacing=value)},
                check=True, timeout=10)
        for backend in ('tun', 'af-packet'):
            for pacing in ('unset', 'false', 'true'):
                subprocess.run(['unshare', '--user', '--map-root-user', '--net',
                                sys.executable, str(Path(__file__).resolve()),
                                '--isolated', binary, backend, pacing],
                               env=env, check=True, timeout=50)
                print(f'PASS {backend} pacing={pacing}: bidirectional transfer, idle, half-close')


if __name__ == '__main__':
    main()
