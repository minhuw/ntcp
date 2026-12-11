#!/usr/bin/env python3
"""Isolated native MTU-drop regression; never changes host interfaces."""
from pathlib import Path
import subprocess
import sys
import tempfile

from harness import LIBRARY, build_adapter, compile_c, environment, setup_backend, unshare_run, wait_line
from socket_config import config_env


def isolated(binary, backend):
    env = environment()
    settings, server_env, interfaces = setup_backend(
        backend, Path(binary).parent, {'io_output_reservation_timeout_ms': '1000'}, env)
    with subprocess.Popen([binary, 'server', backend], env=server_env,
                          stdout=subprocess.PIPE, text=True) as server:
        client = None
        try:
            wait_line(server, 'READY')
            client = subprocess.Popen(
                [binary, 'client', backend], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                text=True, env=env | {'LD_PRELOAD': str(LIBRARY)} | config_env(
                    Path(binary).parent, **settings))
            wait_line(client, 'CONNECTED')
            for interface in interfaces:
                subprocess.run(['ip', 'link', 'set', interface, 'mtu', '600'],
                               env=env, check=True, timeout=10)
            output, _ = client.communicate('x', timeout=30)
            assert client.returncode == 0
            assert server.wait(timeout=10) == 0
            print(output + server.stdout.read(), end='')
        finally:
            for process in (client, server):
                if process is not None and process.poll() is None:
                    process.kill()
                    process.wait()


def main():
    if len(sys.argv) == 4 and sys.argv[1] == '--isolated':
        isolated(*sys.argv[2:])
        return
    build_adapter()
    with tempfile.TemporaryDirectory(prefix='ntcp-pmtud-') as directory:
        binary = Path(directory) / 'pmtud-live'
        compile_c(Path(__file__).with_suffix('.c'), binary)
        for backend in ('tun', 'af-packet'):
            unshare_run(__file__, '--isolated', binary, backend)
            print(f'PASS {backend}: live 1500->600, data integrity, future connection')


if __name__ == '__main__':
    main()
