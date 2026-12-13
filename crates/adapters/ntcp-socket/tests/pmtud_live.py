#!/usr/bin/env python3
"""Isolated native MTU-drop regression; never changes host interfaces."""
import subprocess, sys, tempfile
from pathlib import Path
from harness import build_adapter, compile_c, environment, setup_backend, unshare_run, wait_line


def isolated(binary, backend):
    env = environment()
    client_env, server_env, interfaces = setup_backend(backend, Path(binary).parent, {'io_output_reservation_timeout_ms': '1000'}, env)
    with subprocess.Popen([binary, 'server', backend], env=server_env, stdout=subprocess.PIPE, text=True) as server:
        client = None
        try:
            wait_line(server, 'READY')
            client = subprocess.Popen([binary, 'client', backend], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=client_env)
            wait_line(client, 'CONNECTED')
            for iface in interfaces: subprocess.run(['ip', 'link', 'set', iface, 'mtu', '600'], env=env, check=True, timeout=10)
            output, _ = client.communicate('x', timeout=30)
            assert client.returncode == 0 and server.wait(timeout=10) == 0
            print(output + server.stdout.read(), end='')
        finally:
            for proc in (client, server):
                if proc is not None and proc.poll() is None: proc.kill(); proc.wait()


def main():
    if len(sys.argv) == 4 and sys.argv[1] == '--isolated': isolated(*sys.argv[2:]); return
    build_adapter()
    with tempfile.TemporaryDirectory(prefix='ntcp-pmtud-') as directory:
        binary = Path(directory) / 'pmtud-live'
        compile_c(Path(__file__).with_suffix('.c'), binary)
        for backend in ('tun', 'af-packet'):
            unshare_run(__file__, '--isolated', binary, backend)
            print(f'PASS {backend}: live 1500->600, data integrity, future connection')


if __name__ == '__main__': main()
