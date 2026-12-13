#!/usr/bin/env python3
import subprocess, sys, tempfile
from pathlib import Path
from harness import LIBRARY, build_adapter, compile_c, environment, run_peer, run_server_client, setup_backend, unshare_run
from socket_config import config_env


def isolated(binary, backend):
    client_env, server_env, _ = setup_backend(backend, Path(binary).parent)
    def echo(listener):
        with listener.accept()[0] as conn:
            conn.settimeout(10); data = b''
            while len(data) < 9:
                chunk = conn.recv(9 - len(data)); assert chunk, 'unexpected EOF'; data += chunk
            conn.sendall(data); assert conn.recv(1) == b''
    if backend == 'af-packet':
        run_server_client([binary, '--server'], server_env, [binary], client_env, timeout=20); return
    run_peer('10.73.0.1', 16380, echo, [binary], env=client_env, timeout=20, peer_timeout=10, listen_timeout=10)


def main():
    if len(sys.argv) == 4 and sys.argv[1] == '--isolated': isolated(sys.argv[2], sys.argv[3]); return
    env = environment(); build_adapter(env)
    with tempfile.TemporaryDirectory(prefix='ntcp-timestamp-') as directory:
        binary = Path(directory) / 'timestamping'
        compile_c(Path(__file__).with_suffix('.c'), binary, env=env)
        subprocess.run([binary, '--invalid'], env=env | {'LD_PRELOAD': str(LIBRARY), **config_env(directory, io_backend='af-packet')},
                       check=True, timeout=10)
        for backend in ('tun', 'af-packet'):
            unshare_run(__file__, '--isolated', binary, backend, env=env, timeout=40)
            print(f'PASS {backend}: actual RX software and core ACK; no physical HW claim')


if __name__ == '__main__': main()
