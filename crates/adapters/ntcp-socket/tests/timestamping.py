#!/usr/bin/env python3
import concurrent.futures
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

from harness import LIBRARY, ROOT, build_adapter, compile_c, environment, setup_backend, unshare_run, wait_line
from socket_config import config_env


def isolated(binary, backend):
    env = environment()
    settings, server_env, _ = setup_backend(backend, Path(binary).parent, env=env)
    client_env = env | {'LD_PRELOAD': str(LIBRARY)} | config_env(Path(binary).parent, **settings)

    def echo(listener):
        listener.settimeout(10)
        with listener.accept()[0] as conn:
            conn.settimeout(10)
            data = b''
            while len(data) < 9:
                chunk = conn.recv(9 - len(data))
                assert chunk, 'unexpected EOF'
                data += chunk
            conn.sendall(data)
            assert conn.recv(1) == b''

    if backend == 'af-packet':
        with subprocess.Popen([binary, '--server'], env=server_env,
                              stdout=subprocess.PIPE, text=True) as server:
            try:
                wait_line(server, 'READY')
                subprocess.run([binary], env=client_env, check=True, timeout=20)
                assert server.wait(timeout=10) == 0
            finally:
                if server.poll() is None:
                    server.kill()
        return

    with socket.socket() as listener, concurrent.futures.ThreadPoolExecutor() as pool:
        listener.bind(('10.73.0.1', 16380))
        listener.listen()
        task = pool.submit(echo, listener)
        subprocess.run([binary], env=client_env, check=True, timeout=20)
        task.result(timeout=10)


def main():
    if len(sys.argv) == 4 and sys.argv[1] == '--isolated':
        isolated(sys.argv[2], sys.argv[3])
        return
    env = environment()
    build_adapter(env)
    with tempfile.TemporaryDirectory(prefix='ntcp-timestamp-') as directory:
        binary = Path(directory) / 'timestamping'
        compile_c(Path(__file__).with_suffix('.c'), binary, env=env)
        subprocess.run([binary, '--invalid'], env=env | {
            'LD_PRELOAD': str(LIBRARY), **config_env(directory, io_backend='af-packet')},
            check=True, timeout=10)
        for backend in ('tun', 'af-packet'):
            unshare_run(__file__, '--isolated', binary, backend, env=env, timeout=40)
            print(f'PASS {backend}: actual RX software and core ACK; no physical HW claim')


if __name__ == '__main__':
    main()
