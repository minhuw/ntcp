#!/usr/bin/env python3
import concurrent.futures
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

from harness import build_adapter, clean_env, compile_c, preload_env, setup_tun, unshare_run


def isolated(executable):
    setup_tun()

    def echo(client):
        with client:
            client.settimeout(20)
            while True:
                try:
                    data = client.recv(1024)
                except ConnectionResetError:
                    return 'reset'
                if not data:
                    return 'fin'
                client.sendall(data)

    parent = Path(executable).parent
    for env, args in ((clean_env(), []), (preload_env(parent, preload=True), []),
                      (preload_env(parent, virtual=True), ['--virtual'])):
        with socket.socket() as listener, concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(('10.73.0.1', 16382))
            listener.listen()
            listener.settimeout(20)

            def accept():
                tasks = [pool.submit(echo, listener.accept()[0]) for _ in range(3)]
                return [task.result(timeout=20) for task in tasks]

            accepted = pool.submit(accept)
            subprocess.run([executable, *args], env=env, check=True, timeout=30)
            assert len(accepted.result(timeout=20)) == 3
    print('PASS: native/TUN descriptor aliases, replacement, epoll lifetime and ONESHOT')


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--isolated':
        isolated(sys.argv[2])
        return
    build_adapter()
    with tempfile.TemporaryDirectory(prefix='ntcp-descriptors-') as directory:
        executable = Path(directory) / 'descriptors'
        compile_c(Path(__file__).with_suffix('.c'), executable)
        unshare_run(__file__, '--isolated', executable, timeout=100)


if __name__ == '__main__':
    main()
