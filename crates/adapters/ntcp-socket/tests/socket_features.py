#!/usr/bin/env python3
"""Native Linux differential checks; --native-only needs no core build or TUN."""
import concurrent.futures
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading

from harness import build_adapter, clean_env, compile_c, preload_env, setup_tun, unshare_run


def run(executable, virtual=False, preload=False):
    env = preload_env(Path(executable).parent, virtual=virtual, preload=preload)
    host = '10.73.0.1' if virtual else '127.0.0.1'

    def peer(listener):
        listener.settimeout(15)
        with listener.accept()[0] as client:
            client.settimeout(15)
            for command, response in ((b'A', b'abcdef'), (b'B', b'xyz'),
                                      (b'C', b'c'), (b'D', b'd'), (b'E', b'e'), (b'F', b'fin')):
                assert client.recv(1) == command
                client.sendall(response)
            client.shutdown(socket.SHUT_WR)
            assert client.recv(1) == b''

    with socket.socket() as listener, concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        listener.bind((host, 0))
        listener.listen()
        task = pool.submit(peer, listener)
        subprocess.run([str(executable), host, str(listener.getsockname()[1]),
                        'managed' if virtual else 'native'], env=env, check=True, timeout=25)
        task.result(timeout=5)

    for mode in ('lowwater', 'admission'):
        done = threading.Event()
        def blocked_peer(listener):
            listener.settimeout(15)
            with listener.accept()[0]:
                assert done.wait(20)
        with socket.socket() as listener, concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            if mode == 'lowwater':
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            listener.bind((host, 0))
            listener.listen()
            task = pool.submit(blocked_peer, listener)
            try:
                subprocess.run([str(executable), host, str(listener.getsockname()[1]),
                                ('managed-' if virtual else 'native-') + mode],
                               env=env, check=True, timeout=25)
            finally:
                done.set()
            task.result(timeout=5)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--isolated':
        setup_tun()
        run(sys.argv[2], virtual=True)
        return
    native_only = sys.argv[1:] == ['--native-only']
    if not native_only:
        build_adapter()
    with tempfile.TemporaryDirectory(prefix='ntcp-socket-features-') as directory:
        executable = Path(directory) / 'socket_features'
        compile_c(Path(__file__).with_suffix('.c'), executable)
        run(executable)
        if not native_only:
            run(executable, preload=True)
            unshare_run(__file__, '--isolated', executable, timeout=35)


if __name__ == '__main__':
    main()
