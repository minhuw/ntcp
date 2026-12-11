#!/usr/bin/env python3
import concurrent.futures
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from harness import build_adapter, compile_c, preload_env, setup_tun, unshare_run


def run(binary, managed=False, preload=False):
    env = preload_env(Path(binary).parent, virtual=managed, preload=preload)
    host = '10.73.0.1' if managed else '127.0.0.1'

    def peer(listener):
        for case in range(16):
            with listener.accept()[0] as conn:
                conn.settimeout(5)
                if case >= 12:
                    time.sleep(.65)
                    continue
                data = bytearray()
                while chunk := conn.recv(65536):
                    data.extend(chunk)
                if case < 5:
                    assert data == bytes(n % 251 for n in range(150000)), (case, len(data))
                elif case < 7:
                    assert data and all(n == 19 for n in data), (case, len(data))
                else:
                    assert not data, (case, len(data))
                if 5 <= case < 12:
                    conn.sendall(len(data).to_bytes(4, 'big'))

    with socket.socket() as listener, concurrent.futures.ThreadPoolExecutor() as pool:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        listener.bind((host, 16405))
        listener.listen()
        listener.settimeout(8)
        task = pool.submit(peer, listener)
        subprocess.run([binary, host], env=env, check=True, timeout=25)
        task.result(timeout=10)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--isolated':
        setup_tun()
        run(sys.argv[2], managed=True)
        return
    build_adapter()
    with tempfile.TemporaryDirectory(prefix='ntcp-large-write-') as directory:
        binary = Path(directory) / 'large-write'
        compile_c(Path(__file__).with_suffix('.c'), binary, extra=('-pthread',))
        run(binary)
        run(binary, preload=True)
        unshare_run(__file__, '--isolated', binary, timeout=35)


if __name__ == '__main__':
    main()
