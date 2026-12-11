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
    pattern = bytes(n % 251 for n in range(150000))

    def peer(listener):
        for case in range(26):
            with listener.accept()[0] as conn:
                conn.settimeout(8)
                if case in (15, 16):
                    conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                    conn.sendall(b'R')
                    time.sleep(.8)
                if case >= 17:
                    time.sleep(.27)
                    conn.sendall(pattern[:5])
                if case in (6, 7, 10):
                    time.sleep(.4)
                if case in (8, 10, 13, 14):
                    conn.sendall(pattern if case == 8 else pattern[:5])
                received = bytearray()
                while chunk := conn.recv(65536):
                    received.extend(chunk)
                expected = (pattern[:5] if case in (0, 1, 4, 9, 11, 12) else
                            pattern if case in (2, 3, 5, 6, 7) else b'')
                if case in (15, 16):
                    assert len(received) > 5 and received[-5:] == pattern[:5]
                    conn.sendall(len(received).to_bytes(4, 'big'))
                else:
                    assert received == expected, (case, len(received), len(expected))

    with socket.socket() as listener, concurrent.futures.ThreadPoolExecutor() as pool:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, 16406))
        listener.listen()
        listener.settimeout(8)
        task = pool.submit(peer, listener)
        subprocess.run([binary, host], env=env, check=True, timeout=35)
        task.result(timeout=10)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--isolated':
        setup_tun()
        run(sys.argv[2], managed=True)
        return
    build_adapter()
    with tempfile.TemporaryDirectory(prefix='ntcp-file-transfer-') as directory:
        binary = Path(directory) / 'file-transfer'
        compile_c(Path(__file__).with_suffix('.c'), binary, extra=('-pthread',))
        run(binary)
        run(binary, preload=True)
        unshare_run(__file__, '--isolated', binary, timeout=45)


if __name__ == '__main__':
    main()
