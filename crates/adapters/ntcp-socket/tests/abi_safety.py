#!/usr/bin/env python3
import concurrent.futures
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time

from harness import LIBRARY, ROOT, build_adapter, clean_env, compile_c, preload_env, setup_tun, unshare_run


def isolated(executable):
    setup_tun()
    done = threading.Event()

    def server(listener):
        listener.settimeout(10)
        with listener.accept()[0] as client:
            client.sendall(b'abcdef')
            assert done.wait(20)

    def accepted_fault():
        deadline = time.monotonic() + 10
        while True:
            try:
                client = socket.create_connection(('10.73.0.2', 16381), timeout=1)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
        with client:
            client.settimeout(10)
            assert client.recv(1) == b'', 'faulted accept must close its engine child'

    with socket.socket() as listener, concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(('10.73.0.1', 16380))
        listener.listen()
        server_task = pool.submit(server, listener)
        fault_task = pool.submit(accepted_fault)
        try:
            subprocess.run([executable, '--virtual'],
                           env=preload_env(Path(executable).parent, virtual=True), check=True, timeout=25)
        finally:
            done.set()
        server_task.result(timeout=5)
        fault_task.result(timeout=12)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--isolated':
        isolated(sys.argv[2])
        return
    env = clean_env()
    build_adapter(env)
    # Includes the deterministic TOKENS-held signal regression, under a watchdog.
    subprocess.run(['cargo', 'test', '-p', 'ntcp-socket', '--', '--test-threads=1'],
                   cwd=ROOT, env=env, check=True, timeout=180)
    with tempfile.TemporaryDirectory(prefix='ntcp-abi-') as directory:
        executable = Path(directory) / 'abi_safety'
        compile_c(Path(__file__).with_suffix('.c'), executable, extra=('-D_FORTIFY_SOURCE=2',), env=env)
        symbols = subprocess.check_output(['nm', '-u', executable], env=env, text=True)
        for symbol in ('__read_chk', '__recv_chk', '__recvfrom_chk', '__poll_chk', '__ppoll_chk'):
            assert symbol + '@' in symbols, (symbol, symbols)
        subprocess.run([executable], env=env, check=True, timeout=20)
        subprocess.run([executable], env=env | {'LD_PRELOAD': str(LIBRARY)}, check=True, timeout=20)
        unshare_run(__file__, '--isolated', executable, env=env, timeout=45)
    print('PASS: native errno, fault-reporting ABI, fortified symbols, preserved reads and accept cleanup')


if __name__ == '__main__':
    main()
