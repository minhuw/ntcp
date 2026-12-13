#!/usr/bin/env python3
import concurrent.futures, subprocess, sys, tempfile
from pathlib import Path
from harness import build_adapter, clean_env, compile_c, preload_env, setup_tun, tcp_listener, unshare_run


def isolated(executable):
    setup_tun()
    def echo(client):
        with client:
            client.settimeout(20)
            while True:
                try: data = client.recv(1024)
                except ConnectionResetError: return 'reset'
                if not data: return 'fin'
                client.sendall(data)
    parent = Path(executable).parent
    for env, args in ((clean_env(), []), (preload_env(parent, preload=True), []), (preload_env(parent, virtual=True), ['--virtual'])):
        with tcp_listener('10.73.0.1', 16382, timeout=20) as listener, concurrent.futures.ThreadPoolExecutor(4) as pool:
            accepted = pool.submit(lambda: [t.result(timeout=20) for t in [pool.submit(echo, listener.accept()[0]) for _ in range(3)]])
            subprocess.run([executable, *args], env=env, check=True, timeout=30)
            assert len(accepted.result(timeout=20)) == 3
    print('PASS: native/TUN descriptor aliases, replacement, epoll lifetime and ONESHOT')


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--isolated': isolated(sys.argv[2]); return
    build_adapter()
    with tempfile.TemporaryDirectory(prefix='ntcp-descriptors-') as directory:
        exe = Path(directory) / 'descriptors'
        compile_c(Path(__file__).with_suffix('.c'), exe)
        unshare_run(__file__, '--isolated', exe, timeout=100)


if __name__ == '__main__': main()
