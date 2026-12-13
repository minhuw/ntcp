#!/usr/bin/env python3
"""Native Linux differential checks; --native-only needs no core build or TUN."""
import socket, sys, threading
from pathlib import Path
from harness import clean_env, preload_env, run_matrix_main, run_peer  # noqa: F401


def run(executable, virtual=False, preload=False):
    env = preload_env(Path(executable).parent, virtual=virtual, preload=preload)
    host, tag = ('10.73.0.1', 'managed') if virtual else ('127.0.0.1', 'native')
    def peer(listener):
        with listener.accept()[0] as client:
            client.settimeout(15)
            for cmd, resp in ((b'A', b'abcdef'), (b'B', b'xyz'), (b'C', b'c'), (b'D', b'd'), (b'E', b'e'), (b'F', b'fin')):
                assert client.recv(1) == cmd; client.sendall(resp)
            client.shutdown(socket.SHUT_WR); assert client.recv(1) == b''
    run_peer(host, 0, peer, lambda p: [str(executable), host, str(p), tag], env=env, timeout=25, peer_timeout=5, listen_timeout=15)
    for mode in ('lowwater', 'admission'):
        done = threading.Event()
        def blocked_peer(listener):
            with listener.accept()[0]: assert done.wait(20)
        run_peer(host, 0, blocked_peer, lambda p, m=mode: [str(executable), host, str(p), f'{tag}-{m}'],
                 env=env, timeout=25, peer_timeout=5, rcvbuf=4096 if mode == 'lowwater' else None, listen_timeout=15, done=done)


if __name__ == '__main__':
    run_matrix_main(__file__, run, prefix='ntcp-socket-features-', timeout=35, native_only=sys.argv[1:] == ['--native-only'])
