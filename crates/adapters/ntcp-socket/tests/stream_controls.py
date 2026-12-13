#!/usr/bin/env python3
import concurrent.futures, socket, struct, subprocess, sys, threading, time
from pathlib import Path
from harness import clean_env, preload_env, run_matrix_main, tcp_listener  # noqa: F401


def run_case(executable, virtual=False, preload=False):
    kernel = '10.73.0.1' if virtual else '127.0.0.1'
    local = '10.73.0.2' if virtual else kernel
    env, done = preload_env(Path(executable).parent, virtual=virtual, preload=preload), threading.Event()
    def stream_peer(s):
        with s.accept()[0] as client:
            client.settimeout(12); client.sendall(b'abcdef'); assert client.recv(1) == b'P'
            time.sleep(.03); client.sendall(b'xyz'); client.shutdown(socket.SHUT_WR); assert client.recv(1) == b''
        with s.accept()[0]: assert done.wait(15)
    def reset_peer(s):
        client = s.accept()[0]; client.sendall(b'rst'); time.sleep(.1)
        client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0)); client.close()
    with tcp_listener(kernel, 16400, timeout=15, rcvbuf=4096) as stream, \
            tcp_listener(kernel, 16402, timeout=15, rcvbuf=4096) as reset, \
            concurrent.futures.ThreadPoolExecutor(2) as pool:
        streams, resets = pool.submit(stream_peer, stream), pool.submit(reset_peer, reset)
        proc = subprocess.Popen([str(executable), kernel, local, 'virtual' if virtual else 'native'],
                                env=env, stdout=subprocess.PIPE, text=True)
        try:
            assert proc.stdout.readline().strip() == 'ACCEPT'
            with socket.create_connection((local, 16401), timeout=3): output, _ = proc.communicate(timeout=15)
            assert proc.returncode == 0 and 'PASS: stream controls' in output, (proc.returncode, output)
        finally:
            done.set()
            if proc.poll() is None: proc.kill()
            proc.wait(timeout=3)
        streams.result(timeout=3); resets.result(timeout=3)


if __name__ == '__main__':
    run_matrix_main(__file__, run_case, prefix='ntcp-controls-', extra=('-pthread',), timeout=30)
    if not (len(sys.argv) == 3 and sys.argv[1] == '--isolated'):
        print('PASS: native TCP vs TUN peek, faults, vectors, EOF/reset, timeout options, '
              'receive/mutex/accept/connect/send deadlines and inheritance')
