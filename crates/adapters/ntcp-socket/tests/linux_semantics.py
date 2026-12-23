#!/usr/bin/env python3
"""Blocking and readiness semantics: the same C cases on the kernel's TCP and on ntcp."""
import argparse, re, resource, socket, subprocess, sys, tempfile, threading, time
from pathlib import Path
from harness import build_adapter, clean_env, compile_c, preload_env, setup_tun, tcp_listener, unshare_run

PEER, LOCAL, PORT = '10.73.0.1', '10.73.0.2', 16410
SOURCE = Path(__file__).with_suffix('.c')
CASES = re.findall(r'^    \{"(\w+)", ', SOURCE.read_text().split(' CASES[] = {')[1], re.M)
# What a case needs beside the default configuration of ntcp.
SETTINGS = {'many_waiters': {'tcp_max_connections': 1300}}


class Peer:
    """Accepts on PORT and carries out the orders the C program prints, each in a thread of its own."""

    def __init__(self, listener, local):
        self.listener, self.local, self.conns, self.dialled, self.error = listener, local, [], [], None
        self.changed = threading.Condition()
        self.acceptor = threading.Thread(target=self.accept, daemon=True)
        self.acceptor.start()

    def accept(self):
        while True:
            try: conn = self.listener.accept()[0]
            except OSError: return
            self.add(conn)

    def add(self, conn):
        with self.changed:
            self.conns.append(conn); self.changed.notify_all()

    def conn(self, index):
        with self.changed:
            assert self.changed.wait_for(lambda: len(self.conns) > index, 10), f'no connection {index}'
            return self.conns[index]

    def order(self, line):
        def run():
            name, *args = line.split()
            try: getattr(self, 'do_' + name)(*map(int, args))
            except Exception as error: self.error = f'{line}: {error!r}'
        threading.Thread(target=run, daemon=True).start()

    def do_send(self, index, count, delay):
        time.sleep(delay / 1000); self.conn(index).sendall(bytes(i % 251 for i in range(count)))

    def do_dial(self, port, delay):
        time.sleep(delay / 1000); self.dialled.append(socket.create_connection((self.local, port), timeout=20))

    def close(self):
        self.listener.shutdown(socket.SHUT_RDWR)  # Ends the accept, which would keep the port.
        self.acceptor.join(10)
        with self.changed:
            for conn in self.conns + self.dialled: conn.close()


def run_case(executable, case, env, kernel):
    with tcp_listener(PEER, PORT) as listener:
        peer = Peer(listener, PEER if kernel else LOCAL)
        with subprocess.Popen([executable, PEER, peer.local, case], env=env, stdout=subprocess.PIPE, text=True) as process:
            finished = False
            for line in process.stdout:
                if line.strip() == 'done': finished = True
                else: peer.order(line.strip())
            status = process.wait(timeout=10)
        peer.close()
        assert status == 0 and finished and peer.error is None, (case, status, peer.error)


def isolated(executable, cases):
    setup_tun()
    files = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    resource.setrlimit(resource.RLIMIT_NOFILE, (files, files))
    failed = []
    for case in cases:
        ntcp = preload_env(Path(executable).parent, virtual=True, **SETTINGS.get(case, {}))
        legs = (('kernel', clean_env(), True), ('kernel, preloaded', preload_env(None, preload=True), True), ('ntcp', ntcp, False))
        for leg, env, kernel in legs:
            start = time.monotonic()
            try: run_case(executable, case, env, kernel); result = 'PASS'
            except AssertionError as error: result = f'FAIL {error}'; failed.append((case, leg))
            print(f'{result} [{leg}] {case} ({time.monotonic() - start:.2f}s)', flush=True)
    assert not failed, failed


def main():
    if sys.argv[1:2] == ['--isolated']: isolated(sys.argv[2], sys.argv[3:]); return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cases', nargs='*', metavar='case', help=f'default: all of {", ".join(CASES)}')
    cases = parser.parse_args().cases or CASES
    assert set(cases) <= set(CASES), f'unknown: {set(cases) - set(CASES)}'
    build_adapter()
    with tempfile.TemporaryDirectory(prefix='ntcp-semantics-') as directory:
        exe = Path(directory) / 'linux_semantics'
        compile_c(SOURCE, exe, extra=('-pthread',))
        unshare_run(__file__, '--isolated', exe, *cases, timeout=60 + 200 * len(cases))


if __name__ == '__main__': main()
