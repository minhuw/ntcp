#!/usr/bin/env python3
"""Blocking and readiness semantics: the same C cases on the kernel's TCP and on ntcp."""
import argparse, random, re, resource, socket, struct, subprocess, sys, tempfile, threading, time
from pathlib import Path
from harness import build_adapter, clean_env, compile_c, preload_env, setup_tun, tcp_listener, unshare_run

PEER, LOCAL, PORT = '10.73.0.1', '10.73.0.2', 16410
SOURCE = Path(__file__).with_suffix('.c')
CASES = re.findall(r'^    \{"(\w+)", ', SOURCE.read_text().split(' CASES[] = {')[1], re.M)
# What a case needs beside the default configuration of ntcp.
SETTINGS = {'many_waiters': {'tcp_max_connections': 1300}}
# The kernel leg checks the cases themselves; the preloaded one that ntcp leaves the kernel's sockets alone.
LEGS = ('kernel', 'preloaded', 'ntcp')


class Peer:
    """Accepts on PORT and carries out the orders the C program prints, each in a thread of its own."""

    def __init__(self, listener, local):
        self.listener, self.local, self.conns, self.dialled, self.error = listener, local, [], [], None
        self.jammed, self.checks = {}, []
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
        thread = threading.Thread(target=run, daemon=True)
        if line.startswith('verify'): self.checks.append(thread)
        thread.start()

    def do_send(self, index, count, delay):
        time.sleep(delay / 1000); self.conn(index).sendall(bytes(i % 251 for i in range(count)))

    def do_leave(self, index, count, delay):
        """Sends its data and its FIN, and a reset after them."""
        self.do_send(index, count, 0); conn = self.conn(index); conn.shutdown(socket.SHUT_WR); time.sleep(delay / 1000)
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0)); conn.close()

    def do_dial(self, port, delay):
        time.sleep(delay / 1000); self.dialled.append(socket.create_connection((self.local, port), timeout=20))

    def do_hello(self, port, byte, delay):
        self.do_dial(port, delay); self.dialled[-1].sendall(bytes([byte]))

    def do_trickle(self, index, count):
        data, conn, at, rng = bytes(i % 251 for i in range(count)), self.conn(index), 0, random.Random(index)
        while at < count:
            n = rng.choice((1, 100, 1448, 9000)); conn.sendall(data[at:at + n]); at += n
            if rng.random() < .5: time.sleep(rng.random() / 2000)

    def do_drain(self, index, delay):
        time.sleep(delay / 1000)
        while self.conn(index).recv(1 << 16): pass

    def do_verify(self, index, count):
        """Reads slowly, so that the sender has to wait, and confirms the whole stream."""
        conn, at, rng, period = self.conn(index), 0, random.Random(index), bytes(range(251)) * 600
        conn.settimeout(30)
        while data := conn.recv(rng.choice((1000, 1 << 16, 1 << 17))):
            assert data == period[at % 251:at % 251 + len(data)], f'wrong octets at {at}'
            at += len(data)
            if rng.random() < .2: time.sleep(rng.random() / 500)
        assert at == count, f'{at} octets instead of {count}'
        conn.sendall(b'k')

    def do_jam(self, port):
        """A listener whose queue is full drops every SYN."""
        listener = socket.create_server((PEER, port), backlog=0)
        self.jammed[port] = listener, socket.create_connection((PEER, port), timeout=20)

    def do_unjam(self, port, delay):
        time.sleep(delay / 1000); listener, first = self.jammed[port]
        listener.listen(16); listener.settimeout(20)
        for _ in range(2): self.dialled.append(listener.accept()[0])
        first.close(); listener.close()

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
        for check in peer.checks: check.join(5)
        peer.close()
        unfinished = sum(check.is_alive() for check in peer.checks)
        assert status == 0 and finished and peer.error is None and not unfinished, (case, status, peer.error, unfinished)


def isolated(executable, only, cases):
    setup_tun()
    files = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    resource.setrlimit(resource.RLIMIT_NOFILE, (files, files))
    failed = []
    for case in cases:
        for leg in only.split(','):
            env = {'kernel': clean_env, 'preloaded': lambda: preload_env(None, preload=True),
                   'ntcp': lambda: preload_env(Path(executable).parent, virtual=True, **SETTINGS.get(case, {}))}[leg]()
            start = time.monotonic()
            try: run_case(executable, case, env, leg != 'ntcp'); result = 'PASS'
            except AssertionError as error: result = f'FAIL {error}'; failed.append((case, leg))
            print(f'{result} [{leg}] {case} ({time.monotonic() - start:.2f}s)', flush=True)
    assert not failed, failed


def main():
    if sys.argv[1:2] == ['--isolated']: isolated(sys.argv[2], sys.argv[3], sys.argv[4:]); return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cases', nargs='*', metavar='case', help=f'default: all of {", ".join(CASES)}')
    parser.add_argument('--leg', choices=LEGS, help='default: all')
    parser.add_argument('--list', action='store_true', help='print the names of the cases')
    args = parser.parse_args()
    if args.list: print(*CASES, sep='\n'); return
    cases = args.cases or CASES
    assert set(cases) <= set(CASES), f'unknown: {set(cases) - set(CASES)}'
    build_adapter()
    with tempfile.TemporaryDirectory(prefix='ntcp-semantics-') as directory:
        exe = Path(directory) / 'linux_semantics'
        compile_c(SOURCE, exe, extra=('-pthread',))
        unshare_run(__file__, '--isolated', exe, args.leg or ','.join(LEGS), *cases, timeout=60 + 200 * len(cases))


if __name__ == '__main__': main()
