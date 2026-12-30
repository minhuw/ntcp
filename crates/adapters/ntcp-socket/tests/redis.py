#!/usr/bin/env python3
"""Live Redis/LD_PRELOAD test; --self-check needs neither Redis nor namespaces."""
import argparse, concurrent.futures, contextlib, io, json, os, pathlib, shutil, signal, socket, subprocess, sys, tempfile, time
from harness import (
    LIBRARY,
    NetemCapture,
    ROOT,
    build_adapter,
    clean_env,
    library_path,
    qdisc_drops,
    setup_tun,
    setup_tun_netem,
)
from socket_config import config_env

KERNEL, ENGINE, PORT, TUN, IFB = '10.73.0.1', '10.73.0.2', 16379, 'ntcp0', 'ifb0'
DEFAULT_NETEM_SPEC = 'delay 5ms 2ms loss 2% duplicate 2% reorder 25% 50%'


def tool(name):
    path = shutil.which(name, path=clean_env()['PATH'])
    if not path:
        raise RuntimeError(f'required tool not found: {name}')
    return path


def run(args, *, timeout=10, env=None, input=None):
    return subprocess.run([str(a) for a in args], env=env or clean_env(), input=input, capture_output=True, check=True, timeout=timeout)


def bounded_group(args, *, timeout, output):
    proc = subprocess.Popen([str(a) for a in args], cwd=ROOT, env=clean_env(), stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
    try:
        code = proc.wait(timeout=timeout)
        if code:
            raise subprocess.CalledProcessError(code, args)
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=5)


def frame(*args):
    parts = [a if isinstance(a, bytes) else str(a).encode() for a in args]
    return b'*%d\r\n' % len(parts) + b''.join(b'$%d\r\n' % len(p) + p + b'\r\n' for p in parts)


def exact(stream, size):
    out = bytearray()
    while len(out) < size:
        chunk = stream.read(size - len(out))
        if not chunk:
            raise EOFError('truncated RESP payload')
        out.extend(chunk)
    return bytes(out)


def response(stream):
    line = stream.readline(65537)
    if not line.endswith(b'\r\n'):
        raise ValueError(f'invalid/truncated RESP line: {line[:100]!r}')
    kind, val = line[:1], line[1:-2]
    if kind == b'+': return val
    if kind == b'-': raise RuntimeError(f'Redis error: {val!r}')
    if kind == b':': return int(val)
    if kind in (b'$', b'*'):
        size = int(val)
        if size == -1: return None
        if not 0 <= size <= 2 * 1024 * 1024: raise ValueError(f'invalid RESP length: {size}')
        if kind == b'*': return [response(stream) for _ in range(size)]
        data = exact(stream, size)
        if exact(stream, 2) != b'\r\n': raise ValueError('invalid RESP bulk terminator')
        return data
    raise ValueError(f'unknown RESP type: {kind!r}')


@contextlib.contextmanager
def client(address, timeout=15):
    with socket.create_connection((address, PORT), timeout=timeout) as sock:
        sock.settimeout(timeout)
        with sock.makefile('rb') as stream:
            yield sock, stream


def command(sock, stream, *args):
    sock.sendall(frame(*args)); return response(stream)


def self_check():
    assert frame('SET', b'a', b'\x00\r\n') == b'*3\r\n$3\r\nSET\r\n$1\r\na\r\n$3\r\n\x00\r\n\r\n'
    wire = io.BytesIO(b'+PONG\r\n:1\r\n$-1\r\n*2\r\n$3\r\na\x00b\r\n+OK\r\n')
    assert [response(wire) for _ in range(4)] == [b'PONG', 1, None, [b'a\x00b', b'OK']]
    class ShortReads(io.BytesIO):
        def read(self, size=-1): return super().read(min(size, 2))
    assert response(ShortReads(b'$5\r\na\r\n\x00b\r\n')) == b'a\r\n\x00b'
    for bad in (b'', b'+bad\n', b'$4\r\nabc', b'$1\r\naXX', b'$-2\r\n', b'?x\r\n'):
        try: response(io.BytesIO(bad))
        except (ValueError, EOFError): pass
        else: raise AssertionError(f'accepted malformed RESP: {bad!r}')
    try: response(io.BytesIO(b'-ERR test\r\n'))
    except RuntimeError: pass
    else: raise AssertionError('accepted Redis error')
    print('RESP framing, binary data, short reads and malformed replies: PASS', flush=True)


@contextlib.contextmanager
def redis(address, env, directory, log_path, *, ready_timeout=20):
    args = [tool('redis-server'), '--bind', address, '--port', str(PORT), '--protected-mode', 'no',
            '--save', '', '--appendonly', 'no', '--daemonize', 'no', '--dir', directory]
    with open(log_path, 'wb') as log:
        proc = subprocess.Popen(args, env=env, stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + ready_timeout
            while True:
                if proc.poll() is not None:
                    raise RuntimeError(f'Redis exited at startup ({proc.returncode}); see {log_path}')
                try:
                    with client(address, timeout=1.5) as (sock, stream):
                        assert command(sock, stream, 'PING') == b'PONG'
                    break
                except (OSError, EOFError):
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f'Redis readiness timed out; see {log_path}')
                    time.sleep(0.05)
            yield proc
            assert proc.poll() is None, 'Redis exited during tests'
        finally:
            if proc.poll() is None:
                proc.terminate()
            try: proc.wait(timeout=5)
            except subprocess.TimeoutExpired: proc.kill(); proc.wait(timeout=5)


def counters():
    link = json.loads(run([tool('ip'), '-j', '-s', 'link', 'show', 'dev', TUN]).stdout)[0]
    stats = link.get('stats64') or link['stats']
    return stats['rx']['packets'], stats['tx']['packets']


def assert_engine_unassigned():
    addrs = json.loads(run([tool('ip'), '-j', 'addr', 'show']).stdout)
    assert all(info['local'] != ENGINE for dev in addrs for info in dev.get('addr_info', []))
    route = run([tool('ip'), 'route', 'get', ENGINE]).stdout
    assert b'dev ntcp0' in route and not route.startswith(b'local '), route


def assert_no_kernel_listener():
    for table in ('tcp', 'tcp6'):
        for line in pathlib.Path('/proc/net', table).read_text().splitlines()[1:]:
            fields = line.split()
            assert not (fields[3] == '0A' and int(fields[1].split(':')[1], 16) == PORT), line


def exercise(*, timeout=30):
    payload = bytes(range(256)) * 4096
    with client(ENGINE, timeout=timeout) as (sock, stream):
        assert command(sock, stream, 'PING') == b'PONG'
        assert command(sock, stream, 'SET', 'test', b'value\x00\r\n') == b'OK'
        assert command(sock, stream, 'GET', 'test') == b'value\x00\r\n'
        assert command(sock, stream, 'DEL', 'test') == 1 and command(sock, stream, 'GET', 'test') is None
        reqs = [('SET', 'pipe', 'first'), ('GET', 'pipe'), ('DEL', 'pipe'), ('PING',)]
        sock.sendall(b''.join(frame(*r) for r in reqs))
        assert [response(stream) for _ in reqs] == [b'OK', b'first', 1, b'PONG']
        assert command(sock, stream, 'SET', 'large', payload) == b'OK'
        assert command(sock, stream, 'GET', 'large') == payload and command(sock, stream, 'DEL', 'large') == 1

    def worker(i):
        key, val = f'client-{i}', bytes([i]) * 16384
        with client(ENGINE, timeout=timeout) as (s, st): assert command(s, st, 'SET', key, val) == b'OK'
        with client(ENGINE, timeout=timeout) as (s, st): assert command(s, st, 'GET', key) == val and command(s, st, 'DEL', key) == 1 and command(s, st, 'PING') == b'PONG'

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        list(pool.map(worker, range(8)))
    assert run([tool('redis-cli'), '-h', ENGINE, '-p', PORT, 'PING'], timeout=timeout).stdout.strip() == b'PONG'


def _run_roles(artifact_dir, lib, *, timeout=30):
    with tempfile.TemporaryDirectory(prefix='redis-data-', dir=artifact_dir) as data:
        preload = clean_env() | {'LD_PRELOAD': str(lib)} | config_env(data, io_interface=TUN, io_address=ENGINE, io_prefix='24')
        before = counters()
        with redis(ENGINE, preload, data, artifact_dir / 'preloaded-server.log', ready_timeout=timeout) as server:
            assert str(lib) in pathlib.Path(f'/proc/{server.pid}/maps').read_text(), 'preload not mapped'
            assert_no_kernel_listener(); exercise(timeout=timeout); assert_no_kernel_listener(); assert_engine_unassigned()
            after = counters(); assert all(e > s for s, e in zip(before, after)), (before, after)
            print(f'PASS passive: PING, SET/GET/DEL, pipeline, 1MiB binary, 8 concurrent clients, reconnect, redis-cli; TUN rx/tx {before} -> {after}', flush=True)
        with redis(KERNEL, clean_env(), data, artifact_dir / 'kernel-server.log', ready_timeout=timeout):
            before, args = counters(), [tool('redis-cli'), '-h', KERNEL, '-p', PORT]
            missing = preload | config_env(data, io_interface=TUN, io_prefix='24')
            invalid = preload | config_env(data, io_interface=TUN, io_address='not-an-ip-address', io_prefix='24')
            with open(artifact_dir / 'invalid-config.log', 'wb') as log:
                for label, env in (('missing address', missing), ('invalid address', invalid)):
                    rej = subprocess.run([str(a) for a in args + ['PING']], env=env, capture_output=True, timeout=10)
                    log.write(label.encode() + b'\n' + rej.stdout + rej.stderr); log.flush()
                    assert rej.returncode != 0 and b'PONG' not in rej.stdout, (label, rej.returncode, rej.stdout, rej.stderr)
            assert run(args + ['PING'], env=preload, timeout=timeout).stdout.strip() == b'PONG'
            assert f'addr={ENGINE}:'.encode() in run(args + ['CLIENT', 'INFO'], env=preload, timeout=timeout).stdout
            pipe = run(args + ['--pipe', '--pipe-timeout', '10'], env=preload,
                       input=frame('SET', 'active', b'active\x00value') + frame('PING'), timeout=timeout)
            assert b'errors: 0, replies: 2' in pipe.stdout, (pipe.stdout, pipe.stderr)
            with client(KERNEL, timeout=timeout) as (s, st):
                assert command(s, st, 'GET', 'active') == b'active\x00value' and command(s, st, 'DEL', 'active') == 1
            after = counters(); assert all(e > s for s, e in zip(before, after)), (before, after); assert_engine_unassigned()
            print(f'PASS active: missing/invalid address rejected, preloaded redis-cli PING + --pipe; TUN rx/tx {before} -> {after}', flush=True)


def isolated(parent_ns, artifact_dir, netem_spec=None):
    if str(os.stat('/proc/self/ns/net').st_ino) == parent_ns:
        raise RuntimeError('refusing to change the parent network namespace')
    setup_tun(mtu=1500); assert_engine_unassigned()
    lib = library_path()
    if not netem_spec:
        _run_roles(artifact_dir, lib)
        return
    setup_tun_netem(netem_spec, dev=TUN, ifb=IFB)
    with NetemCapture(TUN, record_incoming=True) as cap_tun, NetemCapture(IFB) as cap_ifb:
        _run_roles(artifact_dir, lib, timeout=45)
    drops_linux_to_ntcp = qdisc_drops(TUN)
    drops_ntcp_to_linux = qdisc_drops(IFB)
    linux_to_ntcp = cap_tun.summary()
    ntcp_to_linux = cap_tun.compare_ingress(cap_ifb)
    ifb_summary = cap_ifb.summary()
    witness = (
        f'linux->ntcp(drops={drops_linux_to_ntcp}, reorders={linux_to_ntcp["reorders"]}, '
        f'dups={linux_to_ntcp["netem_dups"]}, pkts={linux_to_ntcp["packets"]}) '
        f'ntcp->linux(drops={drops_ntcp_to_linux}, reorders={ntcp_to_linux["reorders"]}, '
        f'dups={ntcp_to_linux["netem_dups"]}, pre={ntcp_to_linux["pre_packets"]}, '
        f'post={ntcp_to_linux["post_packets"]})'
    )
    assert drops_linux_to_ntcp > 0, f'Linux->ntcp netem drops did not fire: {witness}'
    assert drops_ntcp_to_linux > 0, f'ntcp->Linux netem drops did not fire: {witness}'
    assert linux_to_ntcp['reorders'] > 0 and linux_to_ntcp['netem_dups'] > 0, f'Linux->ntcp reorder/dup did not fire: {witness}'
    assert ntcp_to_linux['reorders'] > 0 and ntcp_to_linux['netem_dups'] > 0, f'ntcp->Linux reorder/dup did not fire: {witness}'
    assert ifb_summary['packets'] > 0, f'ifb0 capture saw zero packets: {witness}'
    print(f'PASS netem witnesses [{netem_spec}]: {witness}', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-check', action='store_true', help='run RESP framing unit check only')
    parser.add_argument('--netem', action='store_true', help='apply bidirectional TUN+IFB tc netem chaos with witness checks')
    parser.add_argument('--netem-spec', default=DEFAULT_NETEM_SPEC,
                        help=f'tc netem spec for --netem (default: {DEFAULT_NETEM_SPEC.replace("%", "%%")})')
    parser.add_argument('--isolated', nargs=2, metavar=('PARENT_NS', 'ARTIFACT_DIR'), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.self_check:
        self_check(); return
    if args.isolated:
        isolated(args.isolated[0], pathlib.Path(args.isolated[1]), netem_spec=args.netem_spec if args.netem else None)
        return
    self_check()
    print(run([tool('redis-server'), '--version']).stdout.decode().strip(), flush=True)
    lib = build_adapter()
    if not lib.is_file():
        raise RuntimeError(f'build did not produce {lib}')
    ns = str(os.stat('/proc/self/ns/net').st_ino)
    child_cmd = [tool('unshare'), '--user', '--map-root-user', '--net', sys.executable,
                 pathlib.Path(__file__).resolve(), '--isolated', ns]
    with tempfile.TemporaryDirectory(prefix='redis-socket-') as tmp:
        artifact_dir = pathlib.Path(tmp)
        cmd = child_cmd + [str(artifact_dir)]
        if args.netem:
            cmd += ['--netem', '--netem-spec', args.netem_spec]
        try:
            with open(artifact_dir / 'integration.log', 'wb') as out:
                bounded_group(cmd, timeout=240 if args.netem else 180, output=out)
            print((artifact_dir / 'integration.log').read_text(), end='', flush=True)
        except BaseException:
            print('FAIL; dumping redis-socket logs:', file=sys.stderr)
            for path in sorted(artifact_dir.glob('*.log')):
                print(f'--- {path.name} ---', file=sys.stderr)
                print(path.read_bytes()[-16384:].decode(errors='replace'), file=sys.stderr)
            raise


if __name__ == '__main__':
    # Exiting on TERM runs bounded_group's cleanup.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit('SIGTERM'))
    main()
