"""Shared build, namespace, TUN/veth, tc netem witness, listener, and LD_PRELOAD helpers."""
import collections, concurrent.futures, contextlib, errno, hashlib, json, os, select, socket, struct, subprocess, sys, tempfile, threading, time
from pathlib import Path
from socket_config import config_env

ROOT = Path(__file__).resolve().parents[4]
VALID_PROFILES = ('debug', 'test-release', 'release')
BACKEND_PEER_LABELS = {
    'tun': 'linux-tun',          # Real Linux kernel TCP peer <-> ntcp over TUN (ntcp0)
    'af-packet': 'ntcp-loopback',  # Userspace ntcp <-> ntcp loopback over veth (NOT a Linux peer)
}


def resolve_profile(profile=None):
    chosen = profile or os.environ.get('NTCP_CARGO_PROFILE', 'debug')
    if chosen not in VALID_PROFILES:
        raise ValueError(f'unsupported NTCP_CARGO_PROFILE={chosen!r}; expected one of {VALID_PROFILES}')
    return chosen


def target_dir(env=None):
    source = os.environ if env is None else env
    raw = source.get('CARGO_TARGET_DIR')
    return Path(raw) if raw else (ROOT / 'target')


def library_path(profile=None, env=None):
    return target_dir(env) / resolve_profile(profile) / 'libntcp_socket.so'


LIBRARY = library_path()


def backend_peer_label(backend):
    if backend not in BACKEND_PEER_LABELS:
        raise ValueError(f'unknown backend: {backend!r}')
    return BACKEND_PEER_LABELS[backend]


def clean_env():
    return {k: v for k, v in os.environ.items() if k not in ('LD_PRELOAD', 'NTCP_SOCKET_CONFIG')}


environment = clean_env


def build_adapter(env=None, *, locked=False, profile=None):
    build_env = dict(env or clean_env())
    chosen = resolve_profile(profile or build_env.get('NTCP_CARGO_PROFILE'))
    lib = library_path(chosen, build_env)
    if build_env.get('NTCP_SKIP_BUILD') == '1':
        if not lib.is_file():
            raise FileNotFoundError(f'NTCP_SKIP_BUILD=1 set, but {lib} does not exist')
        return lib
    if chosen == 'debug':
        args = ['cargo', 'build', *(['--locked'] if locked else []), '-p', 'ntcp-socket']
    elif chosen == 'test-release':
        args = ['cargo', 'build', *(['--locked'] if locked else []), '--profile', 'test-release', '-p', 'ntcp-socket']
    else:
        # Production release uses fat LTO; cdylib must be selected alone (see ntcp-socket/Cargo.toml).
        args = ['cargo', 'rustc', *(['--locked'] if locked else []), '--release', '-p', 'ntcp-socket',
                '--lib', '--crate-type', 'cdylib']
    subprocess.run(args, cwd=ROOT, env=build_env, check=True, timeout=300)
    return lib


def compile_c(src, out, *, extra=(), env=None):
    subprocess.run(['cc', '-Wall', '-Wextra', '-Werror', '-O2', *extra, str(src), '-o', str(out)],
                   env=env or clean_env(), check=True, timeout=30)


def unshare_run(script, *args, env=None, timeout=50):
    subprocess.run(['unshare', '--user', '--map-root-user', '--net',
                    sys.executable, str(Path(script).resolve()), *map(str, args)],
                   env=env or clean_env(), check=True, timeout=timeout)


def setup_tun(env=None, *, mtu=None):
    env = env or clean_env()
    up = ['ip', 'link', 'set', 'ntcp0', *(['mtu', str(mtu)] if mtu else []), 'up']
    for cmd in (['ip', 'link', 'set', 'lo', 'up'], ['ip', 'tuntap', 'add', 'dev', 'ntcp0', 'mode', 'tun'],
                ['ip', 'addr', 'add', '10.73.0.1/24', 'dev', 'ntcp0'], up):
        subprocess.run(cmd, env=env, check=True, timeout=10)


def setup_tun_netem(spec, *, dev='ntcp0', ifb='ifb0', env=None):
    """Attach bidirectional tc netem impairment to a TUN interface via IFB + mirred.

    - ``dev`` root netem impairs Linux -> ntcp egress.
    - ``dev`` ingress mirred redirect -> ``ifb`` root netem impairs ntcp -> Linux ingress.
    """
    env = env or clean_env()
    tokens = spec.split() if isinstance(spec, str) else list(map(str, spec))
    if not tokens:
        raise ValueError('netem spec must not be empty')
    for cmd in (
        ['tc', 'qdisc', 'replace', 'dev', dev, 'root', 'netem', *tokens],
        ['ip', 'link', 'add', ifb, 'type', 'ifb'],
        ['ip', 'link', 'set', ifb, 'up'],
        ['tc', 'qdisc', 'add', 'dev', dev, 'handle', 'ffff:', 'ingress'],
        ['tc', 'filter', 'add', 'dev', dev, 'parent', 'ffff:', 'protocol', 'ip',
         'u32', 'match', 'u32', '0', '0', 'action', 'mirred', 'egress', 'redirect', 'dev', ifb],
        ['tc', 'qdisc', 'replace', 'dev', ifb, 'root', 'netem', *tokens],
    ):
        subprocess.run(cmd, env=env, check=True, timeout=10)


def qdisc_drops(dev, env=None):
    """Return tc netem qdisc drop counter on ``dev`` from ``tc -j -s qdisc show``."""
    out = subprocess.check_output(['tc', '-j', '-s', 'qdisc', 'show', 'dev', dev],
                                  env=env or clean_env(), text=True, timeout=10)
    entries = [entry for entry in json.loads(out) if entry.get('kind') == 'netem']
    if not entries:
        raise RuntimeError(f'no netem qdisc found on {dev}: {out.strip()}')
    return sum(int(entry.get('drops', 0)) for entry in entries)


def _seq_behind(seq, reference):
    return 0 < ((reference - seq) & 0xffffffff) < 0x80000000


def _id_behind(ip_id, reference):
    return 0 < ((reference - ip_id) & 0xffff) < 0x8000


def _parse_ipv4_tcp(pkt, timestamp):
    if len(pkt) < 20 or (pkt[0] >> 4) != 4:
        return None
    ihl = (pkt[0] & 0x0f) * 4
    total_len = struct.unpack('!H', pkt[2:4])[0]
    if ihl < 20 or total_len < ihl + 20 or total_len > len(pkt) or pkt[9] != 6:
        return None
    raw = pkt[:total_len]
    ip_id = struct.unpack('!H', raw[4:6])[0]
    src_ip, dst_ip = raw[12:16], raw[16:20]
    sport, dport, seq, ack, off_flags = struct.unpack('!HHIIH', raw[ihl:ihl + 14])
    tcp_hlen = (off_flags >> 12) * 4
    if tcp_hlen < 20 or ihl + tcp_hlen > total_len:
        return None
    ts_val = None
    opts = raw[ihl + 20:ihl + tcp_hlen]
    idx = 0
    while idx < len(opts):
        kind = opts[idx]
        if kind == 0:
            break
        if kind == 1:
            idx += 1
            continue
        if idx + 1 >= len(opts):
            break
        opt_len = opts[idx + 1]
        if opt_len < 2 or idx + opt_len > len(opts):
            break
        if kind == 8 and opt_len == 10:
            ts_val = struct.unpack('!I', opts[idx + 2:idx + 6])[0]
            break
        idx += opt_len
    return (
        (src_ip, sport, dst_ip, dport),
        ip_id,
        seq,
        ack,
        off_flags & 0x3f,
        total_len - ihl - tcp_hlen,
        ts_val,
        hashlib.blake2b(raw, digest_size=16).digest(),
        timestamp,
    )


class NetemCapture:
    """Pure-Python AF_PACKET SOCK_DGRAM ETH_P_ALL witness capture (no host tcpdump).

    Records ``PACKET_OUTGOING`` IPv4/TCP packets on ``dev``:
    - On ``ntcp0``: observes post-netem Linux -> ntcp egress.
    - On ``ifb0``: observes post-netem ntcp -> Linux egress (after IFB netem).
    With ``record_incoming=True`` on ``ntcp0``, also records pre-IFB ntcp -> Linux
    packets so ``compare_ingress(ifb_capture)`` proves exact netem duplicates and
    reorders even when the sender emits RFC 6864 ``ip_id == 0``.
    """

    def __init__(self, dev, *, record_incoming=False):
        self.dev = dev
        self.record_incoming = record_incoming
        self.outgoing = []
        self.incoming = []
        self._sock = None
        self._wake_r = None
        self._wake_w = None
        self._thread = None
        self._error = None

    def start(self):
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        sock.bind((self.dev, 0))
        sock.setblocking(False)
        wake_r, wake_w = os.pipe()
        self._sock, self._wake_r, self._wake_w = sock, wake_r, wake_w
        self._thread = threading.Thread(target=self._loop, name=f'netem-cap-{self.dev}', daemon=True)
        self._thread.start()
        return self

    def _loop(self):
        try:
            while True:
                ready, _, _ = select.select([self._sock, self._wake_r], [], [])
                if self._sock in ready:
                    while True:
                        try:
                            pkt, addr = self._sock.recvfrom(65535)
                        except BlockingIOError:
                            break
                        pkttype = addr[2]
                        if pkttype != socket.PACKET_OUTGOING and not self.record_incoming:
                            continue
                        parsed = _parse_ipv4_tcp(pkt, time.monotonic())
                        if parsed is None:
                            continue
                        if pkttype == socket.PACKET_OUTGOING:
                            self.outgoing.append(parsed)
                        else:
                            self.incoming.append(parsed)
                if self._wake_r in ready:
                    break
        except BaseException as exc:
            self._error = exc

    def stop(self):
        if self._wake_w is not None:
            try:
                os.write(self._wake_w, b'x')
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        for fd_attr in ('_wake_r', '_wake_w'):
            fd = getattr(self, fd_attr)
            if fd is not None:
                os.close(fd)
                setattr(self, fd_attr, None)
        if self._sock is not None:
            self._sock.close()
            self._sock = None
        if self._error is not None:
            raise self._error

    def __enter__(self):
        return self.start()

    def __exit__(self, exc_type, exc, tb):
        self.stop()

    def summary(self):
        """Summarize post-netem outgoing IPv4/TCP packets on ``self.dev``."""
        seen_digests = {}
        max_data = {}
        data_packets = 0
        reorders = 0
        netem_dups = 0
        for flow, ip_id, seq, _ack, _flags, payload_len, ts_val, digest, ts in self.outgoing:
            flow_seen = seen_digests.setdefault(flow, {})
            prev_ts = flow_seen.get(digest)
            if prev_ts is not None:
                if ip_id != 0 or (ts - prev_ts) < 0.05:
                    netem_dups += 1
            else:
                flow_seen[digest] = ts
            if payload_len <= 0:
                continue
            data_packets += 1
            prev = max_data.get(flow)
            if prev is None:
                max_data[flow] = (seq, ip_id, ts_val, ts)
                continue
            max_seq, max_id, max_ts_val, max_ts = prev
            if _seq_behind(max_seq, seq):
                max_data[flow] = (seq, ip_id, ts_val, ts)
            elif _seq_behind(seq, max_seq):
                if ip_id != 0 and max_id != 0:
                    if _id_behind(ip_id, max_id):
                        reorders += 1
                elif (ts - max_ts) < 0.05 and (
                    ts_val is None or max_ts_val is None or ((max_ts_val - ts_val) & 0xffffffff) < 0x80000000
                ):
                    reorders += 1
        return {
            'dev': self.dev,
            'packets': len(self.outgoing),
            'data_packets': data_packets,
            'reorders': reorders,
            'netem_dups': netem_dups,
        }

    def compare_ingress(self, post_capture):
        """Compare pre-IFB ``self.incoming`` against post-netem ``post_capture.outgoing``.

        Proves netem duplication and reordering independently of IPv4 ``ip_id`` or
        TCP retransmissions because retransmissions appear in both pre and post streams.
        """
        if not self.record_incoming:
            raise RuntimeError(f'{self.dev} NetemCapture was not started with record_incoming=True')
        pre_counts = collections.Counter(entry[7] for entry in self.incoming)
        post_counts = collections.Counter(entry[7] for entry in post_capture.outgoing)
        netem_dups = sum(max(0, count - pre_counts[digest])
                         for digest, count in post_counts.items() if pre_counts[digest] > 0)
        unique_pre_index = {}
        for idx, entry in enumerate(self.incoming):
            digest = entry[7]
            if pre_counts[digest] == 1:
                unique_pre_index[digest] = idx
        reorders = 0
        max_pre_idx = -1
        seen_unique = set()
        for entry in post_capture.outgoing:
            digest = entry[7]
            if digest in seen_unique:
                continue
            pre_idx = unique_pre_index.get(digest)
            if pre_idx is None:
                continue
            seen_unique.add(digest)
            if pre_idx < max_pre_idx:
                reorders += 1
            else:
                max_pre_idx = pre_idx
        return {
            'pre_dev': self.dev,
            'post_dev': post_capture.dev,
            'pre_packets': len(self.incoming),
            'post_packets': len(post_capture.outgoing),
            'reorders': reorders,
            'netem_dups': netem_dups,
        }


def setup_backend(backend, directory, settings=None, env=None):
    """Configure a test backend inside an isolated network namespace.

    - ``tun`` (``[linux-tun]``): Real Linux kernel TCP peer (no LD_PRELOAD on server_env)
      communicating over TUN ``ntcp0`` (10.73.0.1/24) with preloaded ntcp client (10.73.0.2).
    - ``af-packet`` (``[ntcp-loopback]``): Userspace ``ntcp <-> ntcp`` loopback over veth
      ``engine0 <-> peer0`` (both client_env and server_env are LD_PRELOADed; NOT a Linux peer).
    """
    if backend not in BACKEND_PEER_LABELS:
        raise ValueError(f'unknown backend: {backend!r}')
    env = env or clean_env()
    lib = str(library_path(env=env))
    cfg = {'io_address': '10.73.0.2', **(settings or {})}
    if backend == 'tun':
        setup_tun(env)
        cfg['io_interface'] = 'ntcp0'
        return env | {'LD_PRELOAD': lib} | config_env(directory, **cfg), env, ['ntcp0']
    for cmd in (['ip', 'link', 'set', 'lo', 'up'],
                ['ip', 'link', 'add', 'engine0', 'type', 'veth', 'peer', 'name', 'peer0'],
                ['ip', 'link', 'set', 'engine0', 'address', '02:00:00:00:00:02'],
                ['ip', 'link', 'set', 'peer0', 'address', '02:00:00:00:00:01'],
                ['ip', 'addr', 'add', '10.73.0.254/24', 'dev', 'engine0', 'noprefixroute'],
                ['ip', 'addr', 'add', '10.73.0.253/24', 'dev', 'peer0'],
                ['ip', 'link', 'set', 'engine0', 'up'], ['ip', 'link', 'set', 'peer0', 'up']):
        subprocess.run(cmd, env=env, check=True, timeout=10)
    cfg |= {'io_backend': 'af-packet', 'io_interface': 'engine0', 'io_next_hop_mac': '02:00:00:00:00:01'}
    # Userspace ntcp <-> ntcp loopback avoids kernel CHECKSUM_PARTIAL frames on veth.
    client_env = env | {'LD_PRELOAD': lib} | config_env(directory, **cfg)
    server_env = env | {'LD_PRELOAD': lib} | config_env(
        directory, **(cfg | {'io_address': '10.73.0.1', 'io_interface': 'peer0', 'io_next_hop_mac': '02:00:00:00:00:02'}))
    return client_env, server_env, ['engine0', 'peer0']


def preload_env(directory, *, virtual=False, preload=False, **settings):
    env = clean_env()
    if virtual or preload:
        env['LD_PRELOAD'] = str(library_path(env=env))
    if virtual:
        env.update(config_env(directory, io_interface='ntcp0', io_address='10.73.0.2', **settings))
    return env


def wait_line(process, expected, timeout=10):
    assert select.select([process.stdout], [], [], timeout)[0], expected
    assert process.stdout.readline().strip() == expected


@contextlib.contextmanager
def tcp_listener(host, port=0, *, timeout=None, rcvbuf=None, reuse=True):
    with socket.socket() as sock:
        if reuse:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if rcvbuf is not None:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        sock.bind((host, port)); sock.listen()
        if timeout is not None:
            sock.settimeout(timeout)
        yield sock


def zerocopy_refused(octets):
    """Linux pins MSG_ZEROCOPY pages within RLIMIT_MEMLOCK."""
    with tcp_listener('127.0.0.1') as listener, socket.create_connection(listener.getsockname()) as sender:
        sender.setsockopt(socket.SOL_SOCKET, 60, 1)  # SO_ZEROCOPY
        try:
            sender.send(bytes(octets), 0x4000000 | socket.MSG_DONTWAIT)
        except OSError as exc:
            if exc.errno == errno.ENOBUFS: return True
            raise
        return False


def run_peer(host, port, peer_fn, cmd, *, env, timeout=25, peer_timeout=10, rcvbuf=None, listen_timeout=None, done=None):
    with tcp_listener(host, port, timeout=listen_timeout, rcvbuf=rcvbuf) as listener, \
            concurrent.futures.ThreadPoolExecutor(1) as pool:
        task = pool.submit(peer_fn, listener)
        actual_cmd = cmd(listener.getsockname()[1]) if callable(cmd) else cmd
        try:
            subprocess.run(actual_cmd, env=env, check=True, timeout=timeout)
        finally:
            if done is not None:
                done.set()
        return task.result(timeout=peer_timeout)


def run_server_client(server_cmd, server_env, client_cmd, client_env, *, ready='READY', timeout=30):
    with subprocess.Popen(server_cmd, env=server_env, stdout=subprocess.PIPE, text=True) as server:
        try:
            wait_line(server, ready)
            subprocess.run(client_cmd, env=client_env, check=True, timeout=timeout)
            assert server.wait(timeout=10) == 0
        finally:
            if server.poll() is None:
                server.kill()


def run_matrix_main(script, run_fn, *, prefix, extra=(), timeout=45, native_only=False):
    if len(sys.argv) == 3 and sys.argv[1] == '--isolated':
        setup_tun(); run_fn(sys.argv[2], virtual=True); return
    if not native_only:
        build_adapter()
    with tempfile.TemporaryDirectory(prefix=prefix) as directory:
        exe = Path(directory) / Path(script).stem
        compile_c(Path(script).with_suffix('.c'), exe, extra=extra)
        run_fn(exe)
        if not native_only:
            run_fn(exe, preload=True)
            unshare_run(script, '--isolated', exe, timeout=timeout)
