"""Shared build, namespace, TUN/veth, listener, and LD_PRELOAD helpers for C/Python ABI runners."""
import concurrent.futures, contextlib, os, select, socket, subprocess, sys, tempfile
from pathlib import Path
from socket_config import config_env

ROOT = Path(__file__).resolve().parents[4]
LIBRARY = ROOT / 'target/debug/libntcp_socket.so'


def clean_env():
    return {k: v for k, v in os.environ.items() if k not in ('LD_PRELOAD', 'NTCP_SOCKET_CONFIG')}


environment = clean_env


def build_adapter(env=None, *, locked=False):
    args = ['cargo', 'build', *(['--locked'] if locked else []), '-p', 'ntcp-socket']
    subprocess.run(args, cwd=ROOT, env=env or clean_env(), check=True, timeout=180)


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


def setup_backend(backend, directory, settings=None, env=None):
    env = env or clean_env()
    cfg = {'io_address': '10.73.0.2', **(settings or {})}
    if backend == 'tun':
        setup_tun(env)
        cfg['io_interface'] = 'ntcp0'
        return env | {'LD_PRELOAD': str(LIBRARY)} | config_env(directory, **cfg), env, ['ntcp0']
    for cmd in (['ip', 'link', 'set', 'lo', 'up'],
                ['ip', 'link', 'add', 'engine0', 'type', 'veth', 'peer', 'name', 'peer0'],
                ['ip', 'link', 'set', 'engine0', 'address', '02:00:00:00:00:02'],
                ['ip', 'link', 'set', 'peer0', 'address', '02:00:00:00:00:01'],
                ['ip', 'addr', 'add', '10.73.0.254/24', 'dev', 'engine0', 'noprefixroute'],
                ['ip', 'addr', 'add', '10.73.0.253/24', 'dev', 'peer0'],
                ['ip', 'link', 'set', 'engine0', 'up'], ['ip', 'link', 'set', 'peer0', 'up']):
        subprocess.run(cmd, env=env, check=True, timeout=10)
    cfg |= {'io_backend': 'af-packet', 'io_interface': 'engine0', 'io_next_hop_mac': '02:00:00:00:00:01'}
    # Two userspace endpoints avoid kernel CHECKSUM_PARTIAL frames on veth.
    client_env = env | {'LD_PRELOAD': str(LIBRARY)} | config_env(directory, **cfg)
    server_env = env | {'LD_PRELOAD': str(LIBRARY)} | config_env(
        directory, **(cfg | {'io_address': '10.73.0.1', 'io_interface': 'peer0', 'io_next_hop_mac': '02:00:00:00:00:02'}))
    return client_env, server_env, ['engine0', 'peer0']


def preload_env(directory, *, virtual=False, preload=False, **settings):
    env = clean_env()
    if virtual or preload:
        env['LD_PRELOAD'] = str(LIBRARY)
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
