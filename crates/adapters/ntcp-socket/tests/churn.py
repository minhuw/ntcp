#!/usr/bin/env python3
"""Sequential client restarts reusing 4 local ports against a Linux server that closes first."""
import signal, subprocess, sys, tempfile
from pathlib import Path
from harness import build_adapter, compile_c, environment, setup_backend, unshare_run, wait_line

PROCESSES = 20
CONNS_PER_PROCESS = 100


def isolated(binary):
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(128 + signal.SIGTERM))
    client_env, server_env, _ = setup_backend('tun', Path(binary).parent)
    total = PROCESSES * CONNS_PER_PROCESS
    refused_syns = 0
    with subprocess.Popen([binary, '--server', str(total)], env=server_env, stdout=subprocess.PIPE, text=True) as server:
        try:
            wait_line(server, 'READY')
            for _ in range(PROCESSES):
                res = subprocess.run([binary, '--client', str(CONNS_PER_PROCESS)],
                                     env=client_env, stdout=subprocess.PIPE, text=True, check=True, timeout=20)
                refused_syns += int(res.stdout.strip())
            assert server.wait(timeout=10) == 0
        finally:
            if server.poll() is None:
                server.kill()
                server.wait()
    assert refused_syns > 0, 'expected Linux TIME-WAIT to reject at least one restarted-process SYN'
    print(f'PASS tun churn: {PROCESSES} processes x {CONNS_PER_PROCESS} connections '
          f'on 4 reused ports ({refused_syns} TIME-WAIT SYN recoveries)')


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--isolated':
        isolated(sys.argv[2]); return
    env = environment()
    build_adapter(env)
    with tempfile.TemporaryDirectory(prefix='ntcp-churn-') as directory:
        binary = Path(directory) / 'churn'
        compile_c(Path(__file__).with_suffix('.c'), binary, env=env)
        unshare_run(__file__, '--isolated', binary, env=env, timeout=45)


if __name__ == '__main__': main()
