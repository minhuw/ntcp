#!/usr/bin/env python3
import time
from pathlib import Path
from harness import preload_env, run_matrix_main, run_peer, zerocopy_refused


def run(binary, virtual=False, preload=False):
    host = '10.73.0.1' if virtual else '127.0.0.1'
    def peer(listener):
        for case in range(16):
            with listener.accept()[0] as conn:
                conn.settimeout(5)
                if case >= 12: time.sleep(.65); continue
                data = bytearray()
                while chunk := conn.recv(65536): data.extend(chunk)
                if case < 5: assert data == bytes(n % 251 for n in range(150000)), (case, len(data))
                elif case < 7: assert data and all(n == 19 for n in data), (case, len(data))
                else: assert not data, (case, len(data))
                if 5 <= case < 12: conn.sendall(len(data).to_bytes(4, 'big'))
    # Only the virtual leg runs over ntcp, which pins nothing: there a refusal is a fault.
    extra = ['no-zerocopy'] if not virtual and zerocopy_refused(150000) else []
    run_peer(host, 16405, peer, [binary, host, *extra], env=preload_env(Path(binary).parent, virtual=virtual, preload=preload),
             timeout=25, peer_timeout=10, rcvbuf=4096, listen_timeout=8)


if __name__ == '__main__':
    run_matrix_main(__file__, run, prefix='ntcp-large-write-', extra=('-pthread',), timeout=35)
