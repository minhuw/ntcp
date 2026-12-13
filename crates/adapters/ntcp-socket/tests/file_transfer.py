#!/usr/bin/env python3
import socket, time
from pathlib import Path
from harness import preload_env, run_matrix_main, run_peer


def saturated_stream(length):
    out = bytearray((length + 3) & ~3)
    for i in range(0, len(out), 4):
        w = (i >> 2) ^ 0x9e3779b9
        w = ((w ^ (w >> 16)) * 0x85ebca6b) & 0xffffffff
        w ^= w >> 13
        out[i:i + 4] = w.to_bytes(4, 'little')
    return bytes(out[:length])


def run(binary, virtual=False, preload=False):
    host, pattern = ('10.73.0.1' if virtual else '127.0.0.1'), bytes(n % 251 for n in range(150000))
    def peer(listener):
        for case in range(26):
            with listener.accept()[0] as conn:
                conn.settimeout(8)
                if case in (15, 16): conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096); conn.sendall(b'R'); time.sleep(.8)
                if case >= 17: time.sleep(.27); conn.sendall(pattern[:5])
                if case in (6, 7, 10): time.sleep(.4)
                if case in (8, 10, 13, 14): conn.sendall(pattern if case == 8 else pattern[:5])
                received = bytearray()
                while chunk := conn.recv(65536): received.extend(chunk)
                expected = pattern[:5] if case in (0, 1, 4, 9, 11, 12) else pattern if case in (2, 3, 5, 6, 7) else b''
                if case in (15, 16):
                    assert len(received) > 13, (case, len(received))
                    total_sent = int.from_bytes(received[-8:], 'little')
                    assert total_sent > 0 and len(received) == total_sent + 13, (case, total_sent, len(received))
                    assert received[-13:-8] == pattern[:5], (case, bytes(received[-13:-8]))
                    assert received[:total_sent] == saturated_stream(total_sent), (case, total_sent)
                else: assert received == expected, (case, len(received), len(expected))
    run_peer(host, 16406, peer, [binary, host], env=preload_env(Path(binary).parent, virtual=virtual, preload=preload),
             timeout=35, peer_timeout=10, listen_timeout=8)


if __name__ == '__main__':
    run_matrix_main(__file__, run, prefix='ntcp-file-transfer-', extra=('-pthread',), timeout=45)
