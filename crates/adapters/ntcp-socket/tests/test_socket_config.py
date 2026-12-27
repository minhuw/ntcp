"""Fixture checks that need neither a socket adapter build nor namespaces."""
import importlib, os, stat, subprocess, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from socket_config import config_env


class ConfigFixtureTest(unittest.TestCase):
    def test_pacing_variants(self):
        import pacing
        invalid_files, variants = [], []
        def run(args, **kwargs):
            if '--invalid' in args:
                env = kwargs['env']
                self.assertEqual(env['LD_PRELOAD'], str(pacing.LIBRARY))
                path = Path(env['NTCP_SOCKET_CONFIG']); invalid_files.append(path); text = path.read_text()
                self.assertIn('io.interface=ntcp0\n', text); self.assertIn('io.address=10.73.0.2\n', text)
                self.assertTrue(any(f'tcp.pacing={v}\n' in text for v in ('', 'TRUE', '01', '2')))
            elif '--isolated' in args:
                self.assertNotIn('NTCP_SOCKET_CONFIG', kwargs['env']); variants.append(tuple(args[-2:]))
        with patch.object(sys, 'argv', ['pacing.py']), patch.object(pacing.subprocess, 'run', side_effect=run), patch('builtins.print'):
            pacing.main()
        self.assertEqual(len(invalid_files), 4)
        self.assertTrue(all(not p.exists() for p in invalid_files))
        self.assertEqual(variants, [(b, v) for b in ('tun', 'af-packet') for v in ('unset', 'false', 'true')])

    def test_private_files_and_native_environment(self):
        with tempfile.TemporaryDirectory(prefix='ntcp-config-test-') as directory:
            host = Path(directory) / 'host.conf'; host.write_text('do not overwrite\n')
            with patch.dict(os.environ, {'NTCP_SOCKET_CONFIG': str(host)}):
                for name, cleaner in (('redis', 'clean_env'), ('timestamping', 'environment'), ('linux_boundary', 'clean_env'),
                                      ('descriptors', 'clean_env'), ('socket_features', 'clean_env'), ('abi_safety', 'clean_env'),
                                      ('stream_controls', 'clean_env')):
                    env = getattr(importlib.import_module(name), cleaner)()
                    self.assertNotIn('NTCP_SOCKET_CONFIG', env); self.assertNotIn('LD_PRELOAD', env)
                paths = []
                for pacing in ('false', 'true', 'invalid'):
                    cfg = config_env(directory, io_backend='af-packet', io_interface='engine0', io_address='10.73.0.2',
                                     io_next_hop_mac='02:00:00:00:00:01', io_prefix='24', tcp_pacing=pacing,
                                     tcp_pacing_gain_percent='120', tcp_pacing_max_bytes_per_second='1000000', tcp_pacing_burst_segments='2')
                    self.assertEqual(list(cfg), ['NTCP_SOCKET_CONFIG'])
                    path = Path(cfg['NTCP_SOCKET_CONFIG']); paths.append(path)
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                    expected = (f'tcp.mem=67108864 89478485 134217728\nio.backend=af-packet\nio.interface=engine0\nio.address=10.73.0.2\n'
                                f'io.next_hop_mac=02:00:00:00:00:01\nio.prefix=24\ntcp.pacing={pacing}\n'
                                f'tcp.pacing_gain_percent=120\ntcp.pacing_max_bytes_per_second=1000000\ntcp.pacing_burst_segments=2\n')
                    result = subprocess.check_output([sys.executable, '-c', 'import os; print(open(os.environ["NTCP_SOCKET_CONFIG"]).read(), end="")'],
                                                     env=env | cfg, text=True)
                    self.assertEqual(result, expected)
                self.assertEqual((len(set(paths)), host.read_text(), os.environ['NTCP_SOCKET_CONFIG']), (3, 'do not overwrite\n', str(host)))
        self.assertTrue(all(not p.exists() for p in paths))


if __name__ == '__main__': unittest.main()
