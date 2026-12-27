"""Private config fixtures; directory must be a harness-owned TemporaryDirectory."""
import tempfile


def config_env(directory, **settings):
    # A file without a limit for buffer memory is refused.
    settings = {'tcp_mem': '67108864 89478485 134217728'} | settings
    # The enclosing directory outlives every child, including namespace children.
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', prefix='socket-',
                                     suffix='.conf', dir=directory, delete=False) as config:
        for key, value in settings.items():
            config.write(f"{key.replace('_', '.', 1)}={value}\n")
    return {'NTCP_SOCKET_CONFIG': config.name}
