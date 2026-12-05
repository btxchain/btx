"""A directory dial carries the marker btxd checks against the manual connection limit."""
import json
from unittest.mock import Mock, patch

from swapnet.embedded import Host


def test_only_a_directory_dial_is_marked_for_the_manual_connection_limit(tmp_path):
    # btxd refuses a dial marked "directory" once it holds the addnode limit of
    # manual connections. A directory record from any peer names that endpoint;
    # an owner's invite connection is not marked.
    config = json.dumps({'datadir': str(tmp_path), 'network': '11' * 32, 'chain': 'regtest'})
    calls = []

    def native(wallet, method, params):
        calls.append((method, json.loads(params)))
        return 'null'

    with patch('swapnet.embedded.discover_bitcoin', return_value=None):
        host = Host(config, native, Mock())
        try:
            host.app._maybe_dial('8.8.8.8:8333')
            host.app.connect_peer('9.9.9.9:8333')
        finally:
            host.close()
    dials = [params for method, params in calls if method == '_swapnet_connect_peer']
    assert dials == [['8.8.8.8:8333', 'directory'], ['9.9.9.9:8333']]
