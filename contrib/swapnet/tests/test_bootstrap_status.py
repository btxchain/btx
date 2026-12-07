"""Keep discovery status consistent with the embedded participation mode."""
import json
from unittest.mock import Mock, patch

from swapnet.embedded import Host


def rpc(host, method, **params):
    result = json.loads(host.rpc('owner', True, '', method, json.dumps(params)))
    return result['result']


def test_live_and_persisted_pause_report_discovery_disabled(tmp_path):
    config = json.dumps({'datadir': str(tmp_path), 'network': '11' * 32, 'chain': 'regtest'})
    send = Mock()
    states = []

    def check(host):
        info = rpc(host, 'getswapbootstrapinfo')
        participation = rpc(host, 'getswapmode')
        states.append((info['discovery'], info['admitted_peers'], participation['discovery_enabled']))

    with patch('swapnet.embedded.discover_bitcoin', return_value=None):
        host = Host(config, Mock(side_effect=AssertionError('Unexpected native call')), send)
        try:
            check(host)
            host.on_peer(1, True)
            check(host)
            assert [call.args[1] for call in send.call_args_list] == ['swpcat', 'swcap', 'swdget', 'swrget']
            rpc(host, 'setswapmode', mode='recovery')
            send.reset_mock()
            host.on_peer(2, True)
            check(host)
            send.assert_not_called()
        finally:
            host.close()
        host = Host(config, Mock(side_effect=AssertionError('Unexpected native call')), send)
        try:
            host.on_peer(1, True)
            check(host)
            send.assert_not_called()
            rpc(host, 'setswapmode', mode='taker')
            host.on_peer(2, True)
            check(host)
            assert [call.args[1] for call in send.call_args_list] == [
                'swpcat', 'swcap', 'swdget', 'swrget', 'swpcat', 'swcap', 'swdget', 'swrget']
        finally:
            host.close()
    print('bootstrap status, connected peers, discovery enabled:', states)
    assert states == [
        ('awaiting_compatible_peer', 0, True),
        ('active', 1, True),
        ('paused', 2, False),
        ('paused', 1, False),
        ('active', 2, True),
    ]
