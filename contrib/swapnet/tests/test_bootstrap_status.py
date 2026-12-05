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
            assert [call.args[1] for call in send.call_args_list] == ['swget', 'swcap', 'swdget', 'swrget']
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
                'swcap', 'swdget', 'swrget', 'swget', 'swcap', 'swdget', 'swrget']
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


def test_directory_pages_are_charged_to_the_sending_peer(tmp_path):
    # The books keep a share per sending peer and never refuse this node's own
    # record. A page from a peer must therefore reach them with that peer as source.
    config = json.dumps({'datadir': str(tmp_path), 'network': '11' * 32, 'chain': 'regtest'})
    seen = []

    def ingest(book, envelope, network, now, verify, source=None):
        seen.append((type(book).__name__, source))
        return None

    with patch('swapnet.embedded.discover_bitcoin', return_value=None), \
         patch('swapnet.directory.DirectoryBook.ingest', ingest), \
         patch('swapnet.directory.ReferenceBook.ingest', ingest):
        host = Host(config, Mock(side_effect=AssertionError('Unexpected native call')), Mock())
        try:
            host.on_peer(7, True)
            page = json.dumps({'version': 1, 'envelopes': [{'body': {}, 'signature': ''}]})
            host.on_message(7, 'swdir', page)
            host.on_message(7, 'swref', page)
        finally:
            host.close()
    assert seen == [('DirectoryBook', 7), ('ReferenceBook', 7)]

