"""Local offer results survive failures after the durable market operation."""
import pytest
import test_market_application as market
from swapnet.errors import SwapError


@pytest.fixture
def operator():
    case = market.ApplicationTest()
    case.setUp()
    try:
        yield case
    finally:
        case.tearDown()


def firm_offer():
    return dict(sell_asset=market.BTX, buy_asset=market.BTC, sizes=['100'],
                kind='firm', slots=1, ttl=120)


@pytest.mark.parametrize('catalog', ['recorded', 'refused', 'error'])
def test_local_result_identifies_committed_offer(operator, catalog):
    maker = operator.apps[0]

    def record(operation, body):
        assert operation == 'record'
        if catalog == 'error':
            raise SwapError('NATIVE_RPC', 'Shared catalog failed')
        return {'recorded': catalog == 'recorded'}

    maker.shared_core = record
    maker.send = lambda *_: catalog == 'recorded'
    result = maker.rpc(operator.owner, 'publishswapoffer', firm_offer())
    assert result['committed_locally'] is True
    assert result['advertised'] is (catalog == 'recorded')
    assert result['dissemination']['shared_catalog'] == catalog
    assert maker.rpc(operator.owner, 'listswappublicoffers', {})['offers'] == [result['offer']]
    oid = result['offer']['body']['offer_id']
    withdrawal = maker.rpc(operator.owner, 'withdrawswapoffer', {'offer_id': oid})
    assert withdrawal['withdrawal']['body']['offer_id'] == oid
    assert withdrawal['withdrawal']['body']['withdrawn'] is True
    assert withdrawal['committed_locally'] is True
    assert withdrawal['dissemination'] == result['dissemination']
    assert maker.store.db.execute('SELECT state FROM sn_public_slots').fetchall() == [('withdrawn',)]


def test_one_transport_error_keeps_the_healthy_peer(operator):
    maker = operator.apps[0]
    maker.market_peers.add(2)
    def send(peer, command, payload):
        if peer == 1:
            raise RuntimeError('Transport rejected')
        return True
    maker.send = send
    result = maker.rpc(operator.owner, 'publishswapoffer', firm_offer())
    assert result['advertised'] is True
    assert result['dissemination'] == dict(peers_attempted=2, peers_queued=1, peer_errors=1,
                                             shared_catalog='unavailable')


def test_precommit_validation_still_refuses(operator):
    maker = operator.apps[0]
    with pytest.raises(SwapError):
        maker.rpc(operator.owner, 'publishswapoffer', dict(firm_offer(), slots=0))
    assert maker.rpc(operator.owner, 'listswappublicoffers', {})['offers'] == []
    assert maker.store.db.execute('SELECT count(*) FROM sn_public_slots').fetchone()[0] == 0


@pytest.mark.parametrize('peer_available', [True, False])
def test_peer_and_catalog_outcomes_are_independent(operator, peer_available):
    maker = operator.apps[0]

    def record(operation, body):
        if peer_available:
            raise SwapError('NATIVE_RPC', 'Catalog unavailable')
        return {'recorded': True}

    if not peer_available:
        maker.market_peers.clear()
    maker.shared_core = record
    result = maker.rpc(operator.owner, 'publishswapoffer', firm_offer())
    assert result['advertised'] is peer_available
    assert result['dissemination'] == {
        'peers_attempted': int(peer_available),
        'peers_queued': int(peer_available),
        'peer_errors': 0,
        'shared_catalog': 'error' if peer_available else 'recorded',
    }


@pytest.mark.parametrize('channel', ['peer', 'catalog'])
def test_forwarded_offer_keeps_existing_delivery_errors(operator, channel):
    maker, receiver = operator.apps
    maker.rpc(operator.owner, 'publishswapoffer', firm_offer())
    raw = next(raw for _, _, command, raw in operator.messages if command == 'swoffer')
    seen_peers = []

    def send(peer, command, payload):
        seen_peers.append(peer)
        if channel == 'peer':
            raise RuntimeError('Transport rejected')
        return True

    def record(operation, body):
        if operation == 'record':
            raise SwapError('NATIVE_RPC', 'Catalog unavailable')
        return {'recorded': True}

    receiver.market_peers.add(2)
    receiver.send = send
    receiver.shared_core = record
    expected = RuntimeError if channel == 'peer' else SwapError
    with pytest.raises(expected, match='Transport rejected|Catalog unavailable'):
        receiver.on_message(0, 'swoffer', raw)
    assert seen_peers == [2]
