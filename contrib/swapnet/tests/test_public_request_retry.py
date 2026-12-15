"""A discovered offer remains quotable after reconnecting to a different peer set."""
from pathlib import Path

import pytest

import test_market_application as market
from swapnet.canonical import dumps, loads
from swapnet.market_application import Application
from swapnet.store import Store


@pytest.fixture
def market_pair():
    pair = market.ApplicationTest()
    pair.setUp()
    try:
        yield pair
    finally:
        pair.tearDown()


@pytest.mark.parametrize('direct_route', [False, True], ids=['fallback', 'direct'])
def test_public_request_reaches_maker(market_pair, direct_route):
    pair = market_pair
    offer = pair.offer()
    maker, original = pair.apps
    requests = []
    maker_peer = 8

    def send(peer, command, raw):
        if command == 'sworeq':
            requests.append((peer, raw))
        return True

    # The offer is durable. The old peer IDs and routes are not.
    original.close()
    taker = Application(Store(Path(pair.tmp.name) / '1' / 'state.sqlite'),
                        market.NETWORK, original.identity, None, original.drivers,
                        send, clock=lambda: pair.now)
    pair.apps[1] = taker
    assert taker.rpc(pair.owner, 'listswappublicoffers')['offers'] == [offer]
    capabilities = dumps({'version': 1, 'network': market.NETWORK, 'public_offers': 1}).decode()
    for peer in range(maker_peer + 1):
        taker.peer_connected(peer)
        taker.on_message(peer, 'swcap', capabilities)
    if direct_route:
        taker.on_message(maker_peer, 'swoffer', dumps(offer).decode())

    request = taker.rpc(pair.owner, 'requestpublicswapquote', {
        'offer_id': offer['body']['offer_id'], 'provider': offer['body']['provider']})
    if direct_route:
        assert [peer for peer, _ in requests] == [maker_peer]
    else:
        assert len(requests) == len({peer for peer, _ in requests}) == 8
        assert maker_peer not in {peer for peer, _ in requests}
        first = list(requests)
        pair.now += 2
        taker.tick()
        assert requests == first
        requests.clear()
        pair.now += 1
        taker.tick()
        assert 1 <= len(requests) == len({peer for peer, _ in requests}) <= 8

    # Only one of the negotiated peers has a path to the maker in this fixture.
    for peer, raw in requests:
        assert loads(raw)['packet']['body']['request_id'] == request['request_id']
        if peer == maker_peer:
            maker.on_message(1, 'sworeq', raw)
    maker.tick()
    for _, _, command, raw in pair.messages:
        if command == 'swquote':
            taker.on_message(maker_peer, command, raw)
    quotes = taker.rpc(pair.owner, 'getswapquotes', {'request_id': request['request_id']})['quotes']
    assert [quote['minimum_receive_atoms'] for quote in quotes] == ['197']
    assert maker.store.db.execute(
        "SELECT rfq_id FROM sn_public_slots WHERE state='quoted'").fetchall() == [(request['request_id'],)]
