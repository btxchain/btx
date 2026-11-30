"""Read the public market through the agent SDK as an ordinary observer."""
from dataclasses import asdict
from unittest.mock import Mock

import pytest

from swapnet.authorization import Principal
from swapnet.client import SwapNetClient
from swapnet.errors import SwapError
from swapnet.market_application import Application
from swapnet.marketmaker import Market
from swapnet.store import Store
from test_public_market import BTC, BTX, Identity, NETWORK, NOW


@pytest.fixture
def market(tmp_path):
    app = Application(Store(tmp_path / 'state.sqlite'), NETWORK, Identity('maker'), None,
                      {}, lambda *args: True, clock=lambda: NOW)
    try:
        policy = Market(BTX, BTC, '2', '1', '1', '2', '1000', NOW + 3600)
        offer = app.public.publish({'market': asdict(policy)}, ['100'], 'indicative',
                                   1, 120, '1000', NOW)
        yield app, offer
    finally:
        app.close()


def test_sdk_reads_advertised_offer(market):
    app, offer = market
    reader = Principal('observer', False, '')
    client = SwapNetClient(lambda method, params: app.rpc(reader, method, params))
    page = client.call('listswappublicoffers', {'sell_asset': BTX, 'limit': 1})
    assert page['offers'] == [offer]
    assert client.call('listswappublicoffers', {'sell_asset': BTC})['offers'] == []


def test_sdk_reads_market_readiness(market):
    app, _ = market
    reader = Principal('observer', False, '')
    client = SwapNetClient(lambda method, params: app.rpc(reader, method, params))
    readiness = client.call('getswapreadiness')
    assert readiness == app.rpc(reader, 'getswapreadiness', {})
    assert readiness['public_offer_count'] == 1
    assert client.status() == app.rpc(reader, 'getswapnetworkinfo', {})


def test_sdk_still_refuses_unrelated_node_rpc():
    rpc = Mock()
    with pytest.raises(SwapError, match='METHOD_NOT_FOUND'):
        SwapNetClient(rpc).call('getblockcount')
    rpc.assert_not_called()
