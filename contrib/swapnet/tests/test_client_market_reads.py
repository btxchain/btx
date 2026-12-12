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


def test_sdk_reads_market_directory(market):
    app, _ = market
    reader = Principal('observer', False, '')
    rpc = Mock(side_effect=lambda method, params: app.rpc(reader, method, params))
    expected = app.rpc(reader, 'getswapdirectory', {})
    assert expected['enabled'] is True
    assert expected['spend_authority'] is False

    assert SwapNetClient(rpc).call('getswapdirectory') == expected
    rpc.assert_called_once_with('getswapdirectory', {})


def test_sdk_reads_filtered_pair_reference(market):
    app, _ = market
    reader = Principal('observer', False, '')
    # Seed local observations for both directions, without sending to any peer.
    for index, rate in enumerate((98, 100, 102)):
        app.reference_book.records[(f'test-reader-{index}', BTX, BTC)] = {
            'rate': rate, 'expires_at': NOW + 60,
        }
    app.reference_book.records[('test-other-direction', BTC, BTX)] = {
        'rate': 50, 'expires_at': NOW + 60,
    }
    rpc = Mock(side_effect=lambda method, params: app.rpc(reader, method, params))
    params = {'sell_asset': BTX, 'buy_asset': BTC}
    expected = app.rpc(reader, 'getswappairreference', params)
    assert expected['executable_quote'] is False
    assert expected['pairs'] == [{
        **params, 'signatures': 3, 'buy_atoms_per_coin': '100', 'sufficient': True,
    }]
    assert len(app.rpc(reader, 'getswappairreference', {})['pairs']) == 2

    assert SwapNetClient(rpc).call('getswappairreference', params) == expected
    rpc.assert_called_once_with('getswappairreference', params)


def test_sdk_still_refuses_unrelated_node_rpc():
    rpc = Mock()
    with pytest.raises(SwapError, match='METHOD_NOT_FOUND'):
        SwapNetClient(rpc).call('getblockcount')
    rpc.assert_not_called()
