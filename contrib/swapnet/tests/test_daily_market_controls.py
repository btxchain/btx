"""Stopping one configured market is a local operator action."""
from pathlib import Path
from unittest.mock import Mock

import pytest

import test_market_application as setup
from swapnet.authorization import Principal
from swapnet.errors import SwapError
from swapnet.market_application import Application
from swapnet.policy import Mandate
from swapnet.store import Store
from test_public_market import BTX, BTC, NOW, NETWORK


@pytest.fixture
def market_pair():
    fixture = setup.ApplicationTest()
    fixture.setUp()
    try:
        yield fixture
    finally:
        fixture.tearDown()


def configuration(maker):
    market, = maker.markets()
    return {k: v for k, v in market.items() if k not in ('principal', 'wallet')}


def install_reverse(maker, owner, config):
    mandate = Mandate(owner.name, BTX, '1000', '500', '10', NOW + 3600, '4' * 64)
    maker.store.install_mandate(mandate, owner_authorized=True)
    reverse = {**config, 'mandate_id': mandate.id,
               'market': {**config['market'], 'sell_asset': BTC, 'buy_asset': BTX}}
    maker.rpc(owner, 'setswapmarket', reverse)
    return reverse


def reopen_maker(market_pair):
    maker = market_pair.apps[0]
    path = Path(market_pair.tmp.name) / '0' / 'state.sqlite'
    maker.close()
    reopened = Application(Store(path), NETWORK, maker.identity, None, maker.drivers,
                           lambda *args: True, clock=lambda: NOW)
    market_pair.apps[0] = reopened
    return reopened


def test_owner_stops_one_offline_market_and_preserves_quoted_capacity(market_pair, monkeypatch):
    maker, taker = market_pair.apps
    owner = market_pair.owner
    config = configuration(maker)
    reverse = install_reverse(maker, owner, config)
    offer = market_pair.offer()['body']
    request = taker.rpc(owner, 'requestpublicswapquote',
                        {'provider': offer['provider'], 'offer_id': offer['offer_id']})
    market_pair.pump()
    quote = taker.rpc(owner, 'getswapquotes', {'request_id': request['request_id']})['quotes']
    assert len(quote) == 1
    capacity = maker.rpc(owner, 'getswapmakercapacity', {})
    assert any(s['offer_id'] == offer['offer_id'] and s['state'] == 'quoted' for s in capacity['slots'])

    offline = Mock(side_effect=SwapError('RPC_DOWN', 'Test verifier offline'))
    with monkeypatch.context() as m:
        m.setattr(maker.drivers[BTC], 'ready', offline)
        stopped = maker.rpc(owner, 'setswapmarket', {**config, 'enabled': False})
        assert stopped['enabled'] is False
        offline.assert_not_called()

    # Even after the driver is healthy, no fresh quote from the disabled policy.
    fresh = taker.rpc(owner, 'requestswapquote', {'sell_asset': BTX, 'buy_asset': BTC, 'sell_atoms': '100'})
    market_pair.pump()
    assert taker.rpc(owner, 'getswapquotes', {'request_id': fresh['request_id']})['quotes'] == []
    assert taker.rpc(owner, 'getswapquotes', {'request_id': request['request_id']})['quotes'] == quote

    reopened = reopen_maker(market_pair)
    policies = reopened.rpc(owner, 'listswapmarkets', {})['markets']
    assert [p['market'] for p in policies] == [reverse['market']]
    assert reopened.rpc(owner, 'getswapmakercapacity', {}) == capacity


def test_enable_and_operator_checks_are_preserved(market_pair, monkeypatch):
    maker, _ = market_pair.apps
    owner = market_pair.owner
    config = configuration(maker)
    reverse = install_reverse(maker, owner, config)
    maker.rpc(owner, 'setswapmarket', {**config, 'enabled': False})
    with pytest.raises(SwapError, match='OWNER_REQUIRED'):
        maker.rpc(Principal('reader', False), 'setswapmarket', {**reverse, 'enabled': False})
    offline = Mock(side_effect=SwapError('RPC_DOWN', 'Test verifier offline'))
    monkeypatch.setattr(maker.drivers[BTC], 'ready', offline)
    with pytest.raises(SwapError, match='RPC_DOWN'):
        maker.rpc(owner, 'setswapmarket', config)
    offline.assert_called_once_with()
    reopened = reopen_maker(market_pair)
    assert [p['market'] for p in reopened.markets()] == [reverse['market']]
