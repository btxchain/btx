"""Status must reflect both endpoints of an explicitly configured Bitcoin wallet pair."""
from unittest.mock import Mock

import pytest

from swapnet.application import Application
from swapnet.drivers import UTXODriver
from swapnet.errors import SwapError


@pytest.fixture
def wallets():
    chain = Mock(side_effect=lambda method, *args: {
        'getblockhash': '22' * 32, 'getblockchaininfo': {'initialblockdownload': False},
    }[method])
    funding = Mock(return_value={'private_keys_enabled': True})
    asset = 'btc:' + '22' * 32 + ':0:native'
    def bind(watch):
        driver = UTXODriver(asset, chain, funding, watch, None, None, network='11' * 32)
        app = Mock(drivers={asset: driver})
        def status():
            row, = Application.rpc_listswapassets(app, None)['assets']
            return row['ready'], row['reason']
        return driver, status
    return funding, bind


def test_separate_watch_wallet_can_leave_and_return(wallets):
    _, bind = wallets
    watch = Mock(return_value={'descriptors': True, 'private_keys_enabled': False})
    driver, status = bind(watch)
    assert status() == (True, None)
    watch.side_effect = SwapError('CHAIN_RPC', 'Requested wallet is not loaded')
    assert driver.ready()  # Existing execution readiness remains independent of the status probe.
    assert status() == (False, 'WATCH_WALLET')
    watch.side_effect = None
    assert status() == (True, None)
    assert all(c.args == ('getwalletinfo',) for c in watch.call_args_list)


def test_single_wallet_is_only_checked_once(wallets):
    funding, bind = wallets
    _, status = bind(funding)
    assert status() == (True, None)
    funding.assert_called_once_with('getwalletinfo')


def test_funding_error_keeps_its_own_reason(wallets):
    funding, bind = wallets
    watch = Mock()
    _, status = bind(watch)
    funding.return_value = {'private_keys_enabled': False}
    assert status() == (False, 'WALLET_READONLY')
    watch.assert_not_called()
