from dataclasses import replace

from swapnet.authorization import Principal
from swapnet.canonical import dumps
from swapnet.errors import SwapError
from swapnet.market_application import Application
from test_execution_v2 import A, B, NETWORK, pair


def test_reobserve_same_receipt_across_verifier_outage(pair, monkeypatch):
    pair.start()
    for _ in range(18):
        pair.step()
    assert pair.state('alice')['stage'] == 'complete'
    store, _, _, coordinator = pair.nodes['alice']
    app = Application(store, NETWORK, coordinator.identity, coordinator.vault, coordinator.drivers,
                      lambda *args: True, clock=pair.time, policy=coordinator.policy)
    owner = Principal('alice', True)
    receipt = app.rpc(owner, 'exportswapreceipt', {'swap_id': pair.sid})
    original = dumps(receipt)

    def verify():
        result = app.rpc(owner, 'verifyswapreceipt', {'receipt': receipt})
        assert dumps(receipt) == original
        assert result['receipt_signature_verified'] and result['bilateral_terms_verified']
        # The drivers observe the contract spends. They do not reconcile a wallet credit.
        assert result['wallet_delivery_verified'] is False
        return result

    def offline(*args):
        raise SwapError('RPC_UNAVAILABLE', 'fixture offline')

    healthy = verify()
    with monkeypatch.context() as control:
        control.setattr(coordinator.drivers[B], 'observe', offline)
        partial = verify()
    assert partial['legs']['a'] == healthy['legs']['a']
    assert partial['legs']['b']['error'] == 'RPC_UNAVAILABLE'
    assert partial['independently_claimed_htlcs'] is False
    recovered = verify()
    assert recovered == healthy

    driver = coordinator.drivers[A]
    observe = driver.observe
    for change in ({'claimed': False}, {'confirmations': 0}, {'canonical': False}):
        def incomplete(*args):
            report = observe(*args)
            return replace(report, observation=replace(report.observation, **change))
        with monkeypatch.context() as control:
            control.setattr(driver, 'observe', incomplete)
            assert verify()['independently_claimed_htlcs'] is False
    assert healthy['independently_claimed_htlcs'] is True
