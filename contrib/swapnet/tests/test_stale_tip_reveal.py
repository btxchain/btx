"""A node that is cut off or stuck stays below the stall limit for up to two hours. Its tip
then overstates the time left on the short leg, which may already be refunded on the real
chain. The reveal check counts the time since the tip as spent.
"""
import pytest

from swapnet.assets import Asset
from swapnet.drivers import UTXODriver
from swapnet.errors import SwapError
from swapnet.machine import LegObservation, Session, decide
from swapnet.policy import ChainClock, Deadline, SafetyPolicy

NOW = 1_900_000_000
POLICY = SafetyPolicy()
LONG = Deadline('height', 12_000)
# A timestamp short is planned against a six-hour window, so the long height
# lock cannot keep the 12_000-block fixture used with a slow BTC short.
LONG_TIMESTAMP = Deadline('height', 10_500)
OWN = ChainClock('btx', 10_000, NOW, NOW, 45, 180)


def reveal(short, clock, long=LONG):
    return POLICY.validate_deadlines(long, short, OWN, clock, NOW)


def refused(short, clock):
    with pytest.raises(SwapError) as e:
        reveal(short, clock)
    assert e.value.code == 'LATE_REVEAL'


@pytest.mark.parametrize('family,fastest,slowest,left_blocks', [('btx', 45, 180, 101), ('btc', 300, 1200, 19)])
def test_old_tip_counts_against_a_height_lock(family, fastest, slowest, left_blocks):
    short = Deadline('height', 5000 + left_blocks)
    assert reveal(short, ChainClock(family, 5000, NOW - 30, NOW, fastest, slowest, tip_time=NOW - 30))
    refused(short, ChainClock(family, 5000, NOW - 7000, NOW, fastest, slowest, tip_time=NOW - 7000))


def test_old_tip_counts_against_a_timestamp_lock():
    tip = NOW - 5000
    short = Deadline('timestamp', NOW - 100)  # already refundable on the real chain
    refused(short, ChainClock('evm', 100, tip, NOW, 1, 24))
    assert reveal(Deadline('timestamp', NOW + 5000), ChainClock('evm', 100, NOW - 12, NOW, 1, 24), LONG_TIMESTAMP)


def test_utxo_driver_measures_age_from_the_tip_header_not_the_median_time():
    genesis = '33' * 32

    def rpc(method, *args):
        return {'getblockhash': genesis, 'getblockchaininfo': {'initialblockdownload': False},
                'getblockcount': 500, 'getbestblockhash': 'ee' * 32,
                'getblockheader': {'time': NOW - 30, 'mediantime': NOW - 3600}}[method]

    driver = UTXODriver(Asset('btc', genesis).id, rpc, lambda *a: None, lambda *a: None, None, None,
                        network='44' * 32, hrp='bcrt', clock=lambda: NOW)
    clock = driver.clock()
    assert clock.timestamp == NOW - 3600 and clock.tip_age(NOW) == 30


@pytest.mark.parametrize('age,action', [(60, 'persist_secret_exposure_then_claim_short_leg'),
                                        (5000, 'wait_or_refund_without_revealing')])
def test_initiator_does_not_reveal_on_an_old_short_chain_tip(age, action):
    session = Session('ab' * 32, 'initiator', authorized=True, funding_prepared=True,
                      funding_broadcast=True, recovery_ready=True)
    funded = LegObservation(True, True, True, 100, True, False, False, False, NOW)
    short = Deadline('timestamp', NOW - age + 4900)
    tip = ChainClock('evm', 100, NOW - age, NOW, 1, 24)
    assert decide(session, funded, funded, OWN, tip, LONG_TIMESTAMP, short, POLICY, NOW) == action
