"""A responder about to fund an EVM short leg spends the age of that chain's tip,
as the reveal check does since 9bd47ea8: a stuck node stays below the two-hour stall
limit for a while, and its tip then overstates the time left on the short leg.
"""
from types import SimpleNamespace

import pytest

from swapnet.coordinator import Coordinator
from swapnet.drivers import Report
from swapnet.errors import SwapError
from swapnet.machine import LegObservation
from swapnet.policy import ChainClock, SafetyPolicy

NOW = 1_800_000_000
REF = {'txid': 'ab' * 32, 'vout': 0}
LONG_ASSET = 'btx:' + '11' * 32 + ':0:native'
SHORT_ASSET = 'evm:' + '22' * 32 + ':1:native'


def funding_check(tip_age, lock_left_at_tip, finality_lag):
    long_clock = ChainClock('btx', 1000, NOW, NOW, 60, 120)
    short_clock = ChainClock('evm', 5000, NOW - tip_age, NOW, 12, 12)
    settled = Report(LegObservation(True, True, True, 20, observed_at=NOW), long_clock)
    coordinator = Coordinator.__new__(Coordinator)
    coordinator.policy = SafetyPolicy()
    coordinator.now = lambda: NOW
    coordinator.drivers = {
        LONG_ASSET: SimpleNamespace(family='btx', clock=lambda: long_clock, observe=lambda *a: settled),
        SHORT_ASSET: SimpleNamespace(family='evm', clock=lambda: short_clock, finality_lag=lambda: finality_lag),
    }
    agreement = SimpleNamespace(
        long_leg=SimpleNamespace(asset=LONG_ASSET, lock_domain='height', lock_value=1454),
        short_leg=SimpleNamespace(asset=SHORT_ASSET, lock_domain='timestamp',
                                  lock_value=NOW - tip_age + lock_left_at_tip))
    coordinator._before_short_funding({'role': 'responder', 'refs': {'a': REF}}, agreement)


def test_stale_evm_tip_counts_against_the_finality_wait():
    # 9000 s left by the tip, but the tip is 3000 s old: 6000 s are left. Finality
    # trails by 2700 s, so 3300 s remain for the 3600 s reveal margin plus one block.
    with pytest.raises(SwapError) as e:
        funding_check(tip_age=3000, lock_left_at_tip=9000, finality_lag=2700)
    assert e.value.code == 'LATE_REVEAL'


def test_fresh_evm_tip_with_the_same_time_left_is_funded():
    funding_check(tip_age=12, lock_left_at_tip=6012, finality_lag=2000)


def test_stale_evm_tip_is_counted_once():
    # 6000 s are left after the tip age; with 2000 s of finality lag that clears
    # the 3612 s margin. Counting the age twice would refuse it.
    funding_check(tip_age=3000, lock_left_at_tip=9000, finality_lag=2000)
