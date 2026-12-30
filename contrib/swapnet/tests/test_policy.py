"""SafetyPolicy deadline bounds. Planned locks pass; a taker cannot pin maker funds
for an arbitrarily long lock. Lower bounds stay in force.
"""
import math

import pytest

from swapnet.errors import SwapError
from swapnet.policy import ChainClock, Deadline, SafetyPolicy

NOW = 1_700_000_000
POLICY = SafetyPolicy()
BTX = ChainClock('btx', 1000, NOW, NOW, 45, 180)
BTC = ChainClock('btc', 2000, NOW, NOW, 300, 1200)
EVM = ChainClock('evm', 1, NOW, NOW, 12, 12)


def planned(policy, long_clock, short_clock):
    target = policy.short_lock_horizon_seconds()
    short = (Deadline('timestamp', short_clock.timestamp + target) if short_clock.family == 'evm' else
             Deadline('height', short_clock.height + math.ceil(target / short_clock.fastest_block_seconds)))
    _, worst = short.remaining(short_clock)
    span = policy.settlement_margin_seconds + policy.planning_headroom_seconds
    long = (Deadline('timestamp', long_clock.timestamp + worst + span) if long_clock.family == 'evm' else
            Deadline('height', long_clock.height + math.ceil((worst + span) / long_clock.fastest_block_seconds)))
    return long, short


def test_planned_pair_is_accepted():
    long, short = planned(POLICY, BTX, BTC)
    assert POLICY.validate_deadlines(long, short, BTX, BTC, NOW)
    long, short = planned(POLICY, EVM, EVM)
    assert POLICY.validate_deadlines(long, short, EVM, EVM, NOW)


def test_short_lock_cannot_run_past_the_planned_horizon():
    long, short = planned(POLICY, BTX, BTC)
    too_long = Deadline('height', short.value + 48)
    with pytest.raises(SwapError, match='UNSAFE_TIMEOUT'):
        POLICY.validate_deadlines(long, too_long, BTX, BTC, NOW)
    long, short = planned(POLICY, EVM, EVM)
    too_long = Deadline('timestamp', short.value + POLICY.settlement_margin_seconds)
    with pytest.raises(SwapError, match='UNSAFE_TIMEOUT'):
        POLICY.validate_deadlines(Deadline('timestamp', too_long.value + POLICY.settlement_margin_seconds),
                                  too_long, EVM, EVM, NOW)


def test_long_lock_cannot_pin_maker_funds_for_an_arbitrary_span():
    long, short = planned(POLICY, BTX, BTC)
    pinned = Deadline('height', long.value + 10_000)
    with pytest.raises(SwapError, match='UNSAFE_TIMEOUT'):
        POLICY.validate_deadlines(pinned, short, BTX, BTC, NOW)
    long, short = planned(POLICY, EVM, EVM)
    pinned = Deadline('timestamp', long.value + 30 * 86400)
    with pytest.raises(SwapError, match='UNSAFE_TIMEOUT'):
        POLICY.validate_deadlines(pinned, short, EVM, EVM, NOW)


def test_long_leg_must_still_outlive_the_short_leg():
    long, short = planned(POLICY, EVM, EVM)
    with pytest.raises(SwapError, match='UNSAFE_TIMEOUT'):
        POLICY.validate_deadlines(Deadline('timestamp', short.value + POLICY.settlement_margin_seconds - 1),
                                  short, EVM, EVM, NOW)
    assert POLICY.validate_deadlines(long, short, EVM, EVM, NOW)
