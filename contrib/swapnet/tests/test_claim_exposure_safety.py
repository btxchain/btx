"""Claim exposure margin and doomed-rebroadcast guards.

Before the fix, a crash after persisting secret_exposed=True (before the claim
was actually broadcast) skipped validate_deadlines() and headers_behind checks,
and wait_or_refund_without_revealing kept rebroadcasting refunded or expired
EVM short-leg claims. Run with pytest; no daemon required.
"""
from dataclasses import asdict, replace
from types import SimpleNamespace

import pytest

from swapnet.coordinator import Coordinator
from swapnet.errors import SwapError
from swapnet.machine import LegObservation, Session, decide
from swapnet.policy import ChainClock, Deadline, SafetyPolicy
from swapnet.terms import Agreement, LegTerms

NOW = 1_800_000_000
POLICY = SafetyPolicy()
LONG_CLOCK = ChainClock('btc', 1000, NOW, NOW, 600, 1200)
SHORT_CLOCK = ChainClock('btx', 100, NOW, NOW, 60, 180)
LONG_DL = Deadline('height', 2000)
SHORT_DL = Deadline('height', 500)
FUNDED_A = LegObservation(True, True, True, 20, True, False, False, False, NOW)
FUNDED_B = LegObservation(True, True, True, 20, True, False, False, False, NOW)


def _act(session, a=FUNDED_A, b=FUNDED_B, ca=LONG_CLOCK, cb=SHORT_CLOCK, long=LONG_DL, short=SHORT_DL):
    return decide(session, a, b, ca, cb, long, short, POLICY, NOW)


def test_session_validates_claim_broadcast_flag():
    with pytest.raises(SwapError):
        Session('1' * 64, 'initiator', claim_broadcast='yes')  # type: ignore[arg-type]


def test_unbroadcast_exposed_session_checks_margin_and_headers_behind():
    # Violated deadline margin (short lock very close to long lock).
    unbroadcast = Session('1' * 64, 'initiator', recovery_ready=True, secret_exposed=True, claim_broadcast=False)
    assert _act(unbroadcast, short=Deadline('height', 150), long=Deadline('height', 1001)) == 'wait_or_refund_without_revealing'

    # Stale short tip (headers_behind > 2) must block a first reveal.
    behind = replace(SHORT_CLOCK, headers_behind=5)
    assert _act(unbroadcast, cb=behind) == 'wait_or_refund_without_revealing'

    # Once actually broadcast, recovery rebroadcast remains allowed before expiry.
    broadcast = Session('1' * 64, 'initiator', recovery_ready=True, secret_exposed=True, claim_broadcast=True)
    assert _act(broadcast, cb=behind) == 'rebroadcast_short_claim'


def _make_agreement(*, short_family='evm', short_lock_domain='timestamp', short_lock_value=NOW - 10):
    long_asset = 'btx:' + '00' * 32 + ':0:native'
    if short_family == 'evm':
        short_asset = 'evm:' + '11' * 32 + ':1:native'
        short_key = '0x' + '11' * 20
        short_refund = '0x' + '22' * 20
    else:
        short_asset = 'btc:' + '22' * 32 + ':0:native'
        short_key = '33' * 32
        short_refund = '44' * 32
    return Agreement(
        network='aa' * 32,
        quote_id='bb' * 32,
        initiator='init',
        responder='resp',
        nonce='cc' * 32,
        long_leg=LegTerms(
            asset=long_asset, amount_atoms='100000', hashlock='11' * 32,
            claim_key='33' * 32, refund_key='44' * 32,
            payout='btx1qclaim', refund_payout='btx1qrefund',
            lock_domain='height', lock_value=2000, lock_commitment='22' * 32,
            max_claim_fee_atoms='10000', max_refund_fee_atoms='10000',
        ),
        short_leg=LegTerms(
            asset=short_asset, amount_atoms='100000', hashlock='11' * 32,
            claim_key=short_key, refund_key=short_refund,
            payout=short_key, refund_payout=short_refund,
            lock_domain=short_lock_domain, lock_value=short_lock_value, lock_commitment='55' * 32,
            max_claim_fee_atoms='10000', max_refund_fee_atoms='10000',
        ),
    )


def _make_coordinator(state, op, clock_a, clock_b, obs_a, obs_b, *, short_family='evm', short_lock_value=None):
    broadcasts = []
    claimed = []
    domain = 'timestamp' if short_family == 'evm' else 'height'
    lock_val = short_lock_value if short_lock_value is not None else ((NOW - 10) if short_family == 'evm' else 90)
    agr = _make_agreement(short_family=short_family, short_lock_domain=domain, short_lock_value=lock_val)
    state['agreement'] = asdict(agr)

    class Journal:
        def load(self, sid):
            return 1, dict(state)

        def save(self, sid, s, rev):
            state.update(s)
            return rev + 1

        def operation(self, oid):
            return dict(op)

        def broadcast(self, oid, driver):
            broadcasts.append(oid)

    class Driver:
        def __init__(self, family, obs, clk):
            self.family = family
            self._obs = obs
            self._clk = clk

        def observe(self, leg, ref, **kwargs):
            return SimpleNamespace(observation=self._obs, clock=self._clk)

    drivers = {
        agr.long_leg.asset: Driver('btx', obs_a, clock_a),
        agr.short_leg.asset: Driver(short_family, obs_b, clock_b),
    }
    coord = Coordinator.__new__(Coordinator)
    coord.journal = Journal()
    coord.drivers = drivers
    coord.policy = POLICY
    coord.now = lambda: NOW
    coord._observation_only = lambda sid, s: False
    coord._may_close_unfunded = lambda sid, s: False
    coord._record_preimage = lambda sid, s, rev, agr, ra, rb: rev
    coord._close_unfunded_short_if_expired = lambda sid, s, rev, agr, rb: False
    coord._claim = lambda sid, s, rev, agr: claimed.append(sid)
    coord.authority = SimpleNamespace(funding_closed=lambda gid: False)
    coord.emit = lambda *a: None
    return coord, broadcasts, claimed


def test_coordinator_blocks_unsafe_first_reveal_after_pre_broadcast_crash():
    state = {
        'role': 'initiator', 'stage': 'secret_exposed', 'grant_id': 'g1', 'peer': 'resp',
        'secret_exposed': True, 'funding_prepared': True, 'funding_broadcast': True,
        'recovery_ready': True, 'refs': {'a': {'txid': '1' * 64, 'vout': 0}, 'b': {'txid': '2' * 64, 'lock_id': '3' * 32}},
        'claim_op': 'op-claim',
    }
    op = {'id': 'op-claim', 'state': 'prepared'}
    ca = ChainClock('btx', 100, NOW, NOW, 60, 180)
    cb = ChainClock('evm', 50, NOW, NOW, 12, 24, headers_behind=5)
    coord, broadcasts, claimed = _make_coordinator(
        state, op, ca, cb, FUNDED_A, FUNDED_B, short_family='evm', short_lock_value=NOW + 7200
    )
    coord.tick_one('ab' * 32)
    assert claimed == []
    assert broadcasts == []
    assert state['last_action'] == 'wait_or_refund_without_revealing'


def test_coordinator_skips_doomed_rebroadcast_for_refunded_or_expired_evm_short_leg():
    # Case 1: expired EVM short leg -> skip rebroadcast.
    state1 = {
        'role': 'initiator', 'stage': 'claim_broadcast', 'grant_id': 'g1',
        'secret_exposed': True, 'claim_broadcast': True, 'funding_prepared': True,
        'funding_broadcast': True, 'recovery_ready': True,
        'refs': {'a': {'txid': '1' * 64, 'vout': 0}, 'b': {'txid': '2' * 64, 'lock_id': '3' * 32}},
        'claim_op': 'op-evm',
    }
    ca = ChainClock('btx', 100, NOW, NOW, 60, 180)
    cb_evm = ChainClock('evm', 50, NOW, NOW, 12, 24)
    coord1, broadcasts1, _ = _make_coordinator(state1, {'id': 'op-evm', 'state': 'broadcast'}, ca, cb_evm, FUNDED_A, FUNDED_B, short_family='evm')
    coord1.tick_one('ab' * 32)
    assert broadcasts1 == []

    # Case 2: refunded UTXO short leg -> skip rebroadcast.
    state2 = {
        'role': 'initiator', 'stage': 'claim_broadcast', 'grant_id': 'g1',
        'secret_exposed': True, 'claim_broadcast': True, 'funding_prepared': True,
        'funding_broadcast': True, 'recovery_ready': True,
        'refs': {'a': {'txid': '1' * 64, 'vout': 0}, 'b': {'txid': '2' * 64, 'vout': 0}},
        'claim_op': 'op-btc-ref',
    }
    cb_btc = ChainClock('btc', 100, NOW, NOW, 600, 1200)
    refunded_b = replace(FUNDED_B, refunded=True)
    coord2, broadcasts2, _ = _make_coordinator(state2, {'id': 'op-btc-ref', 'state': 'broadcast'}, ca, cb_btc, FUNDED_A, refunded_b, short_family='btc')
    coord2.tick_one('ab' * 32)
    assert broadcasts2 == []

    # Case 3: expired but not-yet-refunded UTXO short leg -> still rebroadcast already-broadcast claim.
    state3 = dict(state2, claim_op='op-btc-live')
    coord3, broadcasts3, _ = _make_coordinator(state3, {'id': 'op-btc-live', 'state': 'broadcast'}, ca, cb_btc, FUNDED_A, FUNDED_B, short_family='btc')
    coord3.tick_one('ab' * 32)
    assert broadcasts3 == ['op-btc-live']
