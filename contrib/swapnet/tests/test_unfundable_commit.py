"""A committed swap that can never be funded is closed, so neither side keeps its budget or an
active slot. Before this, both sides stayed committed indefinitely: the initiator showed only
GRANT_REVOKED, and the responder waited for a long leg that never came. A responder that was
told about a funded long leg still waits for its verified refund.
"""
from dataclasses import asdict

import pytest

from swapnet.authorization import Principal
from swapnet.drivers import Report
from swapnet.machine import LegObservation
from swapnet.errors import SwapError
from swapnet.policy import Mandate
from test_execution_v2 import A, Pair


@pytest.fixture
def pair(tmp_path):
    p = Pair(tmp_path)
    yield p
    for n in p.nodes:
        p.close(n)


def short_initiator_mandate(p, valid_for):
    """As confirmswap does: a one-trade mandate that expires soon."""
    original = p.mandate

    def mandate(n, asset, total='10000000'):
        if n != 'alice':
            return original(n, asset, total)
        m = Mandate(n, asset, total, '100000', '1000', p.time() + valid_for, '34' * 32)
        return p.nodes[n][2].install(Principal(n, True), asdict(m))
    p.mandate = mandate


def held(p, n):
    store = p.nodes[n][0]
    return (store.db.execute("SELECT count(*) FROM reservations WHERE state='held'").fetchone()[0],
            store.db.execute('SELECT sum(held) FROM mandates').fetchone()[0])


def test_expired_funding_grant_closes_both_sides_and_keeps_the_cause(pair):
    short_initiator_mandate(pair, 60)

    def broken(*a, **k):
        raise SwapError('FEE_CAP', 'simulated funding failure')
    pair.nodes['alice'][3].drivers[A].prepare_funding = broken
    pair.start()
    for _ in range(30):
        pair.step()
    assert pair.state('alice')['stage'] == pair.state('bob')['stage'] == 'committed'
    for _ in range(50):
        pair.step()
    alice, bob = pair.state('alice'), pair.state('bob')
    assert alice['stage'] == 'cancelled' and alice['last_action'] == 'funding_authorization_expired'
    assert alice['last_error']['code'] == 'FEE_CAP'
    assert bob['stage'] == 'cancelled'
    assert held(pair, 'alice') == (0, 0) and held(pair, 'bob') == (0, 0)
    assert not pair.a.records and not pair.b.records


def silent_initiator(pair):
    """The initiator commits and is never heard from again."""
    pair.start()
    for _ in range(10):
        pair.deliver()
        pair.nodes['bob'][3].tick()
        pair.deliver()
        if pair.state('bob')['stage'] == 'committed':
            break
    assert pair.state('bob')['stage'] == 'committed'
    pair.queue.clear()


def maker_ticks(pair, n=1):
    for _ in range(n):
        pair.nodes['bob'][3].tick()
        pair.time.n += 1


def test_silent_initiator_releases_the_maker_at_its_short_lock(pair):
    silent_initiator(pair)
    lock = int(pair.state('bob')['agreement']['short_leg']['lock_value'])
    pair.b.mine(lock - pair.b.height - 1)
    maker_ticks(pair, 3)
    assert pair.state('bob')['stage'] == 'committed'
    assert held(pair, 'bob')[0] == 1
    pair.b.mine(1)
    maker_ticks(pair)
    bob = pair.state('bob')
    assert bob['stage'] == 'cancelled' and bob['last_action'] == 'short_lock_passed_unfunded'
    assert held(pair, 'bob') == (0, 0)
    assert not pair.b.records


def test_maker_closes_unfunded_even_after_the_initiator_funded_late(pair):
    silent_initiator(pair)
    alice = pair.nodes['alice'][3]
    for _ in range(3):  # prepare, then broadcast; the maker hears nothing in time
        alice.tick()
    pair.queue.clear()
    assert len(pair.a.records) == 1
    lock = int(pair.state('bob')['agreement']['short_leg']['lock_value'])
    pair.b.mine(lock - pair.b.height)
    maker_ticks(pair)
    assert pair.state('bob')['stage'] == 'cancelled'
    assert len(pair.a.records) == 1 and not pair.b.records  # the initiator refunds after its long lock


def test_maker_with_a_reported_long_leg_still_waits_for_its_verified_refund(pair):
    silent_initiator(pair)
    for _ in range(3):
        pair.nodes['alice'][3].tick()
    pair.deliver()  # the funding receipt reaches the maker
    assert pair.state('bob')['refs'].get('a')
    lock = int(pair.state('bob')['agreement']['short_leg']['lock_value'])
    pair.b.mine(lock - pair.b.height + 5)
    maker_ticks(pair, 3)
    assert pair.state('bob')['stage'] == 'committed' and held(pair, 'bob')[0] == 1


def test_reported_funding_that_drops_from_view_keeps_the_maker_waiting(pair, monkeypatch):
    silent_initiator(pair)
    for _ in range(3):
        pair.nodes['alice'][3].tick()
    pair.deliver()
    assert pair.state('bob')['refs'].get('a')
    maker = pair.nodes['bob'][3]
    remote = maker.drivers[A]
    monkeypatch.setattr(remote, 'observe', lambda terms, ref: Report(LegObservation(observed_at=pair.time()), remote.clock()))
    lock = int(pair.state('bob')['agreement']['short_leg']['lock_value'])
    pair.b.mine(lock - pair.b.height + 5)
    maker_ticks(pair, 3)
    assert pair.state('bob')['stage'] == 'committed'


def test_maker_grant_expiry_after_reported_funding_keeps_it_waiting(pair):
    original = pair.mandate

    def mandate(n, asset, total='10000000'):
        if n != 'bob':
            return original(n, asset, total)
        m = Mandate(n, asset, total, '100000', '1000', pair.time() + 4, '35' * 32)
        return pair.nodes[n][2].install(Principal(n, True), asdict(m))
    pair.mandate = mandate
    silent_initiator(pair)
    for _ in range(3):
        pair.nodes['alice'][3].tick()
    pair.deliver()
    assert pair.state('bob')['refs'].get('a')
    maker_ticks(pair, 10)  # the maker's grant expires before it funds
    assert pair.nodes['bob'][2].funding_closed(pair.state('bob')['grant_id'])
    assert pair.state('bob')['stage'] == 'committed' and held(pair, 'bob')[0] == 1


def test_a_funded_swap_is_not_closed_when_the_grant_expires(pair):
    short_initiator_mandate(pair, 4)
    pair.start()
    for _ in range(18):
        pair.step()
    assert pair.state('alice')['stage'] == pair.state('bob')['stage'] == 'complete'


def test_maker_closes_when_the_first_receipt_arrives_after_the_refund(pair):
    # The maker is offline while the initiator funds, times out and refunds,
    # then the first funding receipt arrives. Two closes are possible:
    # - before a1e10668 the receipt is stored and the close after a verified
    #   remote refund applies (counterparty_refunded_unfunded);
    # - since a1e10668 a receipt for an output already refunded is refused
    #   with FUNDING_UNVERIFIED, nothing is stored, and only the close at the
    #   short lock from this branch applies (short_lock_passed_unfunded).
    silent_initiator(pair)
    alice = pair.nodes['alice'][3]
    late = []
    for _ in range(3):
        alice.tick()
        late += [m for m in pair.queue if m[1] == 'bob' and m[2] == 'funded']
        pair.queue.clear()
    assert late and len(pair.a.records) == 1
    long_lock = int(pair.state('alice')['agreement']['long_leg']['lock_value'])
    pair.a.mine(long_lock - pair.a.height + 1)
    for _ in range(10):
        alice.tick()
        pair.queue.clear()
        pair.a.mine()
        pair.time.n += 1
        if pair.state('alice')['stage'] == 'refunded':
            break
    assert pair.state('alice')['stage'] == 'refunded'
    sender, _, _, sid, body = late[0]
    refused = False
    try:
        pair.nodes['bob'][3].receive_reference(sender, sid, body)
    except SwapError as error:
        assert error.code == 'FUNDING_UNVERIFIED'
        refused = True
    stored = bool(pair.state('bob')['refs'].get('a'))
    assert refused != stored
    lock = int(pair.state('bob')['agreement']['short_leg']['lock_value'])
    pair.b.mine(max(0, lock - pair.b.height))
    maker_ticks(pair, 3)
    bob = pair.state('bob')
    assert bob['stage'] == 'cancelled'
    expected = 'short_lock_passed_unfunded' if refused else 'counterparty_refunded_unfunded'
    assert bob['last_action'] == expected
    assert held(pair, 'bob') == (0, 0)
    assert not pair.b.records


def restored(pair, n):
    pair.nodes[n][1].set_setting('restored_session:' + pair.sid, True)


def test_a_restored_initiator_is_not_closed_when_its_grant_lapses(pair):
    # After a restore the funding flags are gone, but the lock may already be
    # on chain. Cancelling would stop the refund from being tracked.
    short_initiator_mandate(pair, 60)

    def broken(*a, **k):
        raise SwapError('FEE_CAP', 'simulated funding failure')
    pair.nodes['alice'][3].drivers[A].prepare_funding = broken
    pair.start()
    restored(pair, 'alice')
    for _ in range(80):
        pair.step()
    alice = pair.state('alice')
    assert alice['stage'] == 'committed'
    assert alice.get('last_action') != 'funding_authorization_expired'
