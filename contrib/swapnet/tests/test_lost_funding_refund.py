"""Funding released for sending, then lost in a crash, must not hold coins forever."""
import json
import pytest
from swapnet.authorization import Principal
from swapnet.errors import SwapError
from test_execution_v2 import A, B, Pair


@pytest.fixture
def pair(tmp_path):
    p = Pair(tmp_path); yield p
    for n in p.nodes: p.close(n)


def crash_before_send(p, n, ledger):
    """The grant is consumed, the process ends before the node accepts the bytes."""
    c = p.nodes[n][3]; asset = ledger.asset; driver = c.drivers[asset]; sent = []
    def dies(raw): sent.append(raw); raise SwapError('CRASH', 'Process ended')
    driver.broadcast = dies
    for _ in range(12):
        try: c.tick_one(p.sid)
        except SwapError: pass
        if sent: break
        if n == 'bob': p.a.mine()
    assert sent and not ledger.transactions
    s = p.state(n)
    assert s['stage'] == 'prepared' and s['funding_prepared'] and not s['funding_broadcast']
    assert p.nodes[n][2].permit_existing_funding(s['grant_id'])
    p.restart(n)


def lost(p):
    p.start(); p.deliver(); crash_before_send(p, 'alice', p.a); p.queue.clear()


def leg(p, name): return p.state('alice')['agreement'][name]


def tick(p, n='alice'):
    try: p.nodes[n][3].tick_one(p.sid)
    except SwapError as e: return e.code


def kinds(ledger): return [json.loads(bytes.fromhex(raw))['kind'] for raw in ledger.transactions.values()]


def settle(p, rounds=8):
    for _ in range(rounds): tick(p); p.a.mine(); p.time.n += 1


@pytest.mark.parametrize('grant', ['live', 'expired'])
def test_lost_funding_is_sent_and_refunded_after_its_lock(pair, grant):
    lost(pair); pair.a.height = leg(pair, 'long_leg')['lock_value']; pair.b.height = leg(pair, 'short_leg')['lock_value']
    if grant == 'expired': pair.time.n += 100001
    assert tick(pair) is None
    s = pair.state('alice'); assert s['stage'] == 'funded' and s['funding_broadcast'] and kinds(pair.a) == ['fund']
    settle(pair)
    s = pair.state('alice'); st = pair.nodes['alice'][0]
    assert s['stage'] == 'refunded' and not s['secret_exposed'] and kinds(pair.a) == ['fund', 'refund']
    assert [r[0] for r in st.db.execute('SELECT state FROM reservations')] == ['closed']
    assert st.verify_audit()


def test_refund_command_recovers_too(pair):
    lost(pair); pair.a.height = leg(pair, 'long_leg')['lock_value']; pair.b.height = leg(pair, 'short_leg')['lock_value']
    c = pair.nodes['alice'][3]
    for _ in range(8): c.resume(Principal('alice'), pair.sid); pair.a.mine(); pair.time.n += 1
    assert pair.state('alice')['stage'] == 'refunded'


def test_nothing_is_sent_before_the_own_lock(pair):
    lost(pair); pair.a.height = leg(pair, 'long_leg')['lock_value'] - 1; pair.b.height = leg(pair, 'short_leg')['lock_value']
    assert tick(pair) == 'UNSAFE_TIMEOUT'
    assert not pair.a.transactions and pair.state('alice')['stage'] == 'prepared'


def test_unconsumed_grant_sends_nothing(pair):
    pair.start(); pair.deliver(); pair.nodes['alice'][3].tick_one(pair.sid); pair.queue.clear()
    assert pair.state('alice')['stage'] == 'prepared'
    # The ledger double holds no wallet locks.
    pair.nodes['alice'][3].drivers[A].release_inputs = lambda rid: None
    pair.a.height = leg(pair, 'long_leg')['lock_value']; pair.b.height = leg(pair, 'short_leg')['lock_value']
    settle(pair)
    assert not pair.a.transactions


def test_exposed_secret_sends_nothing(pair):
    lost(pair); pair.a.height = leg(pair, 'long_leg')['lock_value']; pair.b.height = leg(pair, 'short_leg')['lock_value']
    _, j, _, _ = pair.nodes['alice']; rev, s = j.load(pair.sid); s['secret_exposed'] = True; j.save(pair.sid, s, rev)
    tick(pair)
    assert not pair.a.transactions


def test_funding_that_did_arrive_is_only_refunded(pair):
    lost(pair); s = pair.state('alice')
    raw = next(o['raw'] for o in pair.nodes['alice'][1].operations(pair.sid, private=True) if o['id'] == s['fund_op'])
    pair.nodes['alice'][3].drivers[A].broadcast(raw); pair.a.mine(2)
    pair.a.height = leg(pair, 'long_leg')['lock_value']; pair.b.height = leg(pair, 'short_leg')['lock_value']
    settle(pair)
    assert pair.state('alice')['stage'] == 'refunded' and kinds(pair.a) == ['fund', 'refund']


def test_responder_never_sends_late_funding(pair):
    pair.start(); pair.deliver(); pair.nodes['alice'][3].tick_one(pair.sid); pair.nodes['alice'][3].tick_one(pair.sid)
    pair.deliver(); pair.a.mine(3)
    crash_before_send(pair, 'bob', pair.b)
    # The long leg is gone too, so nothing would pay for a late short leg.
    pair.a.records.clear(); pair.a.transactions.clear()
    pair.a.height = leg(pair, 'long_leg')['lock_value']; pair.b.height = leg(pair, 'short_leg')['lock_value']
    for _ in range(6): tick(pair, 'bob'); pair.a.mine(); pair.b.mine(); pair.time.n += 1
    assert not pair.a.transactions and not pair.b.transactions and pair.state('bob')['stage'] == 'prepared'
