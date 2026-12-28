"""A funding that left the chain and the mempool is only sent again while it is still safe."""
import pytest
from swapnet.errors import SwapError
from swapnet.terms import Agreement
from test_execution_v2 import A, B, Pair


@pytest.fixture
def pair(tmp_path):
    p = Pair(tmp_path); yield p
    for n in p.nodes: p.close(n)


def lost_funding(p, who):
    """`who` has funded, then the transaction is gone from chain and mempool."""
    p.start(); ledger = p.a if who == 'alice' else p.b
    for _ in range(18):
        p.deliver()
        for n in ('alice', 'bob'):
            p.nodes[n][3].tick()
            if p.state(who).get('funding_broadcast'): break
        if p.state(who).get('funding_broadcast'): break
        p.a.mine(); p.b.mine(); p.time.n += 1
    s = p.state(who); assert s['funding_broadcast'] and not s['secret_exposed']
    txid = s['refs']['a' if who == 'alice' else 'b']['txid']
    del ledger.records[txid]; del ledger.transactions[txid]
    return ledger, txid


def long_leg(p): return next(iter(p.a.records.values()))


def test_responder_resends_while_the_swap_is_live(pair):
    ledger, txid = lost_funding(pair, 'bob')
    pair.nodes['bob'][3].tick(); assert txid in ledger.transactions


@pytest.mark.parametrize('case', ['refunded', 'claimed', 'expired', 'gone', 'unreadable'])
def test_responder_does_not_fund_a_dead_swap(pair, case, monkeypatch):
    ledger, txid = lost_funding(pair, 'bob')
    if case in ('refunded', 'claimed'): long_leg(pair)['state'] = case
    if case == 'expired': pair.b.height = 100000
    if case == 'gone': pair.a.records.clear()
    if case == 'unreadable':
        def down(*a): raise SwapError('RPC_UNAVAILABLE', 'down')
        monkeypatch.setattr(pair.nodes['bob'][3].drivers[A], 'observe', down)
    pair.a.mine(5)
    for _ in range(3): pair.nodes['bob'][3].tick(); pair.time.n += 61
    assert txid not in ledger.transactions


def test_initiator_resends_until_the_secret_is_out(pair):
    ledger, txid = lost_funding(pair, 'alice'); alice = pair.nodes['alice']
    def lose(): ledger.records.pop(txid); ledger.transactions.pop(txid)
    alice[3].tick(); assert txid in ledger.transactions
    # Past the deadlines nobody else knows the secret: it confirms and is refunded.
    lose(); pair.b.height = 100000
    alice[3].tick(); assert txid in ledger.transactions
    lose(); rev, s = alice[1].load(pair.sid); s['secret_exposed'] = True; alice[3]._save(pair.sid, s, rev)
    alice[3].tick(); assert txid not in ledger.transactions
    # With the short leg claimed the long leg is owed to the other side.
    rev, s = alice[1].load(pair.sid); s['observations']['b']['claimed'] = True
    assert alice[3]._may_resend_funding(s, Agreement.parse(s['agreement']))
