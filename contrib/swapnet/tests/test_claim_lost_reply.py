"""A claim that reached the network must be sent again after its reply was lost.

The chain client can accept the initiator's claim and still time out. The
responder then learns the secret from the mempool and claims the long leg. If
the short claim is evicted before it confirms, the initiator has to send it
again: the secret is public and the responder can refund the short leg.
"""
import json

import pytest

from swapnet.errors import RPCTransportTimeout
from swapnet.terms import Agreement
from test_execution_v2 import B, Pair


def lose_claim_reply(p):
    """Alice's short-leg claim is accepted, but her client times out."""
    driver = p.nodes['alice'][3].drivers[B]
    send = driver.broadcast

    def broadcast(raw):
        txid = send(raw)
        if json.loads(bytes.fromhex(raw))['kind'] == 'claim':
            driver.broadcast = send
            raise RPCTransportTimeout()
        return txid
    driver.broadcast = broadcast


def evict_claim(p):
    """The unconfirmed claim leaves the mempool; the funding stays confirmed."""
    record, = p.b.records.values()
    assert record['state'] == 'claimed'
    record.update(state='locked', confirmations=5, preimage=None)
    claim = next(t for t, raw in p.b.transactions.items() if json.loads(bytes.fromhex(raw))['kind'] == 'claim')
    del p.b.transactions[claim]
    return claim


def claim_state(p):
    s = p.state('alice')
    return p.nodes['alice'][1].operation(s['claim_op'])['state']


@pytest.mark.parametrize('short_lock_passed', [False, True])
@pytest.mark.parametrize('seen_in_mempool', [False, True])
def test_evicted_claim_is_sent_again(tmp_path, seen_in_mempool, short_lock_passed):
    p = Pair(tmp_path)
    try:
        p.start()
        lose_claim_reply(p)
        for _ in range(20):
            p.step(mine=False)
            if any(r['state'] == 'claimed' for r in p.b.records.values()):
                break
            p.a.mine()
            p.b.mine()
        assert claim_state(p) == 'prepared' and not p.state('alice').get('claim_broadcast')
        # Bob reads the secret from the mempool and claims the long leg.
        bob = p.nodes['bob'][3]
        for _ in range(3):
            bob.tick()
        assert [r['state'] for r in p.a.records.values()] == ['claimed']
        if seen_in_mempool:
            p.time.n += 5
            p.nodes['alice'][3].tick()
        claim = evict_claim(p)
        p.a.mine(2)
        if short_lock_passed:
            p.b.height = p.state('alice')['agreement']['short_leg']['lock_value']
        p.restart('alice')
        for _ in range(2):
            p.time.n += 5
            p.nodes['alice'][3].tick()
        assert claim in p.b.transactions
        assert claim_state(p) == 'broadcast'
        p.b.mine(2)
        p.time.n += 5
        p.nodes['alice'][3].tick()
        assert p.state('alice')['stage'] == 'complete'
    finally:
        for name in p.nodes:
            p.close(name)


@pytest.mark.parametrize('reply_lost', [False, True])
def test_unsent_replacement_is_sent_after_the_short_lock(tmp_path, reply_lost):
    """The first claim was sent, its replacement was only prepared, then both were lost."""
    p = Pair(tmp_path)
    try:
        p.start()
        if reply_lost:
            lose_claim_reply(p)
        for _ in range(20):
            p.step(mine=False)
            if any(r['state'] == 'claimed' for r in p.b.records.values()):
                break
            p.a.mine()
            p.b.mine()
        if reply_lost:
            assert claim_state(p) == 'prepared'
            p.time.n += 5
            p.nodes['alice'][3].tick()
        assert claim_state(p) == 'broadcast'
        journal, c = p.nodes['alice'][1], p.nodes['alice'][3]
        rev, s = journal.load(p.sid)
        old = journal.operation(s['claim_op'])
        body = json.loads(bytes.fromhex(old['raw']))
        new = c.drivers[B]._tx('claim', c._own(s, Agreement.parse(s['agreement']))[3], body['ref'], body['secret'], '20')
        s['claim_op'] = journal.prepare(p.sid, B, 'claim', new.txid, new.raw,
                                        {'reference': body['ref'], 'fee_atoms': '20', 'replacement_of': old['txid']})
        journal.save(p.sid, s, rev)
        p.time.n += 5
        if reply_lost:
            # Neither spend is visible when the next observation runs.
            p.a.rollback_spend()
        else:
            c.tick()
        assert claim_state(p) == 'prepared'
        evict_claim(p)
        p.b.height = s['agreement']['short_leg']['lock_value']
        p.time.n += 5
        c.tick()
        assert new.txid in p.b.transactions and claim_state(p) == 'broadcast'
    finally:
        for name in p.nodes:
            p.close(name)
