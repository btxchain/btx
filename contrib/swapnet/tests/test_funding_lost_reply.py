"""A funding that reached the network must count as sent after its reply was lost.

The chain client can accept the funding and still time out, or the process can
stop before the result is saved. The funding is then visible on the local chain.
"""
import json

import pytest

from swapnet.errors import RPCTransportTimeout
from test_execution_v2 import A, B, Pair


def lose_funding_reply(p, name, asset):
    driver = p.nodes[name][3].drivers[asset]
    send = driver.broadcast

    def broadcast(raw):
        txid = send(raw)
        if json.loads(bytes.fromhex(raw))['kind'] == 'fund':
            driver.broadcast = send
            raise RPCTransportTimeout()
        return txid
    driver.broadcast = broadcast


def tick(p, name):
    """Run past the retry delay that follows a failed step."""
    p.time.n += 60
    p.nodes[name][3].tick()


@pytest.fixture
def pair(tmp_path):
    p = Pair(tmp_path)
    try:
        p.start()
        p.deliver()
        yield p
    finally:
        for name in p.nodes:
            p.close(name)


def fund(p, lost):
    """Alice funds the long leg, and Bob the short leg when his reply is lost."""
    if lost == 'alice':
        lose_funding_reply(p, 'alice', A)
    tick(p, 'alice')
    tick(p, 'alice')
    assert len(p.a.records) == 1
    p.a.mine(2)
    if lost == 'bob':
        p.deliver()
        lose_funding_reply(p, 'bob', B)
        tick(p, 'bob')
        tick(p, 'bob')
        assert len(p.b.records) == 1
        p.b.mine(2)


def unavailable(*args):
    raise RPCTransportTimeout()


def answer_local_rpc(p, name, asset, leg):
    """The local refund reads the funded output from its own client."""
    ledger = {A: p.a, B: p.b}[asset]
    script = p.state(name)['agreement'][leg]['lock_commitment']

    def rpc(method, *args):
        if method == 'gettxout':
            if ledger.records[args[0]]['state'] != 'locked':
                return None
            return {'bestblock': 'tip', 'scriptPubKey': {'hex': script}}
        if method == 'getbestblockhash':
            return 'tip'
        raise AssertionError(method)
    p.nodes[name][3].drivers[asset].rpc = rpc


@pytest.mark.parametrize('seen_before', [False, True])
@pytest.mark.parametrize('name, own, other, leg', [
    ('alice', A, B, 'long_leg'), ('bob', B, A, 'short_leg')])
def test_funding_is_refunded_while_the_other_client_is_down(pair, name, own, other, leg, seen_before):
    p = pair
    fund(p, name)
    if seen_before:
        # A step with both clients up sees the funding on the local chain first.
        tick(p, name)
    p.restart(name)
    ledger = {A: p.a, B: p.b}[own]
    ledger.height = p.state(name)['agreement'][leg]['lock_value']
    answer_local_rpc(p, name, own, leg)
    driver = p.nodes[name][3].drivers[other]
    driver.clock = driver.observe = unavailable
    tick(p, name)
    assert p.state(name)['stage'] == 'refund_broadcast'
    assert [r['state'] for r in ledger.records.values()] == ['refunded']


@pytest.mark.parametrize('name, peer, leg', [('alice', 'bob', 'a'), ('bob', 'alice', 'b')])
def test_funding_receipt_is_repeated(pair, name, peer, leg):
    p = pair
    fund(p, name)
    p.queue.clear()  # The peer was not reachable for the first receipt.
    tick(p, name)
    p.deliver()
    assert p.state(peer)['refs'].get(leg) == p.state(name)['refs'][leg]
