"""A transaction found only in the own mempool after a restart is announced again."""
from types import SimpleNamespace
import pytest
from swapnet.drivers import UTXODriver
from swapnet.errors import SwapError
from swapnet import embedded
from test_execution_v2 import A, B, Pair


def driver(entry, result='ab' * 32):
    calls = []
    def rpc(method, *args):
        calls.append((method, *args))
        if method == 'getmempoolentry':
            if entry is None: raise SwapError('CHAIN_RPC', 'Transaction not in mempool')
            if isinstance(entry, SwapError): raise entry
            return entry
        return result
    d = SimpleNamespace(rpc=rpc); d.broadcast = lambda raw: UTXODriver.broadcast(d, raw)
    return d, calls


def test_mempool_transaction_is_handed_to_the_node_again():
    d, calls = driver({'vsize': 1, 'unbroadcast': False})
    assert UTXODriver.reannounce(d, 'ab' * 32, 'c0de') is True
    assert calls[-1] == ('sendrawtransaction', 'c0de')


def test_transaction_outside_the_mempool_is_not_sent():
    d, calls = driver(None)
    assert UTXODriver.reannounce(d, 'ab' * 32, 'c0de') is False
    assert [c[0] for c in calls] == ['getmempoolentry']


def test_unreachable_node_and_wrong_txid_are_errors():
    d, _ = driver(SwapError('RPC_UNAVAILABLE', 'down'))
    with pytest.raises(SwapError, match='down'): UTXODriver.reannounce(d, 'ab' * 32, 'c0de')
    d, _ = driver({'vsize': 1}, result='cd' * 32)
    with pytest.raises(SwapError, match='different transaction'): UTXODriver.reannounce(d, 'ab' * 32, 'c0de')


class RelayPair(Pair):
    """Records what each node is asked to announce; `answer` stands for its mempool."""
    def __init__(self, path): self.sent = []; self.answer = lambda txid: True; super().__init__(path)
    def open(self, n):
        super().open(n)
        for asset, d in self.nodes[n][3].drivers.items():
            def reannounce(txid, raw, n=n, asset=asset):
                r = self.answer(txid)
                if r: self.sent.append((n, asset, txid))
                return r
            d.reannounce = reannounce
    def claim(self, n): return next(o['txid'] for o in self.nodes[n][1].operations(self.sid) if o['kind'] == 'claim')
    def drain(self, n):
        for _ in range(3): self.nodes[n][3].reannounce()


@pytest.fixture
def pair(tmp_path):
    p = RelayPair(tmp_path); yield p
    for n in p.nodes: p.close(n)


def until_claim(p, n):
    p.start()
    for _ in range(18):
        p.step()
        if p.state(n).get('claim_broadcast'): return p.claim(n)
    raise AssertionError('no claim')


def test_claim_is_announced_after_restart_and_then_once_a_minute(pair):
    want = ('bob', A, until_claim(pair, 'bob')); pair.restart('bob')
    pair.drain('bob'); assert pair.sent.count(want) == 1
    pair.time.n += 59; pair.drain('bob'); assert pair.sent.count(want) == 1
    pair.time.n += 1; pair.drain('bob'); assert pair.sent.count(want) == 2


def test_clock_step_back_does_not_stop_it(pair):
    want = ('bob', A, until_claim(pair, 'bob')); pair.drain('bob'); n = pair.sent.count(want)
    pair.time.n -= 5000; pair.drain('bob')
    assert pair.sent.count(want) == n + 1


def test_errors_are_retried_and_do_not_mark_the_swap(pair):
    want = ('bob', A, until_claim(pair, 'bob'))
    def broken(txid): raise SwapError('CHAIN_RPC', 'busy')
    pair.answer = broken; pair.drain('bob')
    assert not pair.sent and not pair.state('bob')['last_error']
    pair.answer = lambda txid: True; pair.time.n += 60; pair.drain('bob')
    assert want in pair.sent


def test_finished_swaps_stay_quiet(pair):
    pair.start()
    for _ in range(20): pair.step()
    assert pair.state('alice')['stage'] == pair.state('bob')['stage'] == 'complete'
    pair.drain('alice'); pair.drain('bob')
    assert not pair.sent


def test_unseen_secret_is_not_announced_past_the_short_lock(pair):
    want = ('alice', B, until_claim(pair, 'alice'))
    pair.drain('alice'); assert want in pair.sent  # in time
    pair.sent.clear(); pair.b.height = 100000; pair.time.n += 60; pair.drain('alice')
    assert want not in pair.sent
    rev, s = pair.nodes['alice'][1].load(pair.sid); s['observations']['a']['spend_pending'] = True
    pair.nodes['alice'][3]._save(pair.sid, s, rev); pair.time.n += 60; pair.drain('alice')
    assert want in pair.sent  # the other side has used the secret


def funded(p, n):
    p.start()
    for _ in range(18):
        p.step(mine=False)
        if p.state(n).get('funding_broadcast'): return p.state(n)['refs']['a' if n == 'alice' else 'b']['txid']
        p.a.mine(); p.b.mine()
    raise AssertionError('not funded')


def test_short_funding_is_announced_only_while_the_long_leg_stands(pair):
    want = ('bob', B, funded(pair, 'bob')); pair.drain('bob'); assert want in pair.sent
    pair.sent.clear(); pair.time.n += 60; next(iter(pair.a.records.values()))['state'] = 'refunded'
    pair.drain('bob'); assert want not in pair.sent


def test_long_funding_is_not_announced_late_once_the_secret_is_out(pair):
    want = ('alice', A, funded(pair, 'alice')); pair.b.height = 100000
    pair.drain('alice'); assert want in pair.sent  # it confirms and is refunded
    rev, s = pair.nodes['alice'][1].load(pair.sid); s['secret_exposed'] = True
    pair.nodes['alice'][3]._save(pair.sid, s, rev)
    pair.sent.clear(); pair.time.n += 60; pair.drain('alice'); assert want not in pair.sent


def test_host_announces_before_its_step(tmp_path):
    order = []; h = SimpleNamespace(_relock_pending=set(), _reattach_due=lambda: False, app=SimpleNamespace(
        coordinator=SimpleNamespace(reannounce=lambda: order.append('announce')), tick=lambda: order.append('tick')))
    embedded.Host.tick(h); assert order == ['announce', 'tick']
