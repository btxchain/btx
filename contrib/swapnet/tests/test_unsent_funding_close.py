"""Signed funding that was never sent must not hold coins and budget forever."""
import json
import pytest
from swapnet.authorization import Principal
from swapnet.drivers import Report
from swapnet.errors import SwapError
from test_execution_v2 import A, B, Driver, Pair


class Wallet:
    """Wallet lock list of one actor, with lockunspent semantics of the node."""
    def __init__(self): self.locked = set()


class LockingDriver(Driver):
    def __init__(self, ledger, name, wallet, pair):
        super().__init__(ledger, name); self.wallet_locks = wallet; self.pair = pair
    def prepare_funding(self, sid, t, key, rid, maxfee):
        prepared = super().prepare_funding(sid, t, key, rid, maxfee)
        outpoint = prepared.txid + ':0'
        self.wallet_locks.locked.add(outpoint)
        self.pair.nodes[self.name][0].lock_coins(rid, self.asset, [outpoint])
        return prepared
    def release_inputs(self, rid):
        rows = self.pair.nodes[self.name][0].db.execute('SELECT outpoint FROM coinlocks WHERE reservation_id=?', (rid,))
        for (outpoint,) in rows.fetchall(): self.wallet_locks.locked.discard(outpoint)


# funding_scan recognises the in-memory double by its class name and module.
LockingDriver.__name__ = 'Driver'
LockingDriver.__module__ = 'test_execution_v2'


class LockPair(Pair):
    def __init__(self, path):
        self.wallets = {'alice': Wallet(), 'bob': Wallet()}; super().__init__(path)
    def open(self, n):
        super().open(n); c = self.nodes[n][3]
        for asset, ledger in ((A, self.a), (B, self.b)):
            c.drivers[asset] = LockingDriver(ledger, n, self.wallets[n], self)


@pytest.fixture
def pair(tmp_path):
    p = LockPair(tmp_path); yield p
    for n in p.nodes: p.close(n)


def prepared(p):
    p.start(); p.deliver(); p.nodes['alice'][3].tick_one(p.sid)
    s = p.state('alice'); assert s['stage'] == 'prepared' and not s['funding_broadcast'] and p.wallets['alice'].locked
    return s


def expire(p, how):
    s = p.state('alice'); st, _, auth, _ = p.nodes['alice']
    if how == 'expired': p.time.n += 100001
    else:
        mid = st.db.execute('SELECT mandate_id FROM reservations WHERE id=?', (s['reservation_id'],)).fetchone()[0]
        auth.revoke(Principal('alice', True), mid)


def tick(p, n='alice'):
    try: p.nodes[n][3].tick_one(p.sid)
    except SwapError as e: return e.code


def released(p, n='alice'):
    st, j, _, _ = p.nodes[n]; s = p.state(n)
    assert s['stage'] == 'cancelled' and not s['funding_prepared']
    assert not p.wallets[n].locked and not st.db.execute('SELECT 1 FROM coinlocks').fetchone()
    assert st.db.execute('SELECT held,used FROM mandates').fetchall() == [('0', '0')]
    assert {o['state'] for o in j.operations(p.sid)} <= {'abandoned'}
    assert st.verify_audit()


@pytest.mark.parametrize('how', ['expired', 'revoked'])
@pytest.mark.parametrize('restart', [False, True])
def test_unsent_funding_is_released_when_its_grant_ends(pair, how, restart):
    prepared(pair); expire(pair, how)
    if restart: pair.restart('alice')
    tick(pair); released(pair)
    pair.deliver(); assert pair.state('bob')['stage'] == 'cancelled'
    assert not pair.a.records and not pair.b.records
    # Neither a later tick, a restart nor a direct call may send it.
    op = next(o for o in pair.nodes['alice'][1].operations(pair.sid, private=True) if o['kind'] == 'fund')
    pair.restart('alice'); tick(pair)
    pair.nodes['alice'][3].resume(Principal('alice'), pair.sid)
    j, c = pair.nodes['alice'][1], pair.nodes['alice'][3]
    with pytest.raises(SwapError, match='never sent'): j.broadcast(op['id'], c.drivers[A])
    assert not pair.a.records
    released(pair)


def test_owner_can_cancel_after_revoking(pair):
    prepared(pair); c = pair.nodes['alice'][3]
    with pytest.raises(SwapError, match='FUNDS_LOCKED'): c.cancel(Principal('alice'), pair.sid)
    expire(pair, 'revoked')
    c.cancel(Principal('alice'), pair.sid); released(pair)
    c.cancel(Principal('alice'), pair.sid); released(pair)


@pytest.mark.parametrize('point', ['after_locks', 'after_fund', 'after_refund'])
def test_crash_inside_preparation(pair, monkeypatch, point):
    pair.start(); pair.deliver(); c = pair.nodes['alice'][3]; real = c._persist_prepared
    class Crash(Exception): pass
    def persist(sid, asset, kind, value):
        if point == 'after_locks': raise Crash
        result = real(sid, asset, kind, value)
        if point == 'after_' + kind: raise Crash
        return result
    monkeypatch.setattr(c, '_persist_prepared', persist)
    with pytest.raises(Crash): c.tick_one(pair.sid)
    assert pair.state('alice')['stage'] == 'committed' and pair.wallets['alice'].locked
    pair.restart('alice'); expire(pair, 'expired'); tick(pair); released(pair)


def test_unreachable_other_chain_does_not_keep_coins_locked(pair, monkeypatch):
    prepared(pair); c = pair.nodes['alice'][3]
    def down(*a, **k): raise SwapError('CHAIN_RPC', 'Litecoin unavailable')
    monkeypatch.setattr(c.drivers[B], 'observe', down); monkeypatch.setattr(c.drivers[B], 'clock', down)
    assert tick(pair) == 'CHAIN_RPC'
    expire(pair, 'expired'); tick(pair); released(pair)


def test_live_grant_still_funds(pair):
    prepared(pair); pair.restart('alice'); assert tick(pair) is None
    assert pair.state('alice')['stage'] == 'funded' and len(pair.a.records) == 1 and pair.wallets['alice'].locked


@pytest.mark.parametrize('how', ['expired', 'revoked'])
def test_consumed_grant_releases_nothing(pair, monkeypatch, how):
    prepared(pair); st, j, auth, c = pair.nodes['alice']; s = pair.state('alice')
    auth.mark_consumed(s['grant_id'])  # crash right after this: the bytes may be out
    expire(pair, how); locked = set(pair.wallets['alice'].locked)
    with pytest.raises(SwapError, match='FUNDS_LOCKED'): c.cancel(Principal('alice'), pair.sid)
    assert pair.wallets['alice'].locked == locked
    assert st.db.execute('SELECT 1 FROM coinlocks').fetchone()
    assert {o['state'] for o in j.operations(pair.sid)} == {'prepared'}
    s['stage'] = 'cancelled'
    with pytest.raises(SwapError, match='may still be sent'):
        j.close_unsent_funding(pair.sid, s, j.load(pair.sid)[0], pair.time())


def test_restored_session_and_visible_transaction_release_nothing(pair):
    prepared(pair); _, j, _, c = pair.nodes['alice']; expire(pair, 'revoked')
    j.set_setting('restored_session:' + pair.sid, True)
    with pytest.raises(SwapError, match='FUNDS_LOCKED'): c.cancel(Principal('alice'), pair.sid)
    j.set_setting('restored_session:' + pair.sid, False)
    fund = next(o for o in j.operations(pair.sid, private=True) if o['kind'] == 'fund')
    pair.a.transactions[fund['txid']] = fund['raw']
    with pytest.raises(SwapError, match='on the network'): c.cancel(Principal('alice'), pair.sid)
    assert pair.wallets['alice'].locked


def test_failed_write_keeps_the_record_and_retries(pair):
    prepared(pair); expire(pair, 'expired'); st = pair.nodes['alice'][0]
    st.db.execute("CREATE TEMP TRIGGER fail_close BEFORE UPDATE ON sn_negotiations WHEN NEW.stage='cancelled' "
                  "BEGIN SELECT RAISE(ABORT,'injected'); END")
    with pytest.raises(Exception, match='injected'): pair.nodes['alice'][3].tick_one(pair.sid)
    assert pair.state('alice')['stage'] == 'prepared' and st.db.execute('SELECT 1 FROM coinlocks').fetchone()
    pair.restart('alice'); tick(pair); released(pair)


def test_responder_budget_is_released_and_initiator_refunds(pair):
    pair.start(); pair.deliver(); a = pair.nodes['alice'][3]
    a.tick_one(pair.sid); a.tick_one(pair.sid); pair.deliver(); pair.a.mine(3)
    pair.nodes['bob'][3].tick_one(pair.sid); assert pair.state('bob')['stage'] == 'prepared'
    st, _, auth, _ = pair.nodes['bob']
    mid = st.db.execute('SELECT mandate_id FROM reservations WHERE id=?', (pair.state('bob')['reservation_id'],)).fetchone()[0]
    auth.revoke(Principal('bob', True), mid); tick(pair, 'bob'); released(pair, 'bob'); pair.deliver()
    pair.a.height = pair.state('alice')['agreement']['long_leg']['lock_value']; pair.b.height += 1
    for _ in range(4): tick(pair); pair.a.mine(); pair.time.n += 1
    assert pair.state('alice')['stage'] == 'refunded' and not pair.b.records


def test_wallet_unlock_is_limited_to_the_reservation(pair):
    from types import SimpleNamespace
    from swapnet.drivers import UTXODriver
    st = pair.nodes['alice'][0]; own, gone, other = ('11' * 32, 0), ('22' * 32, 1), ('33' * 32, 2)
    with st.transaction() as db:
        for rid, (txid, vout) in (('mine', own), ('mine', gone), ('theirs', other)):
            db.execute('INSERT INTO coinlocks VALUES(?,?,?)', (A, f'{txid}:{vout}', rid))
    coin = lambda o: {'txid': o[0], 'vout': o[1]}
    calls = []
    def wallet(method, *args):
        if method == 'listlockunspent': return [coin(own), coin(other)]
        calls.append((method, *args)); return True
    driver = SimpleNamespace(journal=pair.nodes['alice'][1], asset=SimpleNamespace(id=A), wallet=wallet)
    UTXODriver.release_inputs(driver, 'mine')
    # An input the wallet no longer holds is skipped, one of another swap stays locked.
    assert calls == [('lockunspent', True, [coin(own)])]


def responder_prepared(p):
    p.start(); p.deliver(); a = p.nodes['alice'][3]
    a.tick_one(p.sid); a.tick_one(p.sid); p.deliver(); p.a.mine(3)
    p.nodes['bob'][3].tick_one(p.sid); assert p.state('bob')['stage'] == 'prepared'


@pytest.mark.parametrize('how', ['tick', 'cancel'])
@pytest.mark.parametrize('who', ['alice', 'bob'])
def test_expired_own_lock_ends_it_under_a_long_mandate(pair, who, how):
    if who == 'alice': prepared(pair); ledger, leg = pair.a, 'long_leg'
    else: responder_prepared(pair); ledger, leg = pair.b, 'short_leg'
    end = pair.state(who)['agreement'][leg]['lock_value']; st, _, auth, _ = pair.nodes[who]
    ledger.height = end - 1
    with pytest.raises(SwapError, match='FUNDS_LOCKED'): pair.nodes[who][3].cancel(Principal(who), pair.sid)
    ledger.height = end; assert not auth.funding_closed(pair.state(who)['grant_id'])
    if how == 'tick': tick(pair, who)
    else: pair.nodes[who][3].cancel(Principal(who), pair.sid)
    released(pair, who)
    # The mandate keeps serving other swaps, but this grant is gone for good.
    assert st.db.execute('SELECT revoked FROM mandates').fetchall() == [(0,)]
    ledger.height = 100; before = set(ledger.records)
    for _ in range(3): tick(pair, who)
    assert set(ledger.records) == before and auth.funding_closed(pair.state(who)['grant_id'])


def test_expired_lock_does_not_release_a_consumed_grant(pair):
    prepared(pair); _, j, auth, c = pair.nodes['alice']; s = pair.state('alice'); auth.mark_consumed(s['grant_id'])
    pair.a.height = s['agreement']['long_leg']['lock_value']
    with pytest.raises(SwapError, match='FUNDS_LOCKED'): c.cancel(Principal('alice'), pair.sid)
    s['stage'] = 'cancelled'
    with pytest.raises(SwapError, match='may still be sent'):
        j.close_unsent_funding(pair.sid, s, j.load(pair.sid)[0], pair.time(), lock_expired=True)
    assert pair.wallets['alice'].locked


def test_expired_lock_leaves_an_unfinished_preparation_held(pair, monkeypatch):
    """Without the session flag the stored record alone decides, as before."""
    pair.start(); pair.deliver(); _, j, _, c = pair.nodes['alice']; real = j.prepare
    def stop(sid, asset, kind, *a, **k):
        if kind == 'refund': raise RuntimeError('killed')
        return real(sid, asset, kind, *a, **k)
    monkeypatch.setattr(j, 'prepare', stop)
    with pytest.raises(RuntimeError): c.tick_one(pair.sid)
    s = pair.state('alice'); assert not s['funding_prepared'] and [o['kind'] for o in j.operations(pair.sid)] == ['fund']
    pair.a.height = s['agreement']['long_leg']['lock_value']; tick(pair)
    assert pair.state('alice')['stage'] == s['stage'] and pair.wallets['alice'].locked
    expire(pair, 'revoked'); tick(pair); released(pair)
