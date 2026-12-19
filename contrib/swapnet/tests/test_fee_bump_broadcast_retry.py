"""Retry broadcasting a prepared fee replacement after a transient broadcast error.

Production Coordinator, Journal, SQLite Store, and fee_bump; deterministic in-memory
ledger and RBF-capable driver, no native daemon.
"""
import hashlib
import json
import pytest
from swapnet.authorization import Principal
from swapnet.errors import RPCTransportTimeout, SwapError
from swapnet.fee_bump import bump
from test_execution_v2 import A, B, Pair


def wrap_rbf(driver):
    """Add mempool RBF replacement and injectable broadcast failure onto a Driver."""
    state = {'fail_next': None, 'broadcast_calls': 0}
    orig_prepare_claim = driver.prepare_claim_template

    def prepare_claim_template(sid, t, ref, key, fee_atoms=None, *, replacing=False, allow_late_claim=False):
        return orig_prepare_claim(sid, t, ref, key, fee_atoms)

    def accept(tx, txid, raw):
        if txid in driver.ledger.transactions:
            return txid
        if tx['kind'] == 'fund':
            driver.ledger.records[txid] = {'terms': tx['terms'], 'state': 'locked', 'confirmations': 0, 'preimage': None}
        else:
            record = driver.ledger.records[tx['ref']['txid']]
            if tx['kind'] == 'refund':
                if driver.ledger.height < tx['terms']['lock_value']:
                    raise SwapError('REFUND_EARLY', 'Not mature')
                if record['state'] not in {'locked', 'refunded'} or (record['state'] == 'refunded' and record['confirmations'] > 0):
                    raise SwapError('ALREADY_SPENT', 'Contract has been spent')
                record['state'] = 'refunded'
            else:
                if record['state'] not in {'locked', 'claimed'} or (record['state'] == 'claimed' and record['confirmations'] > 0):
                    raise SwapError('ALREADY_SPENT', 'Contract has been spent')
                assert hashlib.sha256(bytes.fromhex(tx['secret'])).hexdigest() == tx['terms']['hashlock']
                record['state'] = 'claimed'
                record['preimage'] = tx['secret']
            record['confirmations'] = 0
        driver.ledger.transactions[txid] = raw
        return txid

    def broadcast(raw):
        state['broadcast_calls'] += 1
        tx = json.loads(bytes.fromhex(raw))
        txid = hashlib.sha256(bytes.fromhex(raw)).hexdigest()
        if state['fail_next'] is not None:
            mode, err = state['fail_next']
            state['fail_next'] = None
            if mode == 'before_accept':
                raise err
            if mode == 'after_accept':
                accept(tx, txid, raw)
                raise err
        return accept(tx, txid, raw)

    driver.prepare_claim_template = prepare_claim_template
    driver.broadcast = broadcast
    driver.rbf = state
    return driver


def attach_rbf(pair, node):
    c = pair.nodes[node][3]
    wrap_rbf(c.drivers[A])
    wrap_rbf(c.drivers[B])
    return c


def advance_to_unconfirmed_refund(pair):
    c = attach_rbf(pair, 'alice')
    pair.start()
    pair.deliver()
    c.tick()
    c.tick()
    pair.a.mine(3)
    pair.a.height = pair.state('alice')['agreement']['long_leg']['lock_value']
    c.tick()
    assert pair.state('alice')['stage'] == 'refund_broadcast'
    assert pair.a.records[pair.state('alice')['refs']['a']['txid']]['state'] == 'refunded'
    assert pair.a.records[pair.state('alice')['refs']['a']['txid']]['confirmations'] == 0
    return c


def advance_to_unconfirmed_claim(pair):
    attach_rbf(pair, 'alice')
    attach_rbf(pair, 'bob')
    pair.start()
    pair.deliver()
    for _ in range(12):
        pair.step(mine=False)
        s = pair.state('alice')
        if s.get('claim_op'):
            break
        if s.get('funding_broadcast') and pair.a.records and next(iter(pair.a.records.values()))['confirmations'] < 3:
            pair.a.mine(3)
        if pair.b.records and next(iter(pair.b.records.values()))['confirmations'] < 3:
            pair.b.mine(3)
    s = pair.state('alice')
    assert s['secret_exposed'] is True and s.get('claim_op')
    assert pair.b.records[s['refs']['b']['txid']]['state'] == 'claimed'
    assert pair.b.records[s['refs']['b']['txid']]['confirmations'] == 0
    return pair.nodes['alice'][3]


def test_refund_bump_broadcast_failure_retry_and_restart(tmp_path):
    pair = Pair(tmp_path)
    c = advance_to_unconfirmed_refund(pair)
    j = pair.nodes['alice'][1]
    orig_op = j.operation(pair.state('alice')['refund_op'])
    cap = pair.state('alice')['agreement']['long_leg']['max_refund_fee_atoms']
    assert cap == '100'

    c.drivers[A].rbf['fail_next'] = ('before_accept', RPCTransportTimeout())
    with pytest.raises(RPCTransportTimeout):
        bump(c, Principal('alice'), pair.sid, 'refund', cap)

    pending_id = pair.state('alice')['refund_op']
    pending_op = j.operation(pending_id)
    assert pending_id != orig_op['id']
    assert pending_op['state'] == 'prepared'
    assert pending_op['metadata']['fee_atoms'] == cap
    assert pending_op['metadata']['replacement_of'] == orig_op['txid']
    assert pending_op['txid'] not in pair.a.transactions

    # Coordinator tick does not broadcast while original refund sits unconfirmed in mempool.
    c.tick()
    assert j.operation(pending_id)['state'] == 'prepared'

    # Restart Alice and retry bumpswapfee at the same fee cap.
    pair.restart('alice')
    c = attach_rbf(pair, 'alice')
    j = pair.nodes['alice'][1]
    result = bump(c, Principal('alice'), pair.sid, 'refund', cap)
    assert result == {
        'swap_id': pair.sid,
        'kind': 'refund',
        'txid': pending_op['txid'],
        'replacement_of': orig_op['txid'],
        'fee_atoms': cap,
        'beneficiary_changed': False,
    }
    assert j.operation(pending_id)['state'] == 'broadcast'
    assert pending_op['txid'] in pair.a.transactions
    assert len([o for o in j.operations(pair.sid) if o['kind'] == 'refund']) == 2

    # Once broadcast, retrying the same fee is refused as before.
    with pytest.raises(SwapError, match='FEE_CAP'):
        bump(c, Principal('alice'), pair.sid, 'refund', cap)


def test_refund_bump_ambiguous_timeout_reconciles_without_rebroadcast(tmp_path):
    pair = Pair(tmp_path)
    c = advance_to_unconfirmed_refund(pair)
    j = pair.nodes['alice'][1]
    cap = pair.state('alice')['agreement']['long_leg']['max_refund_fee_atoms']

    c.drivers[A].rbf['fail_next'] = ('after_accept', RPCTransportTimeout())
    with pytest.raises(RPCTransportTimeout):
        bump(c, Principal('alice'), pair.sid, 'refund', cap)

    pending_id = pair.state('alice')['refund_op']
    pending_op = j.operation(pending_id)
    assert pending_op['state'] == 'prepared'
    assert pending_op['txid'] in pair.a.transactions

    calls_before = c.drivers[A].rbf['broadcast_calls']
    result = bump(c, Principal('alice'), pair.sid, 'refund', cap)
    assert result['txid'] == pending_op['txid']
    assert c.drivers[A].rbf['broadcast_calls'] == calls_before
    assert j.operation(pending_id)['state'] == 'broadcast'


def test_claim_bump_broadcast_failure_retry_and_restart(tmp_path):
    pair = Pair(tmp_path)
    c = advance_to_unconfirmed_claim(pair)
    j = pair.nodes['alice'][1]
    orig_op = j.operation(pair.state('alice')['claim_op'])
    cap = pair.state('alice')['agreement']['short_leg']['max_claim_fee_atoms']
    assert cap == '100'

    c.drivers[B].rbf['fail_next'] = ('before_accept', RPCTransportTimeout())
    with pytest.raises(RPCTransportTimeout):
        bump(c, Principal('alice'), pair.sid, 'claim', cap)

    pending_id = pair.state('alice')['claim_op']
    pending_op = j.operation(pending_id)
    assert pending_op['state'] == 'prepared'
    assert pending_op['metadata']['replacement_of'] == orig_op['txid']

    pair.restart('alice')
    c = attach_rbf(pair, 'alice')
    j = pair.nodes['alice'][1]
    result = bump(c, Principal('alice'), pair.sid, 'claim', cap)
    assert result['txid'] == pending_op['txid']
    assert result['replacement_of'] == orig_op['txid']
    assert result['fee_atoms'] == cap
    assert j.operation(pending_id)['state'] == 'broadcast'
    assert pending_op['txid'] in pair.b.transactions
    assert len([o for o in j.operations(pair.sid) if o['kind'] == 'claim']) == 2


def test_controls_initial_prepared_and_higher_fee_and_policy_gates(tmp_path):
    pair = Pair(tmp_path)
    c = attach_rbf(pair, 'alice')
    pair.start()
    pair.deliver()
    c.tick()
    c.tick()
    pair.a.mine(3)
    pair.a.height = pair.state('alice')['agreement']['long_leg']['lock_value']
    # Initial refund_op is still 'prepared' (never broadcast, no replacement_of):
    # same-fee bump must still be refused.
    j = pair.nodes['alice'][1]
    init_op = j.operation(pair.state('alice')['refund_op'])
    assert init_op['state'] == 'prepared' and 'replacement_of' not in init_op['metadata']
    with pytest.raises(SwapError, match='FEE_CAP'):
        bump(c, Principal('alice'), pair.sid, 'refund', init_op['metadata']['fee_atoms'])

    # Broadcast initial refund, then fail broadcast of a 50-atom replacement.
    c.tick()
    c.drivers[A].rbf['fail_next'] = ('before_accept', RPCTransportTimeout())
    with pytest.raises(RPCTransportTimeout):
        bump(c, Principal('alice'), pair.sid, 'refund', '50')

    # Policy gates still apply to retrying the pending 50-atom replacement.
    with pytest.raises(SwapError, match='FORBIDDEN'):
        bump(c, Principal('other'), pair.sid, 'refund', '50')
    saved_height = pair.a.height
    pair.a.height = 100
    with pytest.raises(SwapError, match='REFUND_EARLY'):
        bump(c, Principal('alice'), pair.sid, 'refund', '50')
    pair.a.height = saved_height

    # Increasing the fee above the pending 50-atom replacement still prepares and broadcasts 80.
    result = bump(c, Principal('alice'), pair.sid, 'refund', '80')
    assert result['fee_atoms'] == '80'
    assert j.operation(pair.state('alice')['refund_op'])['state'] == 'broadcast'


def test_refund_bump_refused_after_claiming_the_counterparty_leg(tmp_path):
    pair = Pair(tmp_path)
    advance_to_unconfirmed_claim(pair)
    for _ in range(8):
        pair.step(mine=False)
        if pair.state('bob').get('claim_op'):
            break
        if pair.a.records and next(iter(pair.a.records.values()))['confirmations'] < 3:
            pair.a.mine(3)
        if pair.b.records and next(iter(pair.b.records.values()))['confirmations'] < 3:
            pair.b.mine(3)
    assert pair.state('bob').get('claim_op')
    # Evict the taker's unconfirmed short claim so a refund could otherwise land.
    short = pair.state('bob')['refs']['b']['txid']
    pair.b.records[short]['state'] = 'locked'
    pair.b.records[short]['confirmations'] = 3
    pair.b.records[short]['preimage'] = None
    pair.b.height = pair.state('bob')['agreement']['short_leg']['lock_value']
    attach_rbf(pair, 'bob')
    bob = pair.nodes['bob'][3]
    with pytest.raises(SwapError, match='CLAIM_LIVE'):
        bump(bob, Principal('bob'), pair.sid, 'refund', '50')
    # The original refund stays; no replacement was prepared.
    assert len([o for o in pair.nodes['bob'][1].operations(pair.sid) if o['kind'] == 'refund']) == 1
