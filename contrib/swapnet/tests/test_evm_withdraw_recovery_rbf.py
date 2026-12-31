"""EVM withdrawal sibling recovery and retry-aware RBF gas caps.

Run with pytest; no daemon required.
"""
from dataclasses import asdict
from types import SimpleNamespace

import pytest

from swapnet.drivers import Prepared
from swapnet.errors import SwapError
from swapnet.evm import address_bytes, calldata
from swapnet.evm_driver import EVMDriver, ZERO
from swapnet.fee_bump import bump
from swapnet.terms import Agreement, LegTerms

CONTRACT = '0x' + '99' * 20
BENEFICIARY = '0x' + '11' * 20
REFUND_KEY = '0x' + '22' * 20
ETH_ASSET = 'evm:' + '11' * 32 + ':1:native'
BTX_ASSET = 'btx:' + '00' * 32 + ':0:native'
REF = {'txid': 'dd' * 32, 'lock_id': 'ee' * 32}


def _agreement():
    return Agreement(
        network='aa' * 32,
        quote_id='bb' * 32,
        initiator='init',
        responder='resp',
        nonce='cc' * 32,
        long_leg=LegTerms(
            asset=BTX_ASSET, amount_atoms='100000', hashlock='11' * 32,
            claim_key='33' * 32, refund_key='44' * 32,
            payout='btx1qclaim', refund_payout='btx1qrefund',
            lock_domain='height', lock_value=500, lock_commitment='22' * 32,
            max_claim_fee_atoms='10000', max_refund_fee_atoms='10000',
        ),
        short_leg=LegTerms(
            asset=ETH_ASSET, amount_atoms='1000000000000000000', hashlock='11' * 32,
            claim_key=BENEFICIARY, refund_key=REFUND_KEY,
            payout=BENEFICIARY, refund_payout=REFUND_KEY,
            lock_domain='timestamp', lock_value=1_800_000_000, lock_commitment='55' * 32,
            max_claim_fee_atoms='10000000000000000', max_refund_fee_atoms='10000000000000000',
        ),
    )


@pytest.mark.parametrize('finalized_num,receipt_num,expected', [
    ('0x20', '0x18', True),
    ('0x10', '0x18', False),
])
def test_ensure_withdrawal_recognizes_succeeded_earlier_sibling_without_rebroadcasting_latest(
    finalized_num, receipt_num, expected
):
    agr = _agreement()
    tx1 = '0x' + '01' * 32
    tx2 = '0x' + '02' * 32
    ops = [
        {'id': 'op-1', 'asset': ETH_ASSET, 'kind': 'withdraw', 'txid': tx1, 'raw': '0x02aa', 'state': 'broadcast', 'metadata': {'nonce': 7}},
        {'id': 'op-2', 'asset': ETH_ASSET, 'kind': 'withdraw', 'txid': tx2, 'raw': '0x02bb', 'state': 'broadcast', 'metadata': {'nonce': 7, 'replacement_of': tx1}},
    ]
    broadcasts = []
    driver = EVMDriver.__new__(EVMDriver)
    driver.asset = SimpleNamespace(id=ETH_ASSET)
    driver.contract = CONTRACT
    driver._account = lambda: ('h', 'k', BENEFICIARY)
    driver.has_transaction = lambda txid: False
    driver.journal = SimpleNamespace(
        operations=lambda sid, private=False: list(ops),
        broadcast=lambda oid, drv: broadcasts.append(oid),
    )

    def rpc(method, *args):
        if method == 'eth_getBlockByNumber':
            tag = args[0]
            if tag == 'finalized':
                return {'number': finalized_num, 'hash': '0x' + 'f1' * 32}
            if tag == receipt_num:
                return {'number': receipt_num, 'hash': '0x' + 'ab' * 32}
            raise AssertionError(f'unexpected block {tag}')
        if method == 'eth_call':
            return hex(10**18)
        if method == 'eth_getTransactionReceipt':
            if args[0] == tx1:
                return {'transactionHash': tx1, 'status': '0x1', 'blockNumber': receipt_num, 'blockHash': '0x' + 'ab' * 32}
            return None
        raise AssertionError(method)

    driver.rpc = rpc
    assert driver.ensure_withdrawal('sid1', agr.short_leg, {'public': BENEFICIARY, 'handle': 'h'}, refund=False) is expected
    assert broadcasts == []


def test_bump_withdraw_deducts_prior_reverted_gas_and_propagates_retry_metadata():
    agr = _agreement()
    orig_tx = '0x' + '10' * 32
    retry_tx = '0x' + '20' * 32
    # max_claim_fee_atoms = 10^16 -> half cap = 5 * 10^15.
    # Reverted original burned 2 * 10^15 -> remaining cap = 3 * 10^15.
    burned = 2_000_000_000_000_000
    ops = [
        {
            'id': 'op-orig', 'asset': ETH_ASSET, 'kind': 'withdraw', 'txid': orig_tx, 'raw': '0x0201',
            'state': 'broadcast', 'metadata': {'sender': BENEFICIARY, 'to': CONTRACT, 'value': '0', 'nonce': 7, 'fee_atoms': '2500000000000000'},
        },
        {
            'id': 'op-retry-1', 'asset': ETH_ASSET, 'kind': 'withdraw', 'txid': retry_tx, 'raw': '0x0202',
            'state': 'broadcast',
            'metadata': {
                'sender': BENEFICIARY, 'to': CONTRACT, 'value': '0', 'nonce': 8,
                'gas': 100000, 'max_fee_per_gas': '10000000000', 'priority_fee_per_gas': '1000000000',
                'data': calldata('withdrawAmount(address,address,uint256)', address_bytes(ZERO),
                                 address_bytes(BENEFICIARY), int(agr.short_leg.amount_atoms)).hex(),
                'fee_atoms': '1000000000000000',
                'retry_of': orig_tx,
                'retry_reference': REF,
            },
        },
    ]
    state = {
        'agreement': asdict(agr), 'role': 'initiator', 'stage': 'withdrawing', 'last_action': 'complete',
        'refs': {'a': {'txid': 'cc' * 32, 'vout': 0}, 'b': REF},
        'keys': {'claim': {'public': BENEFICIARY}, 'refund': {'public': 'btx1qrefund'}},
        'updated_at': 100,
    }
    broadcasts = []

    class Journal:
        def operations(self, sid, private=False):
            return list(ops)

        def prepare(self, sid, asset, kind, txid, raw, metadata):
            oid = f'op-retry-{len(ops)}'
            ops.append({'id': oid, 'asset': asset, 'kind': kind, 'txid': txid, 'raw': raw, 'state': 'prepared', 'metadata': metadata})
            return oid

        def save(self, sid, s, rev):
            pass

        def checkpoint(self):
            pass

        def broadcast(self, oid, driver):
            broadcasts.append(oid)
            for o in ops:
                if o['id'] == oid:
                    o['state'] = 'broadcast'

    driver = EVMDriver.__new__(EVMDriver)
    driver.family = 'evm'
    driver.asset = SimpleNamespace(id=ETH_ASSET)
    driver.contract = CONTRACT
    driver.rpc = lambda method, *args: {'number': '0x20', 'hash': '0x' + 'f1' * 32} if method == 'eth_getBlockByNumber' else None
    driver._retry_fee = lambda op, txid, fin, sender, data, cap: burned
    counter = {'n': 0}

    def replace(old, new_cap):
        counter['n'] += 1
        m = old['metadata']
        return Prepared('0x' + f'{0x30 + counter["n"]:02x}' * 32, '0x02ff', m.get('reference', {}), str(new_cap),
                        {**m, 'max_fee_per_gas': '20000000000', 'priority_fee_per_gas': '2000000000'})

    driver.replace = replace
    coord = SimpleNamespace(
        journal=Journal(), now=lambda: 200, _owned=lambda ctx, sid: (1, state),
        _require_effect=lambda sid, s: None, _own=lambda s, a: ('a', a.long_leg, 'b', a.short_leg),
        _driver=lambda asset: driver,
    )

    # Exceeds half_cap - burned (3 * 10^15) even though it is below raw half_cap (5 * 10^15).
    with pytest.raises(SwapError) as cm:
        bump(coord, {}, 'sid1', 'withdraw', '3000000000000001')
    assert cm.value.code == 'FEE_CAP'

    # Fits within remaining budget; retry metadata must propagate.
    res = bump(coord, {}, 'sid1', 'withdraw', '2000000000000000')
    assert res['kind'] == 'withdraw'
    assert ops[-1]['metadata']['retry_of'] == orig_tx
    assert ops[-1]['metadata']['retry_reference'] == REF
    assert broadcasts == ['op-retry-2']

    # Second chained bump on the replacement retry must remain capped by remaining budget.
    with pytest.raises(SwapError) as cm2:
        bump(coord, {}, 'sid1', 'withdraw', '3000000000000001')
    assert cm2.value.code == 'FEE_CAP'


def _retry_rbf_driver(*, pending_nonce, latest_nonce, finalized_nonce, sibling_in_mempool,
                      retry_fee_atoms='2000000000000000', burned=2_000_000_000_000_000):
    agr = _agreement()
    orig_tx = '0x' + '10' * 32
    retry_1_tx = '0x' + '20' * 32
    retry_2_tx = '0x' + '30' * 32
    ops = [
        {
            'id': 'op-orig', 'asset': ETH_ASSET, 'kind': 'withdraw', 'txid': orig_tx, 'raw': '0x0201',
            'state': 'broadcast', 'metadata': {'nonce': 7, 'fee_atoms': '2500000000000000'},
        },
        {
            'id': 'op-retry-1', 'asset': ETH_ASSET, 'kind': 'withdraw', 'txid': retry_1_tx, 'raw': '0x0202',
            'state': 'broadcast',
            'metadata': {
                'nonce': 8, 'fee_atoms': '1000000000000000',
                'retry_of': orig_tx, 'retry_reference': REF,
            },
        },
        {
            'id': 'op-retry-2', 'asset': ETH_ASSET, 'kind': 'withdraw', 'txid': retry_2_tx, 'raw': '0x0203',
            'state': 'prepared',
            'metadata': {
                'nonce': 8, 'fee_atoms': retry_fee_atoms,
                'retry_of': orig_tx, 'retry_reference': REF,
                'replacement_of': retry_1_tx,
            },
        },
    ]
    broadcasts = []
    driver = EVMDriver.__new__(EVMDriver)
    driver.asset = SimpleNamespace(id=ETH_ASSET)
    driver.contract = CONTRACT
    driver.adapter = SimpleNamespace(check_chain=lambda force=False: None)
    driver._account = lambda: ('h', 'k', BENEFICIARY)
    driver._retry_fee = lambda op, txid, fin, sender, data, cap: burned
    driver._verify_retry_credit = lambda sid, t, ref, beneficiary, fin, lat, refund: None
    driver.has_transaction = lambda txid: sibling_in_mempool and txid == retry_1_tx
    driver.journal = SimpleNamespace(
        operations=lambda sid, private=False: list(ops),
        broadcast=lambda oid, drv: broadcasts.append(oid),
    )

    def rpc(method, *args):
        if method == 'eth_getBlockByNumber':
            tag = args[0]
            if tag == 'finalized':
                return {'number': '0x20', 'hash': '0x' + 'f1' * 32}
            if tag == 'latest':
                return {'number': '0x24', 'hash': '0x' + 'f2' * 32}
            raise AssertionError(f'unexpected block {tag}')
        if method == 'eth_call':
            return hex(10**18)
        if method == 'eth_getTransactionReceipt':
            return None
        if method == 'eth_getTransactionCount':
            tag = args[1]
            if tag == 'pending':
                return hex(pending_nonce)
            if tag == '0x20':
                return hex(finalized_nonce)
            if tag == '0x24':
                return hex(latest_nonce)
            raise AssertionError(f'unexpected nonce tag {tag}')
        raise AssertionError(method)

    driver.rpc = rpc
    return agr, driver, broadcasts


def test_ensure_withdrawal_replays_prepared_retry_rbf_while_earlier_sibling_in_mempool():
    agr, driver, broadcasts = _retry_rbf_driver(
        pending_nonce=9, latest_nonce=8, finalized_nonce=8, sibling_in_mempool=True,
    )
    assert driver.ensure_withdrawal('sid1', agr.short_leg, {'public': BENEFICIARY, 'handle': 'h'}, refund=False) is False
    assert broadcasts == ['op-retry-2']


@pytest.mark.parametrize('kwargs,expected_code', [
    ({'pending_nonce': 9, 'latest_nonce': 8, 'finalized_nonce': 8, 'sibling_in_mempool': False}, 'NONCE_HELD'),
    ({'pending_nonce': 10, 'latest_nonce': 8, 'finalized_nonce': 8, 'sibling_in_mempool': True}, 'NONCE_HELD'),
    ({'pending_nonce': 9, 'latest_nonce': 9, 'finalized_nonce': 8, 'sibling_in_mempool': True}, 'NONCE_HELD'),
    ({'pending_nonce': 9, 'latest_nonce': 8, 'finalized_nonce': 8, 'sibling_in_mempool': True,
      'retry_fee_atoms': '3000000000000001'}, 'WITHDRAW_SCOPE'),
])
def test_ensure_withdrawal_retry_rbf_enforces_nonce_and_budget_fences(kwargs, expected_code):
    agr, driver, broadcasts = _retry_rbf_driver(**kwargs)
    with pytest.raises(SwapError) as cm:
        driver.ensure_withdrawal('sid1', agr.short_leg, {'public': BENEFICIARY, 'handle': 'h'}, refund=False)
    assert cm.value.code == expected_code
    assert broadcasts == []

