"""The withdrawal-retry history check must page eth_getLogs like the claim scan.

_verify_retry_credit refuses a retry when the beneficiary already has a
Withdrawn log since the original funding block, and allows up to 20,000 blocks
of history. Before this fix it asked for the whole range in one eth_getLogs
call, while evm_driver.py itself notes that common nodes cap one call at about
1k to 5k blocks. On such a node every retry older than the cap failed. No daemon.
"""
import hashlib
from types import SimpleNamespace

import pytest

from swapnet.errors import SwapError
from swapnet.evm import abi_word, address_bytes, calldata, keccak256
from swapnet.evm_driver import CLAIM_LOG_RANGE, EVMDriver, ZERO

NOW = 1_800_000_000
CONTRACT = '0x' + '11' * 20
LOCK = 'cd' * 32
BENEFICIARY = '0x' + '33' * 20
TERMS = SimpleNamespace(hashlock=hashlib.sha256(b'x').hexdigest(), refund_key='0x' + '22' * 20,
                        claim_key=BENEFICIARY, amount_atoms='1000', lock_value=NOW + 50_000)
REF = {'txid': '0x' + '99' * 32, 'lock_id': LOCK, 'salt': 'bb' * 32}
WITHDRAWN = '0x' + keccak256(b'Withdrawn(address,address,address,uint256)').hex()


def block(n):
    return {'number': hex(n), 'hash': '0x' + format(n, '064x')}


def driver(funding, tip, cap=CLAIM_LOG_RANGE, withdrawn_at=None):
    d = EVMDriver.__new__(EVMDriver)
    d.contract = CONTRACT
    d.verify_terms = lambda t: None
    d.verify_reference = lambda sid, t, ref: None
    d._funding_receipt = lambda ref: {'blockNumber': hex(funding), 'blockHash': block(funding)['hash']}
    d.adapter = SimpleNamespace(_runtime_at_block=lambda number, h: None)
    expected = (bytes.fromhex(TERMS.hashlock) + abi_word(address_bytes(ZERO)) +
                abi_word(address_bytes(TERMS.refund_key)) + abi_word(address_bytes(TERMS.claim_key)) +
                abi_word(1000) + abi_word(TERMS.lock_value) + abi_word(2))
    view = '0x' + calldata('getSwap(bytes32)', bytes.fromhex(LOCK)).hex()
    queries = []

    def rpc(method, *args):
        if method == 'eth_getBlockByNumber':
            return block(int(args[0], 16))
        if method == 'eth_call':
            return '0x' + expected.hex() if args[0]['data'] == view else hex(1000)
        if method == 'eth_getLogs':
            f = args[0]
            start, stop = int(f['fromBlock'], 16), int(f['toBlock'], 16)
            assert f['address'] == CONTRACT
            assert f['topics'] == [WITHDRAWN, '0x' + abi_word(address_bytes(BENEFICIARY)).hex(),
                                   '0x' + abi_word(address_bytes(ZERO)).hex()]
            queries.append((start, stop))
            if stop - start + 1 > cap:
                raise SwapError('CHAIN_RPC', 'query exceeds max block range')
            if withdrawn_at is not None and start <= withdrawn_at <= stop:
                return [{'blockNumber': hex(withdrawn_at)}]
            return []
        raise AssertionError(method)
    d.rpc = rpc
    d.queries = queries
    return d


def check(d, tip):
    d._verify_retry_credit('aa' * 32, TERMS, REF, BENEFICIARY, block(tip - 64), block(tip), refund=False)


def test_history_longer_than_one_log_window_is_paged():
    d = driver(funding=1_000, tip=4_000)
    check(d, 4_000)
    assert d.queries[0][0] == 1_000 and d.queries[-1][1] == 4_000
    assert all(stop - start + 1 <= CLAIM_LOG_RANGE for start, stop in d.queries)
    assert all(b[0] == a[1] + 1 for a, b in zip(d.queries, d.queries[1:]))


def test_the_longest_allowed_history_is_read_in_windows():
    d = driver(funding=1_000, tip=21_000)
    check(d, 21_000)
    assert d.queries[0][0] == 1_000 and d.queries[-1][1] == 21_000
    assert all(stop - start + 1 <= CLAIM_LOG_RANGE for start, stop in d.queries)


def test_a_withdrawal_in_a_later_window_is_still_refused():
    d = driver(funding=1_000, tip=4_000, withdrawn_at=3_900)
    with pytest.raises(SwapError) as e:
        check(d, 4_000)
    assert e.value.code == 'WITHDRAW_CREDIT_UNKNOWN'


def test_a_withdrawal_in_a_last_one_block_window_is_refused():
    d = driver(funding=1_000, tip=1_000 + CLAIM_LOG_RANGE, withdrawn_at=1_000 + CLAIM_LOG_RANGE)
    with pytest.raises(SwapError) as e:
        check(d, 1_000 + CLAIM_LOG_RANGE)
    assert e.value.code == 'WITHDRAW_CREDIT_UNKNOWN'
    assert d.queries == [(1_000, 1_000 + CLAIM_LOG_RANGE - 1), (1_000 + CLAIM_LOG_RANGE, 1_000 + CLAIM_LOG_RANGE)]

def test_the_scan_bound_is_unchanged():
    d = driver(funding=1_000, tip=21_001)
    with pytest.raises(SwapError) as e:
        check(d, 21_001)
    assert e.value.code == 'WITHDRAW_CREDIT_UNKNOWN' and d.queries == []
