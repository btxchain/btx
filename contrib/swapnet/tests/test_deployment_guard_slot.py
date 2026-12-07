"""The initial-storage check reads the reentrancy guard of SwapNetHTLC.

Storage layout of contracts/SwapNetHTLC.sol (forge inspect storageLayout):
swaps (mapping) slot 0, credits (mapping) slot 1, entered (uint256) slot 2.
Slot 0 is a mapping base and is never written, so a check of slot 0 cannot
fail. No daemon.
"""
import re
from pathlib import Path

import pytest

from swapnet import deployment_attestation
from swapnet.deployment_attestation import verify_deployment
from swapnet.errors import SwapError
from swapnet.evm import keccak256

CONTRACT = '0x' + '23' * 20
TXID = '0x' + 'ab' * 32
BLOCK = '0x' + '45' * 32
INIT = b'\x60\x00'
MANIFEST = {'kind': 'create', 'transaction_id': TXID, 'creation_hash': keccak256(INIT).hex()}


def chain(slots):
    reads = []

    def rpc(method, *params):
        if method == 'eth_getTransactionByHash':
            return {'hash': TXID, 'blockHash': BLOCK, 'to': None, 'input': '0x' + INIT.hex()}
        if method == 'eth_getTransactionReceipt':
            return {'transactionHash': TXID, 'status': '0x1', 'blockNumber': '0x1',
                    'blockHash': BLOCK, 'contractAddress': CONTRACT}
        if method == 'eth_getStorageAt':
            reads.append(params)
            return slots.get(int(params[1], 16), '0x' + '00' * 32)
        if method == 'eth_getBlockByNumber':
            return {'number': '0x1', 'hash': BLOCK}
        raise AssertionError(method)
    return rpc, reads


def test_the_guard_slot_matches_the_contract_layout():
    source = (Path(__file__).resolve().parents[1] / 'contracts' / 'SwapNetHTLC.sol').read_text(encoding='utf-8')
    # Contract-level state variables, in declaration order; constants and
    # struct fields (deeper indent) take no slot here.
    names = re.findall(r'^ {4}(?:mapping\(.*\)|uint256|address|bytes32|bool)\s+(?:private\s+|public\s+|internal\s+)?(\w+);$',
                       source, re.M)
    assert names[:3] == ['swaps', 'credits', 'entered']
    slot = getattr(deployment_attestation, 'REENTRANCY_GUARD_SLOT', '0x0')
    assert int(slot, 16) == names.index('entered')


def test_a_set_guard_is_refused_even_with_slot_zero_empty():
    rpc, reads = chain({0: '0x0', 2: '0x1'})
    with pytest.raises(SwapError, match='DEPLOYMENT_STORAGE'):
        verify_deployment(rpc, CONTRACT, MANIFEST)
    assert reads == [(CONTRACT, '0x2', '0x1')]


def test_an_empty_guard_is_accepted_and_noted():
    rpc, reads = chain({})
    noted = verify_deployment(rpc, CONTRACT, MANIFEST)
    assert noted['initial_storage'] == {'0x2': '0x' + '00' * 32}
    assert reads == [(CONTRACT, '0x2', '0x1')]
