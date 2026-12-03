"""verify_deployment runs before every new EVM trade. A full node keeps state only for
recent blocks, so the check must not read state at the creation block: once the
deployment is older than that window, every new trade would be refused. The chain
below answers eth_getCode only for recent blocks, like such a node.
"""
import pytest

from swapnet.deployment import PROXY, PROXY_RUNTIME
from swapnet.deployment_attestation import verify_deployment
from swapnet.errors import SwapError
from swapnet.evm import keccak256

INIT = bytes.fromhex('6080604052') * 8
SALT = '6c' * 32
TXID = '0x' + 'ab' * 32
CONTRACT = '0x' + keccak256(b'\xff' + bytes.fromhex(PROXY[2:]) + bytes.fromhex(SALT) + keccak256(INIT))[-20:].hex()
CREATE2 = {'kind': 'create2', 'transaction_id': TXID, 'creation_hash': keccak256(INIT).hex(), 'factory': PROXY,
           'factory_runtime_hash': keccak256(bytes.fromhex(PROXY_RUNTIME)).hex(), 'salt': SALT}


def block_hash(number):
    return '0x' + format(number, '064x')


class Chain:
    """Deployment in block 0x10, finalized at 0x80; state below 0x70 is gone."""

    def __init__(self, creation=0x10, finalized=0x80, oldest_state=0x70):
        self.creation, self.finalized, self.oldest_state = creation, finalized, oldest_state
        self.factory_code = PROXY_RUNTIME
        self.moved = None  # block number whose hash changes after its first read
        self.reads = {}
        self.code_reads = []

    def __call__(self, method, *params):
        if method == 'eth_getTransactionByHash':
            return {'hash': TXID, 'blockHash': block_hash(self.creation), 'to': PROXY,
                    'input': '0x' + SALT + INIT.hex()}
        if method == 'eth_getTransactionReceipt':
            return {'transactionHash': TXID, 'status': '0x1', 'blockNumber': hex(self.creation),
                    'blockHash': block_hash(self.creation)}
        if method == 'eth_getBlockByNumber':
            number = self.finalized if params[0] == 'finalized' else int(params[0], 16)
            self.reads[number] = self.reads.get(number, 0) + 1
            moved = number == self.moved and self.reads[number] > 1
            return {'number': hex(number), 'hash': block_hash(number + (1 << 40) if moved else number)}
        if method == 'eth_getCode':
            address, tag = params
            self.code_reads.append(int(tag, 16))
            if int(tag, 16) < self.oldest_state:
                raise SwapError('CHAIN_RPC', 'missing trie node')
            return '0x' + self.factory_code if address == PROXY else '0x'
        raise AssertionError(method)


def code(fn):
    with pytest.raises(SwapError) as e:
        fn()
    return e.value.code


def test_old_create2_deployment_verifies_without_historical_state():
    chain = Chain()
    result = verify_deployment(chain, CONTRACT, CREATE2)
    assert result['verified'] and result['block_hash'] == block_hash(0x10)
    assert chain.code_reads == [0x80]


def test_factory_runtime_is_still_checked():
    chain = Chain()
    chain.factory_code = '60006000f3'
    assert code(lambda: verify_deployment(chain, CONTRACT, CREATE2)) == 'DEPLOYMENT_FACTORY'


def test_finalized_block_must_not_change_during_the_read():
    chain = Chain()
    chain.moved = 0x80
    assert code(lambda: verify_deployment(chain, CONTRACT, CREATE2)) == 'DEPLOYMENT_REORG'


def test_unfinalized_deployment_is_refused():
    assert code(lambda: verify_deployment(Chain(creation=0x90), CONTRACT, CREATE2)) == 'DEPLOYMENT_NOT_FINAL'


def test_create2_address_must_match_the_init_code():
    other = '0x' + 'c0' * 20
    assert code(lambda: verify_deployment(Chain(), other, CREATE2)) == 'DEPLOYMENT_BINDING'
