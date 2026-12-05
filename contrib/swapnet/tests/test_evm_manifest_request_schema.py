"""The EVM creation receipt supplies a 0x-prefixed hash; saved policies may use bare hex."""
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from swapnet.deployment_attestation import verify_deployment
from swapnet.evm import keccak256

DOC = Path(__file__).resolve().parents[3] / 'doc' / 'swapnet'
METHOD = 'setswapassetpolicy'
TX_HASH = '0x' + 'ab' * 32
CONTRACT = '0x' + '23' * 20
BLOCK = '0x' + '45' * 32
INIT = b'\x60\x00'


def chain_read(method, *params):
    """Read-only replies for a disposable direct deployment with a finalized receipt."""
    if method == 'eth_getTransactionByHash':
        assert params == (TX_HASH,)
        return {'hash': TX_HASH, 'blockHash': BLOCK, 'to': None, 'input': '0x' + INIT.hex()}
    if method == 'eth_getTransactionReceipt':
        assert params == (TX_HASH,)
        return {'transactionHash': TX_HASH, 'status': '0x1', 'blockNumber': '0x1',
                'blockHash': BLOCK, 'contractAddress': CONTRACT}
    if method == 'eth_getStorageAt':
        assert params == (CONTRACT, '0x0', '0x1')
        return '0x' + '00' * 32
    assert method == 'eth_getBlockByNumber' and params in [('0x1', False), ('finalized', False)]
    return {'number': '0x1', 'hash': BLOCK}


def load(name):
    return json.loads((DOC / name).read_text(encoding='utf-8'))


def schema_and_value(form, policy):
    request = {'policy': policy}
    if form == 'policy':
        return load('schemas/asset_policy.schema.json'), policy
    if form == 'catalog':
        method = next(m for m in load('rpc-catalog.json')['methods'] if m['name'] == METHOD)
        return method['params'], request
    if form == 'local':
        return load('schemas/local_request.schema.json'), {'id': 1, 'method': METHOD, 'params': request}
    params = [request] if form == 'positional' else {'request': request}
    return load('schemas/jsonrpc_request.schema.json'), {'jsonrpc': '2.0', 'id': 1, 'method': METHOD, 'params': params}


@pytest.mark.parametrize('form', ['policy', 'catalog', 'local', 'positional', 'named'])
def test_deployment_receipt_hash_in_asset_policy(form):
    receipt = chain_read('eth_getTransactionReceipt', TX_HASH)
    txid = receipt['transactionHash']
    manifest = {'kind': 'create', 'creation_hash': keccak256(INIT).hex()}
    policy = {'asset': 'evm:' + '11' * 32 + ':31337:native', 'rpc_url': 'http://127.0.0.1:8545',
              'contract': CONTRACT, 'runtime_hash': '22' * 32, 'deployment': manifest}
    schema, value = schema_and_value(form, policy)
    validator = Draft202012Validator(schema)
    for spelling in (txid.removeprefix('0x'), txid):
        manifest['transaction_id'] = spelling
        verified = verify_deployment(chain_read, CONTRACT, manifest)
        assert verified['verified'] and verified['transaction_id'] == txid
        assert validator.is_valid(value), f'{form} rejected the verified transaction ID {spelling}'
    for invalid in (txid[:-2], txid + '00', txid.upper(), 'gg' * 32):
        manifest['transaction_id'] = invalid
        assert not validator.is_valid(value)
