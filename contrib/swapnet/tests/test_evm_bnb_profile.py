"""BNB Smart Chain as an EVM profile of the native HTLC route.

BSC is EVM chain 56 with a `finalized` tag, EIP-1559 type-2 transactions and a base fee
of zero. No new code path is needed: the asset carries chain ID 56, the CREATE2 address
is the same on every chain with the deterministic-deployment proxy, and with a zero base
fee the driver's maximum fee is the node's priority fee. The qualification runner accepts
anvil started with --chain-id 56 and still refuses a public node.
"""
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from swapnet.assets import Asset
from swapnet.deployment import CONTRACT, INIT_HASH, PROXY, RUNTIME_HASH, SALT
from swapnet.embedded import Host
from swapnet.evm import keccak256
from swapnet.evm_driver import EVMDriver

GENESIS = '22' * 32
BSC = Asset('evm', GENESIS, 56).id
RUNNER = Path(__file__).resolve().parents[1] / 'qualification' / 'live_market.py'
CREATE2 = {'kind': 'create2', 'transaction_id': '00' * 32, 'creation_hash': INIT_HASH,
           'factory': PROXY, 'factory_runtime_hash': '55' * 32, 'salt': SALT}


def test_bsc_asset_carries_chain_56():
    asset = Asset.parse(BSC)
    assert (asset.family, asset.chain_id, asset.token) == ('evm', 56, 'native')
    assert BSC != Asset('evm', GENESIS, 1).id


def test_bsc_policy_uses_the_pinned_create2_address():
    policy = {'asset': BSC, 'rpc_url': 'http://127.0.0.1:8545', 'contract': CONTRACT,
              'runtime_hash': RUNTIME_HASH, 'deployment': CREATE2}
    driver = Host.configure_asset(SimpleNamespace(journal=None, vault=None), policy)
    assert driver.asset.chain_id == 56 and driver.contract == CONTRACT
    # CREATE2 does not depend on the chain: same proxy, salt and init code give the same address.
    assert CONTRACT == '0x' + keccak256(b'\xff' + bytes.fromhex(PROXY[2:]) + bytes.fromhex(SALT)
                                        + bytes.fromhex(INIT_HASH))[-20:].hex()


def test_zero_base_fee_pays_exactly_the_priority_fee():
    replies = {'eth_getBlockByNumber': {'number': '0x10', 'baseFeePerGas': '0x0'},
               'eth_maxPriorityFeePerGas': hex(50_000_000)}  # BSC: 0.05 gwei
    driver = EVMDriver(BSC, lambda method, *a: replies[method], None, None, CONTRACT, RUNTIME_HASH)
    assert driver._fees('1') == (50_000_000, 50_000_000)
    replies['eth_getBlockByNumber'] = {'number': '0x10', 'baseFeePerGas': hex(7)}
    assert driver._fees('1') == (50_000_000, 50_000_014)  # Ethereum-style headroom is unchanged


@pytest.mark.parametrize('chain,client,local', [
    (31337, 'anvil/v1.10.1', True),
    (56, 'anvil/v1.10.1', True),
    (56, 'reth-bsc/v0.1.4-hotfix-23b510f/linux', False),
    (1, 'Geth/v1.16.7-stable/linux-amd64/go1.24', False),
])
def test_runner_accepts_only_anvil_for_other_chain_ids(chain, client, local):
    with patch.object(sys, 'path', sys.path.copy()):
        local_evm_chain = runpy.run_path(str(RUNNER))['local_evm_chain']
    replies = {'eth_chainId': hex(chain), 'web3_clientVersion': client}
    miner = SimpleNamespace(call=lambda method, params=None: replies[method])
    assert local_evm_chain(miner) is local
