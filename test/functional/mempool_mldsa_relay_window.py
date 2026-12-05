#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""An ML-DSA spend admitted before the relay window leaves the mempool when the window opens.

From next-block height H - 960 the mempool refuses new ML-DSA spends. A spend
admitted earlier and not yet mined must be dropped when the tip reaches that
height; otherwise every template that selects it fails from H on and the miner
falls back to an empty block.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

MLDSA_DISABLE_HEIGHT = 1080
RELAY_WINDOW_BLOCKS = 960
WINDOW_START = MLDSA_DISABLE_HEIGHT - RELAY_WINDOW_BLOCKS  # first next-block height in the window
MLDSA44_SIGNATURE_BYTES = 2420


class MempoolMLDSARelayWindowTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[f"-mldsadisableheight={MLDSA_DISABLE_HEIGHT}", "-debug=mempool"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine_empty_block(self, node, address):
        # An explicit empty transaction list keeps the waiting spend out of the block.
        self.generateblock(node, output=address, transactions=[])

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="w", descriptors=True)
        wallet = node.get_wallet_rpc("w")
        address = wallet.getnewaddress()
        self.generatetoaddress(node, 110, address)

        txid = wallet.sendtoaddress(wallet.getnewaddress(), 1)
        witness = node.getrawtransaction(txid, True)["vin"][0]["txinwitness"]
        assert_equal(len(bytes.fromhex(witness[0])), MLDSA44_SIGNATURE_BYTES)
        assert txid in node.getrawmempool()

        self.log.info("Before the window: the spend stays in the mempool")
        while node.getblockcount() < WINDOW_START - 2:
            self.mine_empty_block(node, address)
        assert txid in node.getrawmempool()

        self.log.info("The block after which the next block opens the window drops it")
        with node.assert_debug_log([f"removing mempool tx {txid}: stale next-block script flags at height {WINDOW_START}"]):
            self.mine_empty_block(node, address)
        assert_equal(node.getblockcount(), WINDOW_START - 1)
        assert txid not in node.getrawmempool()


if __name__ == "__main__":
    MempoolMLDSARelayWindowTest(__file__).main()
