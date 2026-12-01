#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""getblockchaininfo reports when ML-DSA stops and FIPS-205 SLH-DSA starts.

A wallet that signs outside btxd has to switch a spend to its SLH-DSA leaf
before the mempool refuses ML-DSA (from next-block height H - 960) and has to
sign SLH-DSA in FIPS-205 mode from the C-002 height. pq_signing reports both
heights and whether they apply to the next block. The test checks the fields
against what the mempool actually accepts at the boundary.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

MLDSA_DISABLE_HEIGHT = 1100
RELAY_WINDOW_BLOCKS = 960
CUTOFF_HEIGHT = MLDSA_DISABLE_HEIGHT - RELAY_WINDOW_BLOCKS  # first next-block height the mempool refuses
FIPS205_HEIGHT = 130
DEFAULT_FIPS205_HEIGHT = 123000
SHORT_DISABLE_HEIGHT = 500  # closer to genesis than the window: refused from height 0
MLDSA44_SIGNATURE_BYTES = 2420


class RPCPQSigningTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            [],
            [f"-mldsadisableheight={MLDSA_DISABLE_HEIGHT}", f"-regtestshieldedc002activationheight={FIPS205_HEIGHT}"],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        # The nodes run different consensus heights; keep them apart.
        self.setup_nodes()

    def pq(self, node):
        return node.getblockchaininfo()["pq_signing"]

    def mine_to(self, node, height, address):
        if node.getblockcount() < height:
            self.generatetoaddress(node, height - node.getblockcount(), address, sync_fun=self.no_op)
        assert_equal(node.getblockcount(), height)

    def run_test(self):
        self.log.info("No disable height: no ML-DSA heights, ML-DSA allowed, default C-002 height")
        pq = self.pq(self.nodes[0])
        assert "mldsa_disable_height" not in pq
        assert "mldsa_mempool_cutoff_height" not in pq
        assert_equal(pq["mldsa_relay_window_blocks"], RELAY_WINDOW_BLOCKS)
        assert_equal(pq["mldsa_mempool_allowed"], True)
        assert_equal(pq["slhdsa_fips205_height"], DEFAULT_FIPS205_HEIGHT)
        assert_equal(pq["slhdsa_fips205_required"], False)

        node = self.nodes[1]
        node.createwallet(wallet_name="w", descriptors=True)
        wallet = node.get_wallet_rpc("w")
        address = wallet.getnewaddress()
        self.mine_to(node, 110, address)

        self.log.info("Configured heights are reported")
        pq = self.pq(node)
        assert_equal(pq["mldsa_disable_height"], MLDSA_DISABLE_HEIGHT)
        assert_equal(pq["mldsa_relay_window_blocks"], RELAY_WINDOW_BLOCKS)
        assert_equal(pq["mldsa_mempool_cutoff_height"], CUTOFF_HEIGHT)
        assert_equal(pq["mldsa_mempool_allowed"], True)
        assert_equal(pq["slhdsa_fips205_height"], FIPS205_HEIGHT)
        assert_equal(pq["slhdsa_fips205_required"], False)

        self.log.info("slhdsa_fips205_required turns true when the next block is the C-002 height")
        self.mine_to(node, FIPS205_HEIGHT - 2, address)
        assert_equal(self.pq(node)["slhdsa_fips205_required"], False)
        self.mine_to(node, FIPS205_HEIGHT - 1, address)
        assert_equal(self.pq(node)["slhdsa_fips205_required"], True)

        # An ML-DSA spend, signed but not sent: testmempoolaccept shows what the mempool does.
        funded = wallet.fundrawtransaction(wallet.createrawtransaction([], [{wallet.getnewaddress(): 1}]))
        signed = wallet.signrawtransactionwithwallet(funded["hex"])
        assert signed["complete"]
        witness = node.decoderawtransaction(signed["hex"])["vin"][0]["txinwitness"]
        assert_equal(len(bytes.fromhex(witness[0])), MLDSA44_SIGNATURE_BYTES)

        self.log.info("One block before the cutoff: the field and the mempool both allow ML-DSA")
        self.mine_to(node, CUTOFF_HEIGHT - 2, address)
        assert_equal(self.pq(node)["mldsa_mempool_allowed"], True)
        assert_equal(node.testmempoolaccept([signed["hex"]])[0]["allowed"], True)

        self.log.info("Next block at the cutoff: the field and the mempool both refuse ML-DSA")
        self.mine_to(node, CUTOFF_HEIGHT - 1, address)
        assert_equal(self.pq(node)["mldsa_mempool_allowed"], False)
        result = node.testmempoolaccept([signed["hex"]])[0]
        assert_equal(result["allowed"], False)
        assert "disabled opcode" in result["reject-reason"], result["reject-reason"]

        self.log.info("A disable height closer to genesis than the window: cutoff 0, refused at once")
        self.restart_node(1, extra_args=[f"-mldsadisableheight={SHORT_DISABLE_HEIGHT}", f"-regtestshieldedc002activationheight={FIPS205_HEIGHT}"])
        pq = self.pq(node)
        assert_equal(pq["mldsa_disable_height"], SHORT_DISABLE_HEIGHT)
        assert_equal(pq["mldsa_mempool_cutoff_height"], 0)
        assert_equal(pq["mldsa_mempool_allowed"], False)
        assert_equal(node.testmempoolaccept([signed["hex"]])[0]["allowed"], False)


if __name__ == "__main__":
    RPCPQSigningTest(__file__).main()
