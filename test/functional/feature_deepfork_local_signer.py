#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A node's own attestation must not hold it on the losing side of a deep fork.

A consensus node with an attestation key signs every tip that it connects. With
the default threshold of 1 its own signature is a quorum, and
-deepforkautoresolve does not act when the active tip has a quorum. The node then
parked the longer branch for good, although it had replayed every block of it.

All victims mine their own losing branch and receive every block of the longer
branch as it is mined:
  signer   own key only                      -> moves to the longer branch
  control  no key                            -> moves to the longer branch
  pinned   own key, and a second pinned
           signer also signed the losing tip -> parks the longer branch
"""

import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet_util import generate_keypair

RC_HEIGHT = 6
OFF = 2_147_483_647
FORK_HEIGHT = 12
SUFFIX = 8  # deeper than the park depth of 6
LEAD = 6
SIGNER_WARNING = (
    "Warning: -matmulattestationsignerkey exposes an online signing key through "
    "process/config surfaces; use a permission-restricted -matmulattestationsignerkeyfile.")


class DeepForkLocalSignerTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 5
        self.setup_clean_chain = True
        common = [
            "-test=matmulstrict", "-test=matmuldgw", "-matmulasyncverify=1",
            "-matmulvalidation=consensus", "-modelnet=0",
            "-regtestmatmulbindingheight=2", "-regtestmatmulproductdigestheight=2",
            "-regtestmatmulrequireproductpayload=0", "-regtestmatmulv4dimension=128",
            f"-regtestmatmulv4height={RC_HEIGHT}", f"-regtestbmx4cheight={RC_HEIGHT}",
            f"-regtestrcheight={RC_HEIGHT}", f"-regtestdrltheight={OFF}",
            f"-regtestrccoupledheight={OFF}", "-regtestrcprofile=1", "-regtestrctoydims=1",
            "-regtestrccoupledtoydims=0", "-regtestmatmulltsealaspow=0",
            "-regtestreorgprotectionstartheight=5", "-reorgpolicy=legacy",
            "-parkdeepreorg=1", "-maxreorgdepthpark=6", "-randomtiebreak=0",
            "-reorghysteresisdepth=0", "-reorghysteresisworkmargin=0", "-cadenceburstmax=0",
            "-deepforkautoresolvesustain=5", "-deepforkautoresolvefreshness=100000",
            "-deepforkautoresolveheightslack=2",
        ]
        own_wif, _ = generate_keypair(wif=True)
        other_wif, other_pub = generate_keypair(wif=True)
        own_key = f"-matmulattestationsignerkey={own_wif}"
        self.extra_args = [
            common,                                                          # network
            common + [own_key],                                              # signer
            common,                                                          # control
            common + [own_key, f"-matmultrustedpubkey={other_pub.hex()}"],   # pinned
            common + [f"-matmulattestationsignerkey={other_wif}"],           # second signer
        ]

    def setup_network(self):
        self.setup_nodes()

    def give(self, src, dst):
        """Hand the tip of src to dst."""
        result = dst.submitblock(src.getblock(src.getbestblockhash(), False))
        assert result in (None, "duplicate", "inconclusive"), result

    def mine(self, node):
        self.generate(node, 1, sync_fun=self.no_op)

    def parked_roots(self, node):
        return node.getdifficultyhealth(5)["reorg_protection"]["parked_branch_roots"]

    def signatures(self, node):
        return node.getmatmulattestations(node.getbestblockhash())

    def run_test(self):
        network, signer, control, pinned, second_signer = self.nodes
        victims = [signer, control, pinned]
        for _ in range(FORK_HEIGHT):
            self.mine(network)
            for node in self.nodes[1:]:
                self.give(network, node)
        for node in self.nodes[1:]:
            self.wait_until(lambda: node.getbestblockhash() == network.getbestblockhash())

        self.log.info("Every victim mines its own branch and sees the other one arrive")
        for _ in range(SUFFIX):
            for node in victims:
                self.mine(node)
            self.give(pinned, second_signer)
            self.mine(network)
            for node in victims:
                self.give(network, node)
            time.sleep(1)
        for node in victims:
            assert_equal(node.getblockcount(), FORK_HEIGHT + SUFFIX)
            assert node.getbestblockhash() != network.getbestblockhash()

        self.log.info("Collect the signatures on the losing tips")
        losing_tip = pinned.getbestblockhash()
        self.wait_until(lambda: second_signer.getbestblockhash() == losing_tip)
        self.wait_until(lambda: len(self.signatures(second_signer)) == 1)
        self.wait_until(lambda: len(self.signatures(signer)) == 1)
        self.wait_until(lambda: len(self.signatures(pinned)) == 1)
        result = pinned.submitmatmulattestations(self.signatures(second_signer))[0]
        assert_equal(result["result"], "accepted")
        assert_equal(len(self.signatures(pinned)), 2)
        assert_equal(self.signatures(control), [])

        self.log.info("The other branch becomes longer")
        for _ in range(LEAD):
            self.mine(network)
            for node in victims:
                self.give(network, node)
            time.sleep(1)

        self.log.info("Without a key the node follows the longer branch")
        self.wait_until(lambda: control.getbestblockhash() == network.getbestblockhash(), timeout=30)

        self.log.info("With only its own signature on the losing tip, too")
        self.wait_until(lambda: signer.getbestblockhash() == network.getbestblockhash(), timeout=30)
        assert_equal(self.parked_roots(signer), [])

        self.log.info("A second signer on the losing tip still parks the longer branch")
        assert_equal(pinned.getbestblockhash(), losing_tip)
        assert self.parked_roots(pinned)

        for i in (1, 3, 4):
            self.stop_node(i, expected_stderr=SIGNER_WARNING)


if __name__ == "__main__":
    DeepForkLocalSignerTest(__file__).main()
