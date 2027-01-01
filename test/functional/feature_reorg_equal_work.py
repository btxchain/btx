#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A deep branch with the same work as the tip is not parked.

With the default -randomtiebreak the tie-break can prefer the other branch.
The node must stay on its tip without parking that branch. A node that receives
a longer branch block by block must follow it, although both have the same work
for a moment.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

COMMON_BLOCKS = 110  # past height 101, where a node can replay a deep branch and follow it
FORK_DEPTH = 8  # deeper than the default park depth of 6
RESTARTS = 10  # each start draws a new tie-break key
LEAD = 3


class ReorgEqualWorkTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.extra_args = [["-regtestreorgprotectionstartheight=5"]] * 3

    def setup_network(self):
        self.setup_nodes()

    def parked(self, node):
        return node.getdifficultyhealth(5)["reorg_protection"]["parked_branch_roots"]

    def give(self, src, dst, hashes):
        for block_hash in hashes:
            assert dst.submitblock(src.getblock(block_hash, 0)) in (None, "inconclusive", "duplicate")

    def run_test(self):
        node, other, live = self.nodes
        common = self.generate(node, COMMON_BLOCKS, sync_fun=self.no_op)
        for peer in (other, live):
            self.give(node, peer, common)
            assert_equal(peer.getbestblockhash(), common[-1])

        self.log.info("Two branches with the same work")
        tip = self.generate(node, FORK_DEPTH, sync_fun=self.no_op)[-1]
        branch = self.generate(other, FORK_DEPTH, sync_fun=self.no_op)
        self.give(other, node, branch)
        assert_equal(node.getblockheader(branch[-1])["chainwork"], node.getblockheader(tip)["chainwork"])

        self.log.info("The node stays on its tip and does not park the other branch")
        for _ in range(RESTARTS):
            assert_equal(node.getbestblockhash(), tip)
            assert_equal(self.parked(node), [])
            self.restart_node(0)

        self.log.info("A node on a branch of its own follows the longer branch")
        self.generate(live, FORK_DEPTH, sync_fun=self.no_op)
        longer = self.generate(other, LEAD, sync_fun=self.no_op)[-1]
        self.connect_nodes(2, 1)
        self.wait_until(lambda: live.getbestblockhash() == longer, timeout=30)
        assert_equal(self.parked(live), [])


if __name__ == '__main__':
    ReorgEqualWorkTest(__file__).main()
