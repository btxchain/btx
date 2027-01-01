#!/usr/bin/env python3
# Copyright (c) 2027 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""The cadence hold paces a competing shallow branch and does not freeze on it.

A node sits on a stale block, one block above the fork. The headers of the
other branch are already more than -cadenceburstmax blocks ahead. The node
must move to that branch up to the allowed height, and then follow it by one
block per block interval. It must not jump to the end of the branch at once.
"""

import time

from test_framework.address import ADDRESS_BCRT1_UNSPENDABLE
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

SPACING = 90
BURST_MAX = 3
LEAD = 10


class CadenceHoldForkTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        common = ["-regtestreorgprotectionstartheight=5"]
        self.extra_args = [
            common + [f"-cadenceburstmax={BURST_MAX}"],
            common + ["-cadenceburstmax=0"],
        ]

    def setup_network(self):
        self.setup_nodes()

    def advance(self, seconds):
        self.now += seconds
        for node in self.nodes:
            node.setmocktime(self.now)

    def mine(self, node):
        return self.generatetoaddress(node, 1, ADDRESS_BCRT1_UNSPENDABLE, sync_fun=self.no_op)[0]

    def warned(self, node):
        return any("Cadence burst hold" in w for w in node.getblockchaininfo()["warnings"])

    def run_test(self):
        node, other = self.nodes
        self.now = int(time.time())

        self.log.info("Build a common chain")
        for _ in range(20):
            self.advance(SPACING)
            node.submitblock(other.getblock(self.mine(other), 0))
        assert_equal(node.getbestblockhash(), other.getbestblockhash())
        assert_equal(node.getblockchaininfo()["initialblockdownload"], False)

        self.log.info("The node gets a block that the other branch does not contain")
        self.advance(SPACING)
        stale = self.mine(node)
        stale_height = node.getblockcount()

        self.log.info(f"The other branch is {LEAD} blocks ahead, its headers arrive in one message")
        while other.getblockcount() < stale_height + LEAD:
            self.advance(1)
            self.mine(other)
        assert_equal(node.getbestblockhash(), stale)
        self.connect_nodes(0, 1)
        self.wait_until(lambda: self.warned(node))

        self.log.info("The node moves to the other branch, but only up to the allowed height")
        allowed = stale_height + BURST_MAX
        self.wait_until(lambda: node.getbestblockhash() == other.getblockhash(allowed), timeout=30)
        time.sleep(3)
        assert_equal(node.getblockcount(), allowed)

        self.log.info("The rest follows by one block per block interval")
        while allowed < stale_height + LEAD:
            assert self.warned(node)
            self.advance(SPACING)
            allowed += 1
            self.wait_until(lambda: node.getblockcount() >= allowed, timeout=30)
            assert_equal(node.getbestblockhash(), other.getblockhash(allowed))
        assert_equal(node.getbestblockhash(), other.getbestblockhash())

        self.log.info("The warning goes away once the node has caught up")
        self.wait_until(lambda: not self.warned(node), timeout=10)


if __name__ == '__main__':
    CadenceHoldForkTest(__file__).main()
