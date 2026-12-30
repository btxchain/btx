#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Test that index servers added with addmodelindex are kept over a restart.

There is no startup option for them, so an operator can only set them by RPC.
The addresses are never dialed: every search here has scope LOCAL.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

FIRST = "127.0.0.1:1"
SECOND = "127.0.0.1:2"


class ModelnetIndexPeersTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-modelhost=0", "-modellandiscovery=0"]]

    def wait_for_helper(self):
        self.wait_until(lambda: self.nodes[0].getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)

    def index_peers(self):
        return [peer["endpoint"] for peer in self.nodes[0].getsearchpeers()["peers"]]

    def restart(self):
        self.restart_node(0)
        self.wait_for_helper()

    def run_test(self):
        node = self.nodes[0]
        self.wait_for_helper()
        assert_equal(self.index_peers(), [])

        self.log.info("Added index servers are there after a restart")
        assert_equal(node.addmodelindex(FIRST)["index_peers"], 1)
        assert_equal(node.addmodelindex(SECOND)["index_peers"], 2)
        self.restart()
        assert_equal(self.index_peers(), [FIRST, SECOND])

        self.log.info("The first search after a restart knows them")
        self.restart()
        found = node.searchmodels({"text": "llama", "scope": "LOCAL"})
        assert_equal(found["coverage"]["index_peers_configured"], 2)

        self.log.info("Adding the first one again after a restart keeps the other")
        self.restart()
        assert_equal(node.addmodelindex(FIRST)["index_peers"], 2)

        self.log.info("A removed index server stays removed")
        assert_equal(node.removemodelindex(FIRST)["index_peers"], 1)
        self.restart()
        assert_equal(self.index_peers(), [SECOND])


if __name__ == '__main__':
    ModelnetIndexPeersTest(__file__).main()
