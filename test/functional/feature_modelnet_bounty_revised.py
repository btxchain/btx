#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A revised bounty can be found from another node.

revisebounty signs new terms under a new bounty id. Other nodes learn of a
bounty from its search record, so the revised one needs a record of its own.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, p2p_port

from feature_modelnet_bounty_lifecycle import sample_terms

# A free port next to the P2P ports of the nodes in this test.
MODEL_PORT_NODE = 5


class ModelNetBountyRevisedTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        address = f"127.0.0.1:{p2p_port(MODEL_PORT_NODE)}"
        common = ["-modellandiscovery=0", "-disablewallet=1"]
        self.extra_args = [
            [*common, "-modelhost=1", f"-modelbind={address}"],
            [*common, "-modelhost=0", f"-modelpeer={address}", "-modelfollowpeers=0"],
        ]
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_nodes()
        for node in self.nodes:
            self.wait_for_helper(node)

    def wait_for_helper(self, node):
        self.wait_until(lambda: node.getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)

    def publish(self, title):
        """Publish a bounty on the first node. Returns the answer."""
        draft = self.nodes[0].createbountydraft({"terms": self.terms(title)})
        return self.nodes[0].publishbounty({"draft_id": draft["draft_id"]})

    def terms(self, title):
        return {**sample_terms(["ab" * 1312, "cd" * 1312]), "title": title}

    def found(self, node, **query):
        return sorted(hit["bounty_id"] for hit in node.searchbounties(query)["results"])

    def run_test(self):
        requester, other = self.nodes
        first = self.publish("First wording")["bounty_id"]
        assert_equal(self.found(other, scope="NETWORK"), [first])

        self.log.info("The revised bounty is listed next to the one it replaces")
        answer = requester.revisebounty({"bounty_id": first, "terms": self.terms("Second wording")})
        revised = answer["bounty_id"]
        assert_equal((answer["old_bounty_id"], answer["deposits_migrated"]), (first, False))
        assert_equal(self.found(requester, scope="LOCAL"), sorted([first, revised]))
        assert_equal(self.found(other, scope="NETWORK"), sorted([first, revised]))
        assert_equal(self.found(other, scope="NETWORK", text="Second"), [revised])

        self.log.info("A revision that is refused is not listed")
        self.assert_refused(requester, first)
        assert_equal(self.found(other, scope="NETWORK"), sorted([first, revised]))

    def assert_refused(self, node, bounty_id):
        assert_raises_rpc_error(-8, None, node.revisebounty, {"bounty_id": bounty_id, "terms": {"title": "Third wording"}})


if __name__ == "__main__":
    ModelNetBountyRevisedTest(__file__).main()
