#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A published bounty can still be found from another node after a restart.

Other nodes learn of a bounty from its search record. The record has to be in
the saved search index, or the bounty drops out of every search on the next
start of the node that published it.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port

from feature_modelnet_bounty_lifecycle import sample_terms

# A free port next to the P2P ports of the nodes in this test.
MODEL_PORT_NODE = 5


class ModelNetBountyRestartTest(BitcoinTestFramework):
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
        self.log.info("Two bounties, then a restart of the node that published them")
        published = []
        for title in ("First", "Second"):
            answer = self.publish(title)
            assert "publish_error" not in answer
            published.append(answer["bounty_id"])
        self.restart_node(0)
        self.wait_for_helper(requester)
        assert_equal(self.found(requester, scope="LOCAL"), sorted(published))
        assert_equal(self.found(other, scope="NETWORK"), sorted(published))

        self.log.info("A record that cannot be saved is reported and listed until the restart")
        index, = requester.datadir_path.rglob("search-index.json")
        saved = index.with_name("search-index.saved")
        index.rename(saved)
        index.mkdir()
        answer = self.publish("Third")
        assert_equal(answer["publish_error"].split(":")[0], "search record not saved")
        assert_equal(self.found(other, scope="NETWORK"), sorted([*published, answer["bounty_id"]]))
        index.rmdir()
        saved.rename(index)

        self.log.info("Publishing the same terms again keeps the bounty id and saves the record")
        again = self.publish("Third")
        assert_equal(again["bounty_id"], answer["bounty_id"])
        assert "publish_error" not in again
        self.restart_node(0)
        self.wait_for_helper(requester)
        assert_equal(self.found(other, scope="NETWORK"), sorted([*published, again["bounty_id"]]))


if __name__ == "__main__":
    ModelNetBountyRestartTest(__file__).main()
