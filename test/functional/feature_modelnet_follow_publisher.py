#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A watch acts on what a followed publisher signs on another node.

The records arrive by a network search, by the network feed or in an exported
index. The helper checks their signature before it stores them, so a watch with
FREE_DOWNLOAD has to queue them and fetch the model.
"""

from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port

# A free port next to the P2P ports of the nodes in this test.
MODEL_PORT_NODE = 5


class ModelNetFollowPublisherTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        address = f"127.0.0.1:{p2p_port(MODEL_PORT_NODE)}"
        common = ["-modellandiscovery=0", "-disablewallet=1"]
        # Without -modelfollowpeers=0 the second node would copy every free
        # model of its peer, watch or not.
        self.extra_args = [
            [*common, "-modelhost=1", f"-modelbind={address}"],
            [*common, "-modelhost=0", f"-modelpeer={address}", "-modelfollowpeers=0"],
        ]
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_nodes()
        for node in self.nodes:
            self.wait_until(lambda: node.getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)

    def host(self, name):
        """Host a small model on the first node and return its id."""
        path = Path(self.options.tmpdir) / f"{name}.safetensors"
        header = b'{"t":{"dtype":"U8","shape":[16],"data_offsets":[0,16]}}'
        path.write_bytes(len(header).to_bytes(8, "little") + header + name.encode().ljust(16, b"."))
        return self.nodes[0].hostmodel(str(path))["model_id"]

    def queued(self, watch_id):
        actions = self.nodes[1].getmodelwatchactions({"drain": False})["actions"]
        return [action["object_id"] for action in actions if action["watch_id"] == watch_id]

    def complete(self, model_id):
        return any(model["model_id"] == model_id and model.get("complete") for model in self.nodes[1].listmodels()["models"])

    def run_test(self):
        publisher, follower = self.nodes
        first = self.host("first")
        card, = publisher.searchmodels({"text": "first", "scope": "LOCAL"})["results"]
        watch = follower.watchmodelpublisher({"publisher_id": card["publisher"]["id"], "action": "FREE_DOWNLOAD"})["watch_id"]
        other = follower.watchmodelpublisher({"publisher_id": "ab" * 48, "action": "FREE_DOWNLOAD"})["watch_id"]

        self.log.info("A model of the publisher found by a network search")
        found = follower.searchmodels({"text": "first", "scope": "NETWORK"})["results"]
        assert_equal([hit["model_id"] for hit in found], [first])
        assert_equal(self.queued(watch), [first])
        event, = [e for e in follower.getmodelevents({"cursor": None})["events"] if e["object_id"] == first]
        assert_equal(event["verification_state"], "SIGNED_OK")

        self.log.info("Draining the queue fetches it")
        assert not self.complete(first)
        action, = follower.getmodelwatchactions()["actions"]
        assert_equal((action["object_id"], action["executed"]), (first, True))
        self.wait_until(lambda: self.complete(first), timeout=60)

        self.log.info("A model of the publisher found by the network feed")
        second = self.host("second")
        follower.getmodelfeed({"scope": "NETWORK", "mode": "NEWEST"})
        assert_equal(self.queued(watch), [second])

        self.log.info("A model of the publisher in an imported index")
        third = self.host("third")
        index = publisher.exportmodelindex()
        assert_equal(follower.importmodelindex({"records": index["records"]})["rejected"], 0)
        assert_equal(self.queued(watch), [second, third])

        self.log.info("What waits in the queue is still there after a restart")
        self.restart_node(1)
        self.wait_until(lambda: follower.getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)
        assert_equal(self.queued(watch), [second, third])

        self.log.info("Nothing of it is queued for another publisher")
        assert_equal(self.queued(other), [])

        self.log.info("More models than downloads that may run at once: none is lost")
        many = [self.host(f"many{i}") for i in range(18)]
        index = publisher.exportmodelindex()
        assert_equal(follower.importmodelindex({"records": index["records"]})["rejected"], 0)
        actions = follower.getmodelwatchactions()["actions"]
        assert set(many) <= {action["object_id"] for action in actions}
        waiting = {action["object_id"] for action in actions if not action["executed"]}
        assert all(action["queued_again"] for action in actions if not action["executed"])
        assert waiting <= set(self.queued(watch))

        def all_fetched():
            follower.getmodelwatchactions()
            return all(self.complete(model) for model in [second, third, *many])
        self.wait_until(all_fetched, timeout=120)

        self.log.info("A drained queue stays empty after a restart, and so does that of a removed watch")
        self.host("last")
        index = publisher.exportmodelindex()
        assert_equal(follower.importmodelindex({"records": index["records"]})["rejected"], 0)
        assert_equal(len(self.queued(watch)), 1)
        follower.unwatchmodel(watch)
        self.restart_node(1)
        self.wait_until(lambda: follower.getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)
        assert_equal(follower.getmodelwatchactions({"drain": False})["actions"], [])


if __name__ == "__main__":
    ModelNetFollowPublisherTest(__file__).main()
