#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""The card of a model found by a network search survives a restart.

The helper gets the name, the publisher and the licence of a model from the
signed card of another node. Without the saved card a downloaded model has no
name, and a local search does not find it, while its publisher is offline.
"""

from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port

# A free port next to the P2P ports of the nodes in this test.
MODEL_PORT_NODE = 5


class ModelNetSearchCardSavedTest(BitcoinTestFramework):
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

    def run_test(self):
        publisher, user = self.nodes
        path = Path(self.options.tmpdir) / "weights.safetensors"
        header = b'{"t":{"dtype":"U8","shape":[16],"data_offsets":[0,16]}}'
        path.write_bytes(len(header).to_bytes(8, "little") + header + b"0123456789abcdef")
        model_id = publisher.hostmodel(str(path))["model_id"]
        publisher.publishmodelsearchrecord(model_id, {"canonical_name": "tiny-chat", "display_name": "Tiny Chat"})

        self.log.info("Find a model on the network and download it")
        found, = user.searchmodels({"text": "tiny", "scope": "NETWORK"})["results"]
        assert_equal(found["model_id"], model_id)
        user.getmodel(model_id, "FREE_ONLY")
        self.wait_until(lambda: any(m["model_id"] == model_id and m.get("complete") for m in user.listmodels()["models"]), timeout=60)
        assert_equal(user.showmodel(model_id)["name"], "Tiny Chat")

        self.log.info("Restart while its publisher is offline")
        self.stop_node(0)
        self.restart_node(1, self.extra_args[1])
        self.wait_for_helper(user)
        assert_equal(user.showmodel(model_id)["name"], "Tiny Chat")
        card, = user.searchmodels({"text": "tiny", "scope": "LOCAL"})["results"]
        assert_equal((card["model_id"], card["publisher"]), (model_id, found["publisher"]))


if __name__ == "__main__":
    ModelNetSearchCardSavedTest(__file__).main()
