#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A model deleted with removemodel is not downloaded again by the node itself.

Nodes follow the models of their peers by default (-modelfollowpeers). The peer
a deleted model came from still offers it, so it was back a few seconds later.
"""
import json
import os
import struct
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port


def write_model(path, tag):
    header = json.dumps({"__metadata__": {"c": tag}, "w": {"dtype": "U8", "shape": [64], "data_offsets": [0, 64]}}).encode()
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(header)) + header + tag.encode().ljust(64, b"."))


class ModelRemovedStaysRemovedTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        peer = f"127.0.0.1:{p2p_port(8)}"
        common = ["-modelnet=1", "-modellandiscovery=0", "-modelstorage=32MiB", "-disablewallet=1"]
        self.extra_args = [
            common + [f"-modelbind={peer}", "-modelhost=1"],
            common + ["-modelbind=off", f"-modelpeer={peer}", "-modelhost=0"],
        ]

    def setup_network(self):
        self.setup_nodes()
        for node in self.nodes:
            self.wait_for_helper(node)

    def wait_for_helper(self, node):
        self.wait_until(lambda: node.getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)

    def host(self, name):
        path = os.path.join(self.options.tmpdir, name + ".safetensors")
        write_model(path, name)
        return self.nodes[0].hostmodel(path)["model_id"]

    def complete(self, model_id):
        return any(row["model_id"] == model_id and row["bytes_verified"] and not row["incomplete"]
                   for row in self.nodes[1].listmodels()["models"])

    def stays_away(self, model_id, marker):
        """A model hosted now is followed; model_id has had its rounds by then."""
        follow = self.host(marker)
        self.wait_until(lambda: self.complete(follow), timeout=60)
        end = time.time() + 12  # The helper asks its peers every 5 seconds.
        while time.time() < end:
            assert not self.complete(model_id), "the deleted model was downloaded again"
            time.sleep(1)

    def run_test(self):
        user = self.nodes[1]
        self.log.info("The user's node follows the model of its peer")
        model_id = self.host("first")
        self.wait_until(lambda: self.complete(model_id), timeout=60)

        self.log.info("Delete it: it stays deleted while other models are still followed")
        removed = user.removemodel(model_id)
        assert_equal(removed["removed"], True)
        self.stays_away(model_id, "second")
        assert_equal(removed["automatic_download_stopped"], True)

        self.log.info("Also after a restart")
        self.restart_node(1)
        self.wait_for_helper(user)
        self.stays_away(model_id, "third")

        self.log.info("getmodel still fetches it")
        user.getmodel(model_id, "FREE_ONLY")
        self.wait_until(lambda: self.complete(model_id), timeout=60)


if __name__ == '__main__':
    ModelRemovedStaysRemovedTest(__file__).main()
