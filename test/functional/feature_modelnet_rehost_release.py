#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A new card of a model does not hide its running release from other nodes.

Other nodes learn of a release from the search card of its model. hostmodel and
publishmodelsearchrecord signed a new card without the release, so a node that
joined afterwards found neither the card nor the release.
"""
import json
import os
import struct

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port


def write_safetensors(path):
    hdr = json.dumps({"w": {"dtype": "U8", "shape": [64], "data_offsets": [0, 64]}}).encode()
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(hdr)) + hdr + bytes(range(64)))


class ModelnetRehostReleaseTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        publisher = f"127.0.0.1:{p2p_port(8)}"
        self.extra_args = [
            ["-modelnet=1", f"-modelbind={publisher}", "-modelhost=1"],
            ["-modelnet=1", "-modelbind=off", f"-modelpeer={publisher}"],
        ]

    def releases(self, node):
        cards = node.searchmodels({"text": "Sealed", "scope": "NETWORK"})["results"]
        return [(c["name"], c["release"]["state"], "FUND_RELEASE" in c["release"]["actions"]) for c in cards]

    def run_test(self):
        publisher = self.nodes[0]
        self.stop_node(1)
        path = os.path.join(publisher.datadir_path, "weights.safetensors")
        write_safetensors(path)
        hosted = publisher.hostmodel(path)
        release = publisher.createmodelrelease({
            "uri": hosted["uri"], "secret32_hex": "ab" * 32, "refund_height": publisher.getblockcount() + 300,
            "target_atoms": 5_000_000, "display_name": "Sealed model"})
        assert_equal(self.releases(publisher), [("Sealed model", "FUNDING", True)])

        self.log.info("Remove the card and host the same file again while the release is running")
        publisher.removemodelsearchrecord(hosted["model_id"])
        assert_equal(self.releases(publisher), [])
        assert_equal(publisher.hostmodel(path)["search_published"], True)
        self.log.info("Publish a new card by hand")
        publisher.publishmodelsearchrecord(hosted["model_id"], {"display_name": "Sealed model"})
        assert_equal(self.releases(publisher), [("Sealed model", "FUNDING", True)])

        self.log.info("Host it once more")
        assert_equal(publisher.hostmodel(path)["search_published"], True)
        assert_equal(self.releases(publisher), [("Sealed model", "FUNDING", True)])

        self.log.info("A node that joins now still finds the release and can fund it")
        self.start_node(1)
        self.wait_until(lambda: self.releases(self.nodes[1]) == [("Sealed model", "FUNDING", True)], timeout=30)
        fundable = self.nodes[1].getfundablemodels({})["results"]
        assert_equal([(e["model_id"], e["release"]["release_id"]) for e in fundable],
                     [(hosted["model_id"], release["release_id"])])


if __name__ == '__main__':
    ModelnetRehostReleaseTest(__file__).main()
