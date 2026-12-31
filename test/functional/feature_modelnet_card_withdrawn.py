#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""removemodelsearchrecord takes a card back on other nodes too.

The signed withdrawal never left the publisher's node: every other node went on
listing the model, and a card has no expiry. A withdrawal now goes out with the
exchange that spreads the cards, also through a node in between.
"""
import json
import os
import struct

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port


def write_safetensors(path, tag):
    hdr = json.dumps({"__metadata__": {"format": "pt", "case": tag},
                      "w": {"dtype": "U8", "shape": [64], "data_offsets": [0, 64]}}).encode()
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(hdr)) + hdr + tag.encode().ljust(64, b"."))


class ModelnetCardWithdrawnTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        publisher, middle = (f"127.0.0.1:{p2p_port(n)}" for n in (8, 9))
        self.extra_args = [
            ["-modelnet=1", f"-modelbind={publisher}", "-modelhost=1"],
            ["-modelnet=1", f"-modelbind={middle}", f"-modelpeer={publisher}"],
            ["-modelnet=1", "-modelbind=off", f"-modelpeer={middle}"],
        ]
        self.rpc_timeout = 240

    def setup_network(self):
        self.setup_nodes()

    def names(self, node):
        return sorted(c["name"] for c in node.searchmodels({"text": "", "scope": "LOCAL"})["results"])

    def run_test(self):
        publisher = self.nodes[0]
        ids = {}
        for name in ("keep", "withdraw"):
            path = os.path.join(publisher.datadir_path, f"{name}.safetensors")
            write_safetensors(path, name)
            ids[name] = publisher.hostmodel(path)["model_id"]
            publisher.publishmodelsearchrecord(ids[name], {"display_name": f"Model {name}"})

        self.log.info("Both cards reach a peer, and through it a third node")
        for node in self.nodes[1:]:
            self.wait_until(lambda: self.names(node) == ["Model keep", "Model withdraw"], timeout=90)

        self.log.info("After the withdrawal every node drops the card, and only that one")
        assert_equal(publisher.removemodelsearchrecord(ids["withdraw"])["tombstone"], True)
        for node in self.nodes:
            self.wait_until(lambda: self.names(node) == ["Model keep"], timeout=90)

        self.log.info("The withdrawal names no model, and outlives a restart")
        stored = publisher.getmodelsearchrecord(ids["withdraw"])
        assert "Model withdraw" not in json.dumps(stored, default=str)
        self.restart_node(1)
        assert_equal(self.names(self.nodes[1]), ["Model keep"])

        self.log.info("A card that is published again comes back")
        publisher.publishmodelsearchrecord(ids["withdraw"], {"display_name": "Model again"})
        for node in self.nodes:
            self.wait_until(lambda: self.names(node) == ["Model again", "Model keep"], timeout=90)


if __name__ == '__main__':
    ModelnetCardWithdrawnTest(__file__).main()
