#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A release past its refund height is no longer offered for funding.

The helper did not know the height of the chain, so an unfunded campaign stayed
FUNDING for good on every node: getfundablemodels listed it and its card offered
FUND_RELEASE, although the wallet refuses such a funding.
"""
import json
import os
import struct

from test_framework.address import ADDRESS_BCRT1_UNSPENDABLE
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port


def write_safetensors(path, tag):
    hdr = json.dumps({"__metadata__": {"format": "pt", "case": tag},
                      "w": {"dtype": "U8", "shape": [64], "data_offsets": [0, 64]}}).encode()
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(hdr)) + hdr + tag.encode().ljust(64, b"."))


class ModelnetReleaseExpiredTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.publisher = f"127.0.0.1:{p2p_port(8)}"
        self.extra_args = [
            ["-modelnet=1", f"-modelbind={self.publisher}", "-modelhost=1"],
            ["-modelnet=1", "-modelbind=off", f"-modelpeer={self.publisher}"],
        ]
        self.rpc_timeout = 240

    def releases(self, node):
        """State and offered actions by name, from a search."""
        cards = node.searchmodels({"text": "Sealed", "scope": "NETWORK"})["results"]
        return {c["name"]: (c["release"]["state"], "FUND_RELEASE" in c["release"]["actions"]) for c in cards}

    def fundable(self, node):
        return sorted(e["model_id"] for e in node.getfundablemodels({})["results"])

    def run_test(self):
        publisher = self.nodes[0]
        ids = {}
        for name, blocks in (("Sealed short", 20), ("Sealed long", 200)):
            path = os.path.join(publisher.datadir_path, f"{name[7:]}.safetensors")
            write_safetensors(path, name)
            hosted = publisher.hostmodel(path)
            ids[name] = hosted["model_id"]
            publisher.createmodelrelease({
                "uri": hosted["uri"], "secret32_hex": "ab" * 32, "refund_height": publisher.getblockcount() + blocks,
                "target_atoms": 5_000_000, "display_name": name})

        self.log.info("Before the refund height both nodes offer to fund both")
        self.generatetoaddress(publisher, 19, ADDRESS_BCRT1_UNSPENDABLE)
        for node in self.nodes:
            self.wait_until(lambda: self.releases(node) == {
                "Sealed short": ("FUNDING", True), "Sealed long": ("FUNDING", True)}, timeout=60)
            assert_equal(self.fundable(node), sorted(ids.values()))

        self.log.info("From the refund height on only the other one is offered")
        self.generatetoaddress(publisher, 1, ADDRESS_BCRT1_UNSPENDABLE)
        for node in self.nodes:
            assert_equal(self.releases(node), {
                "Sealed short": ("RELEASE_EXPIRED", False), "Sealed long": ("FUNDING", True)})
            assert_equal(self.fundable(node), [ids["Sealed long"]])

        self.log.info("Also after a restart, and open again if the chain goes back")
        self.restart_node(1, extra_args=self.extra_args[1])
        assert_equal(self.releases(self.nodes[1])["Sealed short"], ("RELEASE_EXPIRED", False))
        self.nodes[1].invalidateblock(self.nodes[1].getbestblockhash())
        assert_equal(self.releases(self.nodes[1])["Sealed short"], ("FUNDING", True))


if __name__ == '__main__':
    ModelnetReleaseExpiredTest(__file__).main()
