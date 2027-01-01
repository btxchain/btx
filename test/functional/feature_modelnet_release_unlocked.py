#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Other nodes see that a release is unlocked, and can download the model.

claimmodelrelease with the secret marked the release as public on the
publisher's node only. Other nodes still listed it as FUNDING and offered
FUND_RELEASE, and the publisher did not serve the model again, so its btx://
address stayed unavailable.
"""
import json
import os
import struct

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port

SECRET = "ab" * 32


def write_safetensors(path, size, tag):
    hdr = json.dumps({"__metadata__": {"format": "pt", "case": tag},
                      "w": {"dtype": "U8", "shape": [size], "data_offsets": [0, size]}}).encode()
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(hdr)) + hdr + tag.encode().ljust(size, b"."))


class ModelnetReleaseUnlockedTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.publisher = f"127.0.0.1:{p2p_port(8)}"
        other = ["-modelnet=1", "-modelbind=off", f"-modelpeer={self.publisher}", "-modelfollowpeers=0"]
        self.extra_args = [["-modelnet=1", f"-modelbind={self.publisher}", "-modelhost=1"], other, other]
        self.rpc_timeout = 240

    def setup_network(self):
        self.setup_nodes()

    def card(self, node, scope="NETWORK"):
        cards = [c for c in node.searchmodels({"text": "Sealed", "scope": scope})["results"] if c["model_id"] == self.model_id]
        assert_equal(len(cards), 1)
        return cards[0]["release"]

    def held(self, node, model_id):
        return any(m["model_id"] == model_id and m["complete"] for m in node.listmodels()["models"])

    def run_test(self):
        publisher, reader, late = self.nodes
        path = os.path.join(publisher.datadir_path, "sealed.safetensors")
        write_safetensors(path, 4096, "sealed")
        hosted = publisher.hostmodel(path)
        self.model_id = hosted["model_id"]
        release_id = publisher.createmodelrelease({
            "uri": hosted["uri"], "secret32_hex": SECRET, "refund_height": publisher.getblockcount() + 300,
            "target_atoms": 5_000_000, "display_name": "Sealed model"})["release_id"]

        self.log.info("While it is sealed, another node is offered to fund it")
        self.wait_until(lambda: self.card(reader)["state"] == "FUNDING")
        assert "FUND_RELEASE" in self.card(reader)["actions"]
        assert_equal(len(reader.getfundablemodels({})["results"]), 1)
        assert_equal(reader.getmodelrelease(release_id)["campaigns"][0]["lifecycle_state"], "FUNDING")

        self.log.info("After the reveal, both a node that knew the release and one that did not see it as public")
        claim = publisher.claimmodelrelease(release_id, SECRET)
        assert_equal(claim["lifecycle_state"], "PUBLIC_RELEASED")
        assert "publish_error" not in claim
        for node in (reader, late):
            release = self.card(node)
            assert_equal(release["state"], "PUBLIC_RELEASED")
            assert "FUND_RELEASE" not in release["actions"]
            assert "DOWNLOAD" in release["actions"]
            assert_equal(node.getfundablemodels({})["results"], [])
            assert_equal(node.getmodelrelease(release_id)["campaigns"][0]["lifecycle_state"], "PUBLIC_RELEASED")
            assert_equal([c["model_id"] for c in node.getrecentlyunlockedmodels({})["results"]].count(self.model_id), 2)
            unlocked = node.getmodelfeed({"mode": "JUST_UNLOCKED"})["items"]
            assert_equal(sorted(i["event_type"] for i in unlocked), ["MODEL_UNLOCKED", "RELEASE_SECRET_DISCLOSED"])

        self.log.info("Its address can be downloaded")
        late.getmodel(self.model_id, "FREE_ONLY")
        self.wait_until(lambda: self.held(late, self.model_id), timeout=60)

        self.log.info("A second claim changes nothing, and the state outlives a restart")
        sequence = self.sequence(publisher)
        publisher.claimmodelrelease(release_id, SECRET)
        assert_equal(self.sequence(publisher), sequence)
        self.restart_node(0)
        assert_equal(self.card(publisher, "LOCAL")["state"], "PUBLIC_RELEASED")
        assert_equal(self.sequence(publisher), sequence)

    def sequence(self, node):
        return [r for r in node.exportmodelindex()["records"] if r["model_id"] == self.model_id][0]["metadata_sequence"]


if __name__ == '__main__':
    ModelnetReleaseUnlockedTest(__file__).main()
