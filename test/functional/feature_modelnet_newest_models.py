#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""The newest models come first where the newest models are asked for.

No card had a publication time, so NEWEST, OLDEST, getnewmodels and
browsemodels all returned the same order, that of the model ids. The time of
the last change was missing too, so updated_after matched no card.
"""
import json
import os
import struct
import time

from feature_modelnet_bounty_lifecycle import sample_terms
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than, p2p_port


def write_safetensors(path, tag):
    hdr = json.dumps({"__metadata__": {"format": "pt", "case": tag},
                      "w": {"dtype": "U8", "shape": [64], "data_offsets": [0, 64]}}).encode()
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(hdr)) + hdr + tag.encode().ljust(64, b"."))


class ModelnetNewestModelsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.publisher = f"127.0.0.1:{p2p_port(8)}"
        self.extra_args = [
            ["-modelnet=1", f"-modelbind={self.publisher}", "-modelhost=1"],
            ["-modelnet=1", "-modelbind=off", f"-modelpeer={self.publisher}"],
        ]
        self.rpc_timeout = 240

    def setup_network(self):
        self.setup_nodes()

    def host(self, name):
        node = self.nodes[0]
        path = os.path.join(node.datadir_path, f"{name}.safetensors")
        write_safetensors(path, name)
        time.sleep(0.05)  # the time has millisecond steps
        return node.hostmodel(path)["model_id"]

    def order(self, node, sort, **filters):
        query = {"text": "", "scope": "NETWORK", "sort": sort, "filters": filters}
        return [c["model_id"] for c in node.searchmodels(query)["results"]]

    def publish_bounty(self, title):
        time.sleep(0.05)
        draft = self.nodes[0].createbountydraft({"terms": {**sample_terms(["ab" * 1312, "cd" * 1312]), "title": title}})
        answer = self.nodes[0].publishbounty({"draft_id": draft["draft_id"]})
        assert "publish_error" not in answer
        return answer["bounty_id"]

    def run_test(self):
        publisher, reader = self.nodes
        self.log.info("Models hosted one after the other are listed by their time, here and on another node")
        hosted = [self.host(f"model{n}") for n in range(6)]
        assert sorted(hosted) != hosted and sorted(hosted) != hosted[::-1]
        self.wait_until(lambda: sorted(self.order(reader, "NAME")) == sorted(hosted), timeout=60)
        for node in self.nodes:
            assert_equal(self.order(node, "NEWEST"), hosted[::-1])
            assert_equal(self.order(node, "OLDEST"), hosted)
            assert_equal([c["model_id"] for c in node.getnewmodels({})["results"]], hosted[::-1])

        self.log.info("A new version of a card keeps its place and says when it was changed")
        before = publisher.getmodelsearchrecord(hosted[0])
        publisher.updatemodelsearchrecord(hosted[0], {"description": "changed"})
        publisher.publishmodelsearchrecord(hosted[1], {"display_name": "replaced"})
        publisher.hostmodel(os.path.join(publisher.datadir_path, "model2.safetensors"))
        after = publisher.getmodelsearchrecord(hosted[0])
        assert_equal(after["published_at"], before["published_at"])
        assert_greater_than(after["updated_at"], before["updated_at"])
        assert_equal(self.order(publisher, "NEWEST"), hosted[::-1])

        self.log.info("An index reader gets the cards changed since its last visit")
        changed = publisher.listmodelsearchrecords({"updated_after": after["updated_at"]})["records"]
        assert_equal(sorted(r["model_id"] for r in changed), sorted(hosted[:3]))

        self.log.info("A given time is kept, a release counts from when it was made")
        publisher.publishmodelsearchrecord(hosted[5], {"display_name": "old", "published_at": 1000})
        assert_equal(self.order(publisher, "OLDEST")[0], hosted[5])
        publisher.createmodelrelease({
            "uri": publisher.getmodelsearchrecord(hosted[0])["uri"], "secret32_hex": "ab" * 32,
            "refund_height": 300, "target_atoms": 5_000_000, "display_name": "release"})
        # The publisher also lists the encrypted copy it made.
        assert_equal([m for m in self.order(publisher, "NEWEST") if m in hosted][0], hosted[0])

        self.log.info("Bounties too, and publishing the same terms again changes nothing")
        bounties = [self.publish_bounty(f"bounty{n}") for n in range(5)]
        first = publisher.getmodelsearchrecord(bounties[0])
        assert_equal(self.publish_bounty("bounty0"), bounties[0])
        assert_equal(publisher.getmodelsearchrecord(bounties[0]), first)
        for node in self.nodes:
            assert_equal(self.order(node, "NEWEST", object_kind="BOUNTY"), bounties[::-1])

        self.log.info("The order outlives a restart")
        # Bounties are left out: whether they are still listed after a restart
        # is not decided by the order.
        expected = [m for m in self.order(publisher, "NEWEST") if m not in bounties]
        assert_equal([m for m in expected if m in hosted], [hosted[0], *hosted[4:0:-1], hosted[5]])
        self.restart_node(0)
        assert_equal([m for m in self.order(publisher, "NEWEST") if m not in bounties], expected)


if __name__ == '__main__':
    ModelnetNewestModelsTest(__file__).main()
