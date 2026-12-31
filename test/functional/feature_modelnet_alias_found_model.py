#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""setmodelalias names a model that was found on the network.

doc/modelnet/first-run.md gives a found model an alias and then retrieves it by
that name. The card of such a model is signed by its publisher, and
setmodelalias refused with "publisher identity is not the signer". The alias now
stays on this node, and the publisher's card is not touched.
"""
import json
import os
import struct

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, p2p_port


def write_model(path):
    header = json.dumps({"w": {"dtype": "U8", "shape": [64], "data_offsets": [0, 64]}}).encode()
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(header)) + header + b"alias".ljust(64, b"."))


class ModelAliasFoundModelTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        peer = f"127.0.0.1:{p2p_port(8)}"
        self.extra_args = [
            ["-modelnet=1", "-modellandiscovery=0", f"-modelbind={peer}", "-modelhost=1", "-disablewallet=1"],
            ["-modelnet=1", "-modellandiscovery=0", "-modelbind=off", f"-modelpeer={peer}", "-modelhost=0",
             "-disablewallet=1"],
        ]

    def setup_network(self):
        self.setup_nodes()
        for node in self.nodes:
            self.wait_for_helper(node)

    def wait_for_helper(self, node):
        self.wait_until(lambda: node.getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)

    def names(self, node, *args):
        """The aliases getmodelaliases lists, as (alias, provenance)."""
        return [(row["alias"], row["provenance"]) for row in node.getmodelaliases(*args)["aliases"]]

    def find(self, node, model_id):
        query = {"text": "Published name", "scope": "NETWORK"}
        self.wait_until(lambda: model_id in [row["model_id"] for row in node.searchmodels(query)["results"]], timeout=60)

    def run_test(self):
        publisher, user = self.nodes
        path = os.path.join(self.options.tmpdir, "model.safetensors")
        write_model(path)
        model_id = publisher.hostmodel(path)["model_id"]
        publisher.updatemodelsearchrecord(model_id, {"display_name": "Published name"})
        publisher.setmodelalias(model_id, "their-name")
        self.find(user, model_id)

        self.log.info("Name the found model and retrieve it by that name")
        answer = user.setmodelalias(model_id, "my-model")
        assert_equal(answer["model_id"], model_id)
        assert_equal(answer["signed_metadata"], False)
        assert_equal(answer["local_only"], True)
        both = [("my-model", "local"), ("their-name", "publisher_metadata")]
        assert_equal(self.names(user), both)
        assert_equal(self.names(user, "my-model"), both)
        user.getmodel("my-model", "FREE_ONLY")
        self.wait_until(lambda: any(row["model_id"] == model_id and row["bytes_verified"]
                                    for row in user.listmodels()["models"]), timeout=60)
        shown = user.showmodel("My-Model")
        assert_equal((shown["model_id"], shown["name"], shown["aliases"]), (model_id, "my-model", ["my-model", "their-name"]))
        row = next(row for row in user.listmodels()["models"] if row["model_id"] == model_id)
        assert_equal(row["aliases"], ["my-model", "their-name"])

        self.log.info("The card is still the publisher's and does not show the local name")
        card, own = user.getmodelsearchrecord(model_id), publisher.getmodelsearchrecord(model_id)
        assert_equal(card["publisher_identity"], own["publisher_identity"])
        assert_equal(card["metadata_sequence"], own["metadata_sequence"])
        assert_equal(card["aliases"], ["their-name"])
        assert "my-model" not in json.dumps(user.getmodelsharecard(model_id))
        assert "my-model" not in json.dumps(user.exportmodelindex())

        self.log.info("The name stays when the publisher changes the card and after a restart")
        publisher.updatemodelsearchrecord(model_id, {"short_description": "changed"})
        newest = publisher.getmodelsearchrecord(model_id)["metadata_sequence"]

        def updated():
            user.searchmodels({"text": "Published name", "scope": "NETWORK"})
            return user.getmodelsearchrecord(model_id)["metadata_sequence"] == newest
        self.wait_until(updated, timeout=60)
        assert_equal(user.showmodel("my-model")["model_id"], model_id)
        self.restart_node(1)
        self.wait_for_helper(user)
        assert_equal(user.showmodel("my-model")["model_id"], model_id)

        self.log.info("Remove it again; the publisher's alias cannot be removed here")
        assert_equal(user.removemodelalias(model_id, "my-model")["removed"], "my-model")
        assert_equal(self.names(user), both[1:])
        assert_raises_rpc_error(-8, "unknown id or alias", user.showmodel, "my-model")
        assert_raises_rpc_error(-8, "publisher identity is not the signer", user.removemodelalias, model_id, "their-name")

        self.log.info("The publisher's own aliases work as before")
        assert_equal(self.names(publisher), both[1:])
        assert "local_only" not in publisher.setmodelalias(model_id, "second")
        assert_equal(publisher.getmodelsearchrecord(model_id)["aliases"], ["their-name", "second"])


if __name__ == '__main__':
    ModelAliasFoundModelTest(__file__).main()
