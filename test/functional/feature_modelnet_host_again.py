#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""hostmodel serves a model again after unhostmodel or unseedmodel.

hostmodel pins, signs a card and serves the model by default. For a model that
is in the catalog but not served, it has to do the same.
"""

from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port

# A free port next to the P2P ports of the nodes in this test.
MODEL_PORT_NODE = 5


class ModelNetHostAgainTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        address = f"127.0.0.1:{p2p_port(MODEL_PORT_NODE)}"
        self.watched = Path(self.options.tmpdir) / "watched"
        self.watched.mkdir()
        common = ["-modellandiscovery=0", "-disablewallet=1"]
        self.extra_args = [
            [*common, "-modelhost=1", f"-modelbind={address}", f"-modelwatch={self.watched}"],
            [*common, "-modelhost=0", f"-modelpeer={address}", "-modelfollowpeers=0"],
        ]
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_nodes()
        for node in self.nodes:
            self.wait_until(lambda: node.getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)

    def model(self, folder, name):
        path = folder / f"{name}.safetensors"
        header = b'{"t":{"dtype":"U8","shape":[16],"data_offsets":[0,16]}}'
        path.write_bytes(len(header).to_bytes(8, "little") + header + name.encode().ljust(16, b"."))
        return str(path)

    def row(self, model_id):
        row, = [model for model in self.nodes[0].listmodels()["models"] if model["model_id"] == model_id]
        return row["seeded"], row["pinned"]

    def run_test(self):
        host, other = self.nodes
        path = self.model(Path(self.options.tmpdir), "again")

        for stop in ("unhostmodel", "unseedmodel"):
            self.log.info(f"hostmodel, {stop}, hostmodel")
            first = host.hostmodel(path)
            model_id = first["model_id"]
            assert_equal((first["seeded"], first["propagation"]), (True, "demand"))
            getattr(host, stop)(model_id)
            assert_equal(self.row(model_id)[0], False)
            again = host.hostmodel(path)
            assert_equal((again["model_id"], again["seeded"], again["propagation"]), (model_id, True, "demand"))
            assert_equal(self.row(model_id), (True, True))

        self.log.info("Another node can download it")
        other.getmodel(model_id, "FREE_ONLY")
        self.wait_until(lambda: any(m["model_id"] == model_id and m.get("complete") for m in other.listmodels()["models"]), timeout=60)

        self.log.info("With seeding off it is not served")
        host.unhostmodel(model_id)
        host.setmodelpolicy({"seed": "off"})
        assert_equal(host.hostmodel(path)["seeded"], False)
        assert_equal(self.row(model_id), (False, True))
        host.setmodelpolicy({"seed": "auto"})

        self.log.info("A scan of the watched folder does not undo unhostmodel")
        self.model(self.watched, "folder")
        host.scanmodelwatch()
        watched, = [m["model_id"] for m in host.listmodels()["models"] if m["model_id"] != model_id]
        assert_equal(self.row(watched), (True, True))
        host.unhostmodel(watched)
        host.scanmodelwatch()
        assert_equal(self.row(watched)[0], False)


if __name__ == "__main__":
    ModelNetHostAgainTest(__file__).main()
