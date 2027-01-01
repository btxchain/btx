#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A new model spreads also from a contact that has many models already.

A node looked at the first 128 models of a contact only. Once it had those, it
never copied a newer one by itself. The list of a contact also ended after
about 170 models, where it reached the size limit of a reply.
"""

from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import p2p_port

FIRST_MODEL_PORT_NODE = 5
MODELS = 220


class ModelNetManyModelsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        contacts = [f"127.0.0.1:{p2p_port(FIRST_MODEL_PORT_NODE + i)}" for i in range(2)]
        common = ["-modellandiscovery=0", "-disablewallet=1", "-modelhost=1"]
        self.extra_args = [
            [*common, f"-modelbind={contacts[0]}", "-modelfollowpeers=0"],
            [*common, f"-modelbind={contacts[1]}", f"-modelpeer={contacts[0]}"],
        ]
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_nodes()
        for node in self.nodes:
            self.wait_until(lambda: node.getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)

    def write_model(self, name):
        path = Path(self.options.tmpdir) / f"{name}.safetensors"
        header = b'{"t":{"dtype":"U8","shape":[16],"data_offsets":[0,16]}}'
        path.write_bytes(len(header).to_bytes(8, "little") + header + name.encode().ljust(16, b"."))
        return str(path)

    def run_test(self):
        host, user = self.nodes
        self.log.info(f"Both nodes have the same {MODELS} models")
        for i in range(MODELS):
            path = self.write_model(f"model-{i}")
            # The second node first, or it could be copying the model already.
            assert user.hostmodel(path)["model_id"] == host.hostmodel(path)["model_id"]

        self.log.info("The next model of the contact is copied like any other")
        model_id = host.hostmodel(self.write_model("new"))["model_id"]
        self.wait_until(lambda: any(m["model_id"] == model_id and m.get("complete") for m in user.listmodels()["models"]), timeout=45)


if __name__ == "__main__":
    ModelNetManyModelsTest(__file__).main()
