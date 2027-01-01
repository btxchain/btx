#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""setmodelmirror keep_latest protects models when the storage is full.

A download removes models that are not pinned to make room for itself. With
keep_latest N the latest N models of the publisher have to stay.
"""

from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port

# Free ports next to the P2P ports of the nodes in this test.
MODEL_PORT_NODE = 5
MIB = 1024 * 1024


class ModelNetMirrorKeepTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True

    def setup_network(self):
        hosts = [f"127.0.0.1:{p2p_port(MODEL_PORT_NODE + i)}" for i in range(2)]
        common = ["-modellandiscovery=0", "-disablewallet=1"]
        self.extra_args = [
            [*common, "-modelhost=1", f"-modelbind={hosts[0]}"],
            [*common, "-modelhost=1", f"-modelbind={hosts[1]}"],
            [*common, "-modelhost=0", *(f"-modelpeer={host}" for host in hosts), "-modelfollowpeers=0", "-modelstorage=10MB"],
        ]
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_nodes()
        for node in self.nodes:
            self.wait_until(lambda: node.getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)

    def host(self, node, name, mib):
        """Host a model of mib MiB and return its id."""
        path = Path(self.options.tmpdir) / f"{name}.safetensors"
        header = f'{{"t":{{"dtype":"U8","shape":[{mib * MIB}],"data_offsets":[0,{mib * MIB}]}}}}'.encode()
        path.write_bytes(len(header).to_bytes(8, "little") + header + name.encode().ljust(16, b".") * (mib * MIB // 16))
        return node.hostmodel(str(path))["model_id"]

    def held(self):
        return {model["model_id"] for model in self.nodes[2].listmodels()["models"] if model.get("complete")}

    def fetch(self, model_id):
        """Find the model in the network feed, download it and return its publisher."""
        mirror = self.nodes[2]
        items = mirror.getmodelfeed({"scope": "NETWORK", "mode": "NEWEST"})["items"]
        publisher, = {item["entry"]["publisher"]["id"] for item in items if item["model_id"] == model_id}
        mirror.getmodel(model_id, "FREE_ONLY")
        self.wait_until(lambda: model_id in self.held(), timeout=60)
        return publisher

    def run_test(self):
        followed, other, mirror = self.nodes

        self.log.info("Fill the storage with two models of one publisher and one of another")
        first = self.host(followed, "first", 2)
        publisher = self.fetch(first)
        second = self.host(followed, "second", 2)
        self.fetch(second)
        stranger = self.host(other, "stranger", 2)
        self.fetch(stranger)
        assert_equal(self.held(), {first, second, stranger})

        self.log.info("The mirrored publisher's models stay when a download needs room")
        assert_equal(mirror.setmodelmirror({"publisher_id": publisher, "keep_latest": 2, "idempotency_key": "keep"})["applied"], True)
        large = self.host(other, "large", 5)
        self.fetch(large)
        assert_equal(self.held(), {first, second, large})

        self.log.info("Also after a restart")
        self.restart_node(2, self.extra_args[2])
        self.wait_until(lambda: mirror.getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)
        another = self.host(other, "another", 4)
        self.fetch(another)
        assert_equal(self.held(), {first, second, another})

        self.log.info("A newer model of the publisher takes the place of its oldest one")
        mirror.pinmodel(another)
        third = self.host(followed, "third", 2)
        self.fetch(third)
        assert_equal(self.held(), {second, third, another})

        self.log.info("With only kept and pinned models left, a download is refused")
        last = self.host(other, "last", 9)
        job_id = mirror.getmodel(last, "FREE_ONLY")["job_id"]
        self.wait_until(lambda: mirror.getmodeljob(job_id)["jobs"][0]["status"] == "failed", timeout=60)
        assert_equal(mirror.getmodeljob(job_id)["jobs"][0]["error"], "disk quota")
        assert_equal(self.held(), {second, third, another})

        self.log.info("Without the mirror setting they can be removed again")
        mirror.setmodelmirror({"publisher_id": publisher, "keep_latest": 0, "idempotency_key": "stop"})
        mirror.unpinmodel(another)
        self.fetch(last)
        assert_equal(self.held(), {last})


if __name__ == "__main__":
    ModelNetMirrorKeepTest(__file__).main()
