#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A model that cannot be downloaded does not stop all automatic downloads.

A node follows the models of its contacts, one at a time and the smallest
missing one first. When that one failed, it stayed the next choice, and no
other model came, not even from another contact.
"""

from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port

# Free ports next to the P2P ports of the nodes in this test.
FIRST_MODEL_PORT_NODE = 5


class ModelNetFailedDownloadWaitsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True

    def setup_network(self):
        addresses = [f"127.0.0.1:{p2p_port(FIRST_MODEL_PORT_NODE + i)}" for i in range(2)]
        common = ["-modellandiscovery=0", "-disablewallet=1"]
        self.extra_args = [[*common, "-modelhost=1", f"-modelbind={address}"] for address in addresses]
        self.extra_args.append([*common, "-modelbind=0", *(f"-modelpeer={address}" for address in addresses)])
        self.add_nodes(self.num_nodes, self.extra_args)
        for i in range(2):
            self.start_helper(i)

    def start_helper(self, i):
        self.start_node(i)
        self.wait_until(lambda: self.nodes[i].getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)

    def host(self, node, name, size):
        path = Path(self.options.tmpdir) / f"{name}.safetensors"
        text = str(size).encode()
        header = b'{"t":{"dtype":"U8","shape":[' + text + b'],"data_offsets":[0,' + text + b']}}'
        path.write_bytes(len(header).to_bytes(8, "little") + header + name.encode().ljust(16, b"-") * (size // 16))
        return node.hostmodel(str(path))["model_id"]

    def held(self):
        return {m["model_id"] for m in self.nodes[2].listmodels()["models"] if m.get("complete")}

    def run_test(self):
        damaged_host, good_host = self.nodes[:2]
        damaged = self.host(damaged_host, "damaged", 1024)
        good = {self.host(good_host, f"good{i}", 4096 * (i + 1)) for i in range(2)}

        self.log.info("Damage the stored piece of the smallest model")
        artifact = damaged_host.listmodels()["models"][0]["artifact_id"]
        piece, = (p for p in damaged_host.chain_path.rglob("*.piece") if artifact in p.parts)
        intact = piece.read_bytes()
        piece.chmod(0o600)
        piece.write_bytes(intact[:-1] + bytes([intact[-1] ^ 1]))

        self.log.info("The other models are downloaded all the same")
        self.start_helper(2)
        self.wait_until(lambda: self.held() == good, timeout=40)

        self.log.info("The model comes once its host can serve it")
        piece.write_bytes(intact)
        self.wait_until(lambda: self.held() == good | {damaged}, timeout=60)
        assert_equal(len(self.nodes[2].listmodels()["models"]), 3)


if __name__ == "__main__":
    ModelNetFailedDownloadWaitsTest(__file__).main()
