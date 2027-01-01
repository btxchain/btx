#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Downloads nobody asked for leave the free-space reserve of the disk.

With a fixed -modelstorage only the quota limited them, so a node could fill
its own disk, and btxd stops when the disk is full. The reserve in this test is
larger than any disk, so the disk always counts as full.
"""

from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port

# A free port next to the P2P ports of the nodes in this test.
MODEL_PORT_NODE = 5
RESERVE = "-modelfreespacereserve=1000000GiB"
MODEL_BYTES = 1 << 20


class ModelNetFreeSpaceTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 4
        self.setup_clean_chain = True

    def setup_network(self):
        address = f"127.0.0.1:{p2p_port(MODEL_PORT_NODE)}"
        common = ["-modellandiscovery=0", "-disablewallet=1", "-modelstorage=64MiB"]
        user = [*common, "-modelbind=0", f"-modelpeer={address}"]
        self.extra_args = [
            [*common, "-modelhost=1", f"-modelbind={address}"],
            [*user, "-modelfollowpeers=1", RESERVE],
            [*user, "-modelfollowpeers=0", "-modelpreserverare=1", RESERVE],
            # Room enough: the same node without the reserve.
            [*user, "-modelfollowpeers=1", "-modelfreespacereserve=1MiB"],
        ]
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_nodes()
        for node in self.nodes:
            self.wait_until(lambda: node.getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)

    def held(self, node):
        return [m["model_id"] for m in node.listmodels()["models"] if m.get("complete")]

    def rounds(self, node):
        """Time of the last round in which this node saw the model offered."""
        peers = node.getmodelnetworkinfo()["native_participation"]["peer_observations"]
        return max((p["observed_at_ms"] for p in peers if p["advertised_models"]), default=0)

    def run_test(self):
        host, follow, rare, roomy = self.nodes
        path = Path(self.options.tmpdir) / "model.safetensors"
        size = str(MODEL_BYTES).encode()
        header = b'{"t":{"dtype":"U8","shape":[' + size + b'],"data_offsets":[0,' + size + b']}}'
        path.write_bytes(len(header).to_bytes(8, "little") + header + bytes(MODEL_BYTES))
        model_id = host.hostmodel(str(path))["model_id"]

        self.log.info("With room on the disk the offered model is downloaded")
        self.wait_until(lambda: self.held(roomy) == [model_id], timeout=60)

        self.log.info("Without room it is not, neither to follow a peer nor to preserve it")
        for node in (follow, rare):
            for _ in range(3):
                seen = self.rounds(node)
                self.wait_until(lambda: self.rounds(node) > seen, timeout=60)
            assert_equal(self.held(node), [])

        self.log.info("A model the operator asks for is still downloaded")
        follow.getmodel(model_id, "FREE_ONLY")
        self.wait_until(lambda: self.held(follow) == [model_id], timeout=60)


if __name__ == "__main__":
    ModelNetFreeSpaceTest(__file__).main()
