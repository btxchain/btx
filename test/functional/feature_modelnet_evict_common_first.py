#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""When the model storage is full, a model that many nodes offer goes first.

doc/modelnet/propagation.md: unpinned common replicas (many observed sources)
go first, rare seeded copies rank higher. The rare model here is the older
download, so the order of arrival alone would remove it.
"""

from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port

# Free ports next to the P2P ports of the nodes in this test.
FIRST_MODEL_PORT_NODE = 5
HOSTS = 3
MODEL_BYTES = 2 << 20


class ModelNetEvictCommonFirstTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = HOSTS + 1
        self.setup_clean_chain = True

    def setup_network(self):
        addresses = [f"127.0.0.1:{p2p_port(FIRST_MODEL_PORT_NODE + i)}" for i in range(HOSTS)]
        common = ["-modellandiscovery=0", "-modelfollowpeers=0", "-disablewallet=1"]
        self.extra_args = [[*common, "-modelhost=1", f"-modelbind={address}"] for address in addresses]
        self.extra_args.append([*common, "-modelbind=0", "-modelstorage=5MB", *(f"-modelpeer={address}" for address in addresses)])
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_nodes()
        for node in self.nodes:
            self.wait_until(lambda: node.getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)

    def host(self, nodes, name):
        path = Path(self.options.tmpdir) / f"{name}.safetensors"
        if not path.exists():
            size = str(MODEL_BYTES).encode()
            header = b'{"t":{"dtype":"U8","shape":[' + size + b'],"data_offsets":[0,' + size + b']}}'
            path.write_bytes(len(header).to_bytes(8, "little") + header + name.encode().ljust(16, b"-") * (MODEL_BYTES // 16))
        model_id, = {node.hostmodel(str(path))["model_id"] for node in nodes}
        return model_id

    def held(self):
        return {m["model_id"] for m in self.nodes[-1].listmodels()["models"] if m.get("complete")}

    def fetch(self, model_id):
        self.nodes[-1].getmodel(model_id, "FREE_ONLY")
        self.wait_until(lambda: model_id in self.held(), timeout=60)

    def offers(self, model_id):
        """Hosts whose offer of the model this node has seen."""
        peers = self.nodes[-1].getmodelnetworkinfo()["native_participation"]["peer_observations"]
        return sum(model_id in peer["advertised_models"] for peer in peers)

    def run_test(self):
        hosts, user = self.nodes[:HOSTS], self.nodes[-1]
        rare = self.host(hosts[:1], "rare")
        common = self.host(hosts, "common")
        self.fetch(rare)
        self.fetch(common)
        self.wait_until(lambda: (self.offers(rare), self.offers(common)) == (1, HOSTS), timeout=60)
        # One more round, so that the observation above has been counted.
        seen = {p["endpoint"]: p["observed_at_ms"] for p in user.getmodelnetworkinfo()["native_participation"]["peer_observations"]}
        self.wait_until(lambda: all(p["observed_at_ms"] > seen[p["endpoint"]] for p in user.getmodelnetworkinfo()["native_participation"]["peer_observations"]), timeout=60)

        self.log.info("A third model needs room: the common one makes way")
        another = self.host(hosts[:1], "another")
        self.fetch(another)
        assert_equal(self.held(), {rare, another})

        self.log.info("This node's own copy counts as a source")
        self.wait_until(lambda: {m["model_id"]: m["observed_sources"] for m in user.listmodels()["models"]} == {rare: 2, another: 2}, timeout=60)


if __name__ == "__main__":
    ModelNetEvictCommonFirstTest(__file__).main()
