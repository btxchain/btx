#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Models a node downloaded by itself make room for a model of its operator.

A node follows the models of its contacts into its spare storage. Once that was
full, hostmodel and importmodel failed with "disk quota", while getmodel removes
unpinned models to make room.
"""

from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, p2p_port

MIB = 1 << 20
# A free port next to the P2P ports of the nodes in this test.
MODEL_PORT_NODE = 5


class ModelNetOwnModelRoomTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        address = f"127.0.0.1:{p2p_port(MODEL_PORT_NODE)}"
        common = ["-modellandiscovery=0", "-disablewallet=1"]
        self.extra_args = [
            [*common, "-modelhost=1", f"-modelbind={address}"],
            [*common, "-modelbind=0", "-modelstorage=7MB", f"-modelpeer={address}"],
        ]
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_nodes()
        for node in self.nodes:
            self.wait_until(lambda: node.getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)

    def weights(self, name, size=2 * MIB, folder="."):
        path = Path(self.options.tmpdir) / folder / f"{name}.safetensors"
        path.parent.mkdir(exist_ok=True)
        text = str(size).encode()
        header = b'{"t":{"dtype":"U8","shape":[' + text + b'],"data_offsets":[0,' + text + b']}}'
        path.write_bytes(len(header).to_bytes(8, "little") + header + name.encode().ljust(16, b"-") * (size // 16))
        return str(path)

    def held(self):
        return {m["model_id"] for m in self.nodes[1].listmodels()["models"] if m.get("complete")}

    def run_test(self):
        other, user = self.nodes
        followed = {other.hostmodel(self.weights(f"followed{i}"))["model_id"] for i in range(3)}
        self.wait_until(lambda: self.held() == followed, timeout=60)

        self.log.info("A model that is too large even then is refused, and nothing is removed")
        large = self.weights("large", 8 * MIB)
        assert_raises_rpc_error(None, "disk quota", user.hostmodel, large)
        assert_equal(user.previewmodelimport(large)["would_fit"], False)
        assert_equal(self.held(), followed)

        self.log.info("hostmodel removes one followed model for the operator's own")
        path = self.weights("own")
        own = user.hostmodel(path)["model_id"]
        assert own in self.held()
        assert_equal(len(self.held() & followed), 2)

        self.log.info("So do importmodel and the watch folder, and the preview says it")
        imported_path = self.weights("imported")
        preview = user.previewmodelimport(imported_path)
        assert_equal((preview["would_fit"], preview["would_evict"]), (True, True))
        imported = user.importmodel(imported_path)["model_id"]
        assert {own, imported} <= self.held()
        user.pinmodel(imported)
        watched = self.weights("watched", folder="watch")
        result = user.scanmodelwatch(str(Path(watched).parent))
        assert_equal(len(result["imported"]), 1)
        watched = result["imported"][0]["model_id"]
        assert_equal(self.held(), {own, imported, watched})

        self.log.info("Pinned models are not removed")
        more = self.weights("more")
        assert_equal(user.previewmodelimport(more)["would_fit"], False)
        assert_raises_rpc_error(None, "disk quota", user.hostmodel, more)
        assert_equal(self.held(), {own, imported, watched})

        self.log.info("A model is not removed for an import of its own checkout")
        user.unpinmodel(imported)
        checkout = user.exportmodelpath(imported)["path"]
        assert_raises_rpc_error(None, "disk quota", user.hostmodel, checkout)
        assert_equal(self.held(), {own, imported, watched})
        assert Path(checkout).exists()

        self.log.info("With enough room nothing is removed")
        user.removemodel(watched)
        assert_equal(user.previewmodelimport(path)["would_evict"], False)
        user.hostmodel(more)
        assert_equal(len(self.held()), 3)


if __name__ == "__main__":
    ModelNetOwnModelRoomTest(__file__).main()
