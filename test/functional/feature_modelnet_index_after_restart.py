#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Test that the search index and the aliases answer right after a restart.

Each read below is the first call that needs the index after its own restart:
another call may load the index and hide that the read did not.
"""

import json
import struct
from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

ALIAS = "my-model"


class ModelnetIndexAfterRestartTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-modelhost=0", "-modellandiscovery=0", "-modelstorage=64MiB"]]

    def wait_for_helper(self):
        self.wait_until(lambda: self.nodes[0].getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)

    def run_test(self):
        node = self.nodes[0]
        self.wait_for_helper()
        source = Path(self.options.tmpdir) / "model"
        source.mkdir()
        header = json.dumps({"w": {"dtype": "F32", "shape": [16], "data_offsets": [0, 64]}}).encode()
        (source / "model.safetensors").write_bytes(struct.pack("<Q", len(header)) + header + bytes(64))
        model = node.hostmodel(str(source))["model_id"]
        node.setmodelalias(model, ALIAS)

        reads = {
            "showmodel": lambda: node.showmodel(ALIAS)["model_id"],
            "getmodelaliases": lambda: [a["model_id"] for a in node.getmodelaliases()["aliases"]],
            "listmodels": lambda: [m["aliases"] for m in node.listmodels()["models"]],
            "exportmodelindex": lambda: [r["model_id"] for r in node.exportmodelindex()["records"]],
        }
        before = {name: read() for name, read in reads.items()}
        assert_equal(before["showmodel"], model)
        assert_equal(before["getmodelaliases"], [model])
        assert_equal(before["exportmodelindex"], [model])

        for name, read in reads.items():
            self.log.info(f"{name} is the first call after a restart")
            self.restart_node(0)
            self.wait_for_helper()
            assert_equal(read(), before[name])


if __name__ == '__main__':
    ModelnetIndexAfterRestartTest(__file__).main()
