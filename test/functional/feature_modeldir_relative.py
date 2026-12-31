#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A relative -modeldir names one store, whatever folder btxd is started in.

It used to be taken from the start folder, so the models were gone after a
start from elsewhere. It now is a path below the network data directory. A
store that an earlier version left in the start folder is still used there.
"""

import json
import shutil
import struct
from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, build_has_modelnet


class ModeldirRelativeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-modelhost=0", "-modellandiscovery=0", "-modelstorage=64MiB", "-modeldir=models"]]

    def skip_test_if_missing_module(self):
        if not build_has_modelnet(self.config):
            raise SkipTest("this build has no btx-modeld")

    def setup_network(self):
        self.add_nodes(self.num_nodes, self.extra_args)

    def start_in(self, folder):
        self.start_node(0, cwd=folder)
        self.wait_until(lambda: self.nodes[0].getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)

    def local_models(self):
        return [m["model_id"] for m in self.nodes[0].listmodels()["models"]]

    def run_test(self):
        node = self.nodes[0]
        tmp = Path(self.options.tmpdir)
        first, second, old = tmp / "first", tmp / "second", tmp / "old"
        for folder in (first, second, old):
            folder.mkdir()
        source = tmp / "model"
        source.mkdir()
        header = json.dumps({"w": {"dtype": "F32", "shape": [16], "data_offsets": [0, 64]}}).encode()
        (source / "model.safetensors").write_bytes(struct.pack("<Q", len(header)) + header + bytes(64))

        self.log.info("The store is below the data directory and found from another folder")
        self.start_in(first)
        model = node.hostmodel(str(source))["model_id"]
        assert_equal(self.local_models(), [model])
        self.stop_node(0)
        self.start_in(second)
        assert_equal(self.local_models(), [model])
        self.stop_node(0)
        store = node.chain_path / "models"
        assert (store / "catalog.json").is_file()
        for folder in (first, second):
            assert_equal(list(folder.iterdir()), [])

        self.log.info("A store in the start folder stays in use, with a warning that names it")
        shutil.move(store, old / "models")
        self.start_in(old)
        assert_equal(self.local_models(), [model])
        assert not store.exists()
        warning = (f"Warning: Using the model store \"{old / 'models'}\" from the folder btxd was started in. "
                   "From another folder it would not be found: set -modeldir to this full path.")
        self.stop_node(0, expected_stderr=warning)

        self.log.info("Also after a start from another folder in between")
        self.start_in(first)
        assert_equal(self.local_models(), [])
        self.stop_node(0)
        self.start_in(old)
        assert_equal(self.local_models(), [model])
        self.stop_node(0, expected_stderr=warning)

        self.log.info("A store that never held a model has no catalog and stays in use too")
        (old / "models" / "catalog.json").unlink()
        self.start_in(old)
        assert_equal(self.local_models(), [])
        self.stop_node(0, expected_stderr=warning)


if __name__ == '__main__':
    ModeldirRelativeTest(__file__).main()
