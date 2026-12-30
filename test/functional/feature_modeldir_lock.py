#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Test that one model directory has one btx-modeld and one btx-capabilityd.

Two btxd that share one -modeldir, for example two networks and one model
drive, each start a helper. Both helpers kept their own copy of the catalog,
and the last one to save dropped the models the other one had added.
"""

import json
import os
import struct
import subprocess
import time
from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, unix_socket_path


class ModeldirLockTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        self.setup_nodes()

    def setup_nodes(self):
        self.shared = Path(self.options.tmpdir) / "shared-models"
        args = ["-modelhost=0", "-modellandiscovery=0", "-modelstorage=64MiB", f"-modeldir={self.shared}"]
        self.extra_args = [args, args]
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_node(0)
        self.wait_until(lambda: self.helper_ready(0), timeout=60)
        self.start_node(1)

    def helper_ready(self, i):
        return self.nodes[i].getmodelnetworkinfo().get("owner_helper_pid", 0) > 0

    def write_model(self, name, fill):
        source = Path(self.options.tmpdir) / name
        source.mkdir()
        header = json.dumps({"w": {"dtype": "F32", "shape": [16], "data_offsets": [0, 64]}}).encode()
        (source / "model.safetensors").write_bytes(struct.pack("<Q", len(header)) + header + bytes([fill]) * 64)
        return str(source)

    def models(self, i):
        return {m["model_id"] for m in self.nodes[i].listmodels()["models"]}

    def run_test(self):
        if os.name == "nt":
            raise SkipTest("btxd starts no helper on Windows")
        self.log.info("The second btxd gets no helper on a directory in use")
        first = self.nodes[0].hostmodel(self.write_model("a", 1))["model_id"]
        time.sleep(5)
        assert not self.helper_ready(1)
        assert_equal(self.nodes[1].getblockcount(), 0)
        second = self.nodes[0].hostmodel(self.write_model("b", 2))["model_id"]

        self.log.info("It gets one, with every model, when the first is gone")
        self.stop_node(0)
        self.wait_until(lambda: self.helper_ready(1), timeout=90)
        assert_equal(self.models(1), {first, second})
        # One line for each helper that btxd started and that gave up.
        refused = Path(self.nodes[1].stderr.name).read_text(encoding="utf8").strip()
        for line in refused.splitlines():
            assert "cannot lock" in line, refused
        self.stop_node(1, expected_stderr=refused)

        self.capabilityd()

    def capabilityd(self):
        capd = Path(os.getenv("BTX_CAPABILITYD", Path(self.config["environment"]["BUILDDIR"]) / "bin" / "btx-capabilityd"))
        if not capd.exists():
            self.log.info(f"{capd} not built, skipping that part")
            return
        self.log.info("A second btx-capabilityd leaves the socket of the first alone")
        modeldir = Path(self.options.tmpdir) / "capdir"
        sock = unix_socket_path(Path(self.options.tmpdir) / "cap.sock")
        command = [str(capd), f"-modeldir={modeldir}", f"-capabilitysocket={sock}"]
        running = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.wait_until(sock.exists, timeout=30)
            inode = os.stat(sock).st_ino
            try:
                other = subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=10)
            except subprocess.TimeoutExpired:
                raise AssertionError("a second btx-capabilityd runs on the same directory")
            assert_equal(other.returncode, 2)
            assert "cannot lock" in other.stderr, other.stderr
            assert_equal(os.stat(sock).st_ino, inode)
        finally:
            running.terminate()
            running.wait(timeout=30)


if __name__ == '__main__':
    ModeldirLockTest(__file__).main()
