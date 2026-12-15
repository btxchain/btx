#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""The -modelwatch scan must not host a model file that is still being copied.

A copy into the watch folder has its final name while it is being written,
and a GGUF header alone passes the structure check. The background scan
took the partial file on its first pass. It now takes a path only after two
scans at least 5 s apart saw it unchanged, and not while an aria2 control
file sits next to it. An explicit scanmodelwatch call still takes a path at
once.
"""

import os
import struct
import time
from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal

MATMUL_OFF = [
    "-regtestmatmulbindingheight=2147483647",
    "-regtestmatmulproductdigestheight=2147483647",
    "-regtestmatmulv4height=2147483647",
    "-regtestmatmulrequireproductpayload=0",
]
SCAN_S = 5
HEADER = b"GGUF" + struct.pack("<I", 3) + b"\0" * 16


class ModelnetWatchPartialCopyTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def setup_nodes(self):
        self.watch = Path(self.options.tmpdir) / "watch"
        self.watch.mkdir(parents=True, exist_ok=True)
        self.add_nodes(1, extra_args=[[
            "-modelnet=1",
            "-modelbind=off",
            "-modelstorage=8MiB",
            f"-modelwatch={self.watch}",
            *MATMUL_OFF,
        ]])
        self.start_nodes()

    def skip_test_if_missing_module(self):
        self.skip_if_platform_not_posix()
        exeext = self.config["environment"].get("EXEEXT", "")
        builddir = self.config["environment"].get("BUILDDIR")
        if not builddir or not os.path.isfile(os.path.join(builddir, "bin", f"btx-modeld{exeext}")):
            if not os.environ.get("BTXMODELD"):
                raise SkipTest("btx-modeld not found")

    def sizes(self, node):
        return sorted(int(m.get("bytes", -1)) for m in node.listmodels().get("models", []))

    def run_test(self):
        node = self.nodes[0]
        self.wait_until(lambda: node.getmodelnetworkinfo().get("helper_ready"), timeout=60)

        self.log.info("A .gguf that grows for three scan intervals is not hosted while it grows")
        model = self.watch / "copying.gguf"
        with open(model, "wb") as f:
            f.write(HEADER + b"\x11" * 1000)
            f.flush()
            for _ in range(3 * SCAN_S):
                time.sleep(1)
                f.write(b"\x11" * 4000)
                f.flush()
                assert_equal(self.sizes(node), [])
        final = model.stat().st_size

        self.log.info("Once it holds still, the finished file is hosted, and only that")
        self.wait_until(lambda: self.sizes(node) == [final], timeout=6 * SCAN_S)
        time.sleep(2 * SCAN_S)
        assert_equal(self.sizes(node), [final])

        self.log.info("A file next to its aria2 control file waits until that file is gone")
        fetched = self.watch / "fetched.gguf"
        fetched.write_bytes(HEADER + b"\x33" * 9000)
        (self.watch / "fetched.gguf.aria2").write_bytes(b"\0" * 16)
        time.sleep(3 * SCAN_S)
        assert fetched.stat().st_size not in self.sizes(node)
        (self.watch / "fetched.gguf.aria2").unlink()
        self.wait_until(lambda: fetched.stat().st_size in self.sizes(node), timeout=6 * SCAN_S)

        self.log.info("An explicit scanmodelwatch still takes a dropped file at once")
        other = self.watch / "dropped.gguf"
        other.write_bytes(HEADER + b"\x22" * 5000)
        scanned = node.scanmodelwatch()
        assert_equal(scanned["imported_count"], 1)
        assert other.stat().st_size in self.sizes(node)


if __name__ == "__main__":
    ModelnetWatchPartialCopyTest(__file__).main()
