#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Test that btx-modeld runs for a btxd that is pid 1.

btx-modeld stops when the btxd that started it is gone. It took a parent with
pid 1 for that, but in a container without an init btxd itself is pid 1: the
helper then stopped on every start, and the node had no model network.
"""

import os
import shlex
import subprocess
import time
from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal


class HelperOfPid1Test(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-modelhost=0", "-modellandiscovery=0"]]

    def skip_test_if_missing_module(self):
        if os.name == "nt":
            raise SkipTest("btxd starts no helper on Windows")

    def start_helper_below_pid1(self, name, btxd_pid):
        """Start btx-modeld as btxd does, with pid 1 as its parent. Return its pid and its output file."""
        folder = Path(self.options.tmpdir) / name
        folder.mkdir()
        helper = Path(self.nodes[0].binary).with_name("btx-modeld")
        command = shlex.join([str(helper), f"-modeldir={folder / 'models'}", f"-modelrpcsocket={folder / 's'}", "-modelbind=off", "-modelhost=0", "-modelstorage=64MiB"])
        env = {**os.environ, "BTX_HELPER_PARENT_WATCH": "1", "BTX_HELPER_PARENT_PID": str(btxd_pid)}
        # The shell in the middle is gone when btx-modeld starts.
        script = f"(sleep 1; exec {command}) >{shlex.quote(str(folder / 'out'))} 2>&1 & echo $!"
        pid = int(subprocess.check_output(["/bin/sh", "-c", script], env=env, text=True, encoding="utf8", stderr=subprocess.DEVNULL))
        parent = subprocess.run(["ps", "-o", "ppid=", "-p", str(pid)], capture_output=True, text=True, check=False).stdout.strip()
        if parent != "1":
            os.kill(pid, 15)
            raise SkipTest(f"an orphan belongs to process {parent} here, not to pid 1")
        return pid, folder / "out"

    def alive(self, pid):
        return bool(subprocess.run(["ps", "-o", "pid=", "-p", str(pid)], capture_output=True, text=True, check=False).stdout.strip())

    def run_test(self):
        self.log.info("The node has a helper")
        self.wait_until(lambda: self.nodes[0].getmodelnetworkinfo()["helper_ready"], timeout=60)

        self.log.info("A helper whose btxd is pid 1 runs")
        pid, out = self.start_helper_below_pid1("container", 1)
        try:
            self.wait_until(lambda: "ready" in out.read_text() or not self.alive(pid), timeout=60)
            assert "parent already exited" not in out.read_text(), out.read_text()
            time.sleep(2)
            assert self.alive(pid)
        finally:
            if self.alive(pid):
                os.kill(pid, 15)
        self.wait_until(lambda: not self.alive(pid), timeout=60)

        self.log.info("A helper whose btxd is gone stops")
        pid, out = self.start_helper_below_pid1("orphan", self.nodes[0].process.pid)
        self.wait_until(lambda: not self.alive(pid), timeout=60)
        assert_equal(out.read_text().strip(), "btx-modeld: parent already exited")


if __name__ == '__main__':
    HelperOfPid1Test(__file__).main()
