#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""btxd reports why its model helper cannot start or cannot listen.

The helper writes the reason to stderr, which goes nowhere with -daemon. It
must be in debug.log, and in getmodelnetworkinfo when the helper is down.
"""

import socket
from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, build_has_modelnet


class ModelnetHelperLogTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-modelhost=0", "-modellandiscovery=0", "-modelstorage=8MiB"]]

    def skip_test_if_missing_module(self):
        if not build_has_modelnet(self.config):
            raise SkipTest("this build has no btx-modeld")

    def stop_and_check_stderr(self, reason):
        """The messages also stay on stderr, once for each helper btxd started."""
        node = self.nodes[0]
        node.stop()
        self.wait_until(lambda: node.process.poll() is not None)
        written = Path(node.stderr.name).read_text(encoding="utf8").strip()
        assert reason in written, written
        node.wait_until_stopped(expected_stderr=written)

    def run_test(self):
        node = self.nodes[0]
        self.stop_node(0)

        self.log.info("The model port is taken: the node says so and the helper keeps answering")
        with socket.socket() as taken:
            taken.bind(("127.0.0.1", 0))
            taken.listen()
            bind = f"127.0.0.1:{taken.getsockname()[1]}"
            with node.assert_debug_log([f"model helper: btx-modeld: PQ1 bind {bind} failed"], timeout=60):
                self.start_node(0, self.extra_args[0] + [f"-modelbind={bind}"])
            self.wait_until(lambda: node.getmodelnetworkinfo()["helper_ready"], timeout=60)
            assert_equal(node.getmodelnetworkinfo()["error"], "")
            self.stop_and_check_stderr("PQ1 bind")

        self.log.info("The helper cannot start: log and getmodelnetworkinfo give the reason")
        manifest = self.nodes[0].datadir_path / "no-such-manifest.json"
        with node.assert_debug_log(["model helper: model subsystem fail-closed: "], timeout=60):
            self.start_node(0, self.extra_args[0] + [f"-modelcryptomanifest={manifest}"])
        self.wait_until(lambda: "model subsystem fail-closed: " in node.getmodelnetworkinfo()["error"], timeout=60)
        info = node.getmodelnetworkinfo()
        assert info["error"].startswith("helper exited with code "), info
        assert_equal(info["helper_ready"], False)
        assert_equal(node.getblockcount(), 0)
        self.stop_and_check_stderr("fail-closed")

        self.log.info("-modelnetrequired names the reason as well")
        node.assert_start_raises_init_error(
            extra_args=self.extra_args[0] + [f"-modelcryptomanifest={manifest}", "-modelnetrequired"],
            expected_msg="model subsystem fail-closed: ",
            match=ErrorMatch.PARTIAL_REGEX,
        )


if __name__ == '__main__':
    ModelnetHelperLogTest(__file__).main()
