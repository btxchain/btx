#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Test getresourcegovernorinfo under -rpcdoccheck.

The test framework starts every node with -rpcdoccheck=1, as a debug build
does by default. The call must answer instead of failing the result-doc check.
"""

import platform

from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_greater_than


class ResourceGovernorInfoTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-nomodelnet", "-modellandiscovery=0"]]

    def run_test(self):
        node = self.nodes[0]

        self.log.info("getresourcegovernorinfo answers under -rpcdoccheck")
        info = node.getresourcegovernorinfo()
        assert_equal(info["schema_version"], 1)
        assert_equal(info["mode"], "AUTO")
        assert_equal(info["enabled"], True)

        if platform.system() in ("Darwin", "Linux"):
            self.log.info("The load and the memory of this computer are measured")
            self.wait_until(lambda: node.getresourcegovernorinfo()["cpu"]["load"] >= 0)
            info = node.getresourcegovernorinfo()
            assert_greater_than(101, info["cpu"]["load"])
            assert info["cpu"]["pressure_state"] in ("OK", "HIGH"), info["cpu"]
            assert_greater_than(info["memory"]["available_bytes"], 0)
            assert info["memory"]["pressure_state"] in ("OK", "HIGH", "CRITICAL"), info["memory"]

        self.log.info("The documented fields follow the mode")
        node.setresourcegovernormode("OFF")
        info = node.getresourcegovernorinfo()
        assert_equal(info["mode"], "OFF")
        assert_equal(info["enabled"], False)

        self.log.info("A mode set by RPC is kept over a restart")
        for mode in ("ECO", "OFF"):
            reply = node.setresourcegovernormode(mode)
            self.restart_node(0)
            assert_equal(node.getresourcegovernorinfo()["mode"], mode)
            assert_equal(reply, {"mode": mode, "persisted": True})

        self.log.info("The command line goes before the saved mode, and does not change it")
        self.restart_node(0, extra_args=self.extra_args[0] + ["-resourcegovernor=balanced"])
        assert_equal(node.getresourcegovernorinfo()["mode"], "BALANCED")
        self.restart_node(0)
        assert_equal(node.getresourcegovernorinfo()["mode"], "OFF")

        self.log.info("Without settings.json the reply says that the mode is not saved")
        self.restart_node(0, extra_args=self.extra_args[0] + ["-nosettings"])
        assert_equal(node.setresourcegovernormode("ECO"), {"mode": "ECO", "persisted": False})
        assert_equal(node.getresourcegovernorinfo()["mode"], "ECO")
        self.restart_node(0)
        assert_equal(node.getresourcegovernorinfo()["mode"], "OFF")
        assert_equal(node.setresourcegovernormode("AUTO"), {"mode": "AUTO", "persisted": True})

        self.log.info("The startup option takes the documented modes and refuses anything else")
        self.restart_node(0, extra_args=self.extra_args[0] + ["-resourcegovernor=off"])
        assert_equal(node.getresourcegovernorinfo()["mode"], "OFF")
        self.stop_node(0)
        for bad in ("-resourcegovernor=of", "-noresourcegovernor"):
            node.assert_start_raises_init_error(
                extra_args=self.extra_args[0] + [bad],
                expected_msg="Error: Invalid -resourcegovernor value",
                match=ErrorMatch.PARTIAL_REGEX,
            )
        self.start_node(0)


if __name__ == '__main__':
    ResourceGovernorInfoTest(__file__).main()
