#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Governor and model options with a value that cannot be read stop the start.

They used to fall back without a message: -modeluploadlimit=5MB/s ran without
an upload limit, -miningmaxintensity=high ran with 0, which never mines.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, build_has_modelnet

NUMBERS = ["-miningmaxintensity=high", "-miningmaxintensity=", "-governoridleseconds=never", "-governorcooldownseconds=off"]
MODEL = [
    "-modelstorage=80GG", "-modelstorage=all",
    "-modelstorageautocap=3Gigs", "-modelfreespacereserve=10%",
    "-modeluploadlimit=5MB/s", "-modeluploadlimit=unlimited",
    "-modelseed=on",
]


class UnreadableOptionsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-nomodelnet"]]

    def assert_refused(self, args, option):
        name, value = option.split("=", 1)
        self.log.info(f"  {option}")
        self.nodes[0].assert_start_raises_init_error(
            extra_args=args + [option],
            expected_msg=f"Error: Invalid {name} value '{value}'",
            match=ErrorMatch.PARTIAL_REGEX,
        )

    def run_test(self):
        node = self.nodes[0]
        has_modelnet = build_has_modelnet(self.config)
        self.stop_node(0)

        self.log.info("Values without a number are refused")
        for option in NUMBERS:
            self.assert_refused(["-nomodelnet"], option)

        self.log.info("Values that were read before still are")
        self.restart_node(0, ["-nomodelnet", "-miningmaxintensity=50%", "-governoridleseconds=45", "-governorcooldownseconds=20"])
        policy = node.getresourcegovernorpolicy()
        assert_equal(policy["mining_max_intensity"], 50)
        assert_equal(policy["idle_resume_seconds"], 45)
        assert_equal(policy["cooldown_seconds"], 20)

        self.log.info("Model options do not matter with -nomodelnet")
        self.restart_node(0, ["-nomodelnet"] + ([MODEL[0]] if has_modelnet else []))
        self.stop_node(0)
        if not has_modelnet:
            return

        self.log.info("Model options that cannot be read are refused")
        for option in MODEL:
            self.assert_refused(["-modelnet"], option)

        self.log.info("Documented values, negated and empty options start")
        for options in (
            ["-modelstorage=auto", "-modelstorageautocap=3GiB", "-modelfreespacereserve=5 GiB", "-modeluploadlimit=auto", "-modelseed=manual"],
            ["-modelstorage=0", "-modeluploadlimit=0", "-modelseed=off"],
            ["-nomodelstorage", "-nomodelstorageautocap", "-nomodeluploadlimit", "-nomodelseed"],
            ["-modelstorage=", "-modelstorageautocap=", "-modelfreespacereserve=", "-modeluploadlimit=", "-modelseed="],
        ):
            self.restart_node(0, ["-modelnet", "-modellandiscovery=0", "-modelhost=0"] + options)


if __name__ == '__main__':
    UnreadableOptionsTest(__file__).main()
