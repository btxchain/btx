#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""btxd starts with the btx.conf that the miner setup guides tell users to write."""

from pathlib import Path
import re

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

GUIDES = ("assumeutxo.md", "btx-download-and-go.md", "btx-mining-node-snapshot-runbook.md")
# These name the network or the RPC address, which the test framework sets.
SKIPPED = ("addnode", "dnsseed", "fixedseeds", "listen", "rpcbind", "rpcallowip", "server")


class DocMinerConfigTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def run_test(self):
        doc = Path(self.config["environment"]["SRCDIR"]) / "doc"
        for guide in GUIDES:
            blocks = re.findall(r"```ini\n(.*?)```", (doc / guide).read_text(encoding="utf-8"), re.DOTALL)
            configs = [block for block in blocks if "miningminoutboundpeers=" in block]
            assert_equal(len(configs), 1)
            lines = [line for line in configs[0].splitlines() if line and not line.startswith("#")]
            options = [f"-{line}" for line in lines if line.partition("=")[0] not in SKIPPED]
            assert "-prune=4096" in options, options
            self.log.info(f"{guide}: {' '.join(options)}")
            self.restart_node(0, options)
            assert_equal(self.nodes[0].getblockchaininfo()["pruned"], True)


if __name__ == "__main__":
    DocMinerConfigTest(__file__).main()
