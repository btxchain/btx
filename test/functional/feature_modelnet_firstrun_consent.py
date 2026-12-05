#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Test that the first-run wizard's saved ModelNet choices apply on later starts.

btx-qt applies the wizard's choices for its first session only and saves them
in <datadir>/modelnet/firstrun.json. A later start with no options must still
use them. An explicit option wins over a saved choice.
"""

import json

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, build_has_modelnet


class ModelNetFirstRunConsentTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_platform_not_posix()
        if not build_has_modelnet(self.config):
            raise SkipTest("btx-modeld missing")

    def write_consent(self, **choices):
        # The file the wizard writes, with its defaults and no payload storage.
        consent = {
            "storage_bytes": 0,
            "storage_mode": "DISABLED",
            "seed": "auto",
            "preserve_rare": False,
            "resource_governor_auto": True,
            "mining_idle": False,
            "participate": True,
            "consented_unix": 1700000000,
        }
        consent.update(choices)
        path = self.nodes[0].chain_path / "modelnet" / "firstrun.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(consent) + "\n", encoding="utf8")

    def run_test(self):
        node = self.nodes[0]

        self.log.info("Without a consent file the defaults apply")
        assert_equal(node.getresourcegovernorinfo()["mode"], "AUTO")
        assert_equal(node.getmininggovernorinfo()["enabled"], False)

        self.log.info("Saved seed, preserve-rare and governor choices survive a restart")
        self.stop_node(0)
        self.write_consent(seed="off", preserve_rare=True, resource_governor_auto=False)
        self.start_node(0)
        assert_equal(node.getresourcegovernorinfo()["mode"], "OFF")
        self.wait_until(lambda: node.getmodelnetworkinfo().get("helper_ready") is True, timeout=60)
        info = node.getmodelnetworkinfo()
        assert_equal(info["seed_mode"], "off")
        assert_equal(info["preserve_rare"], True)

        self.log.info("An explicit option wins over the saved choice")
        self.restart_node(0, extra_args=["-resourcegovernor=auto"])
        assert_equal(node.getresourcegovernorinfo()["mode"], "AUTO")

        self.log.info("Saved 'do not participate' keeps ModelNet off and idle-mining consent survives")
        self.stop_node(0)
        self.write_consent(participate=False, mining_idle=True)
        self.start_node(0)
        assert_equal(node.getmodelnetworkinfo()["enabled"], False)
        assert_equal(node.getmininggovernorinfo()["enabled"], True)


if __name__ == '__main__':
    ModelNetFirstRunConsentTest(__file__).main()
