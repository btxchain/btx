#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""contrib/qos/tc.sh sends marked P2P traffic to the limited class.

The script marks packets with iptables and ip6tables, and a tc filter for the
same protocol sends a mark to a class. Run it with stand-ins for these programs
that record their arguments, and follow every mark to its class.
"""

import os
from pathlib import Path
import shutil
import subprocess

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal

LIMITED_CLASS = "1:11"
PROTOCOLS = {"iptables": "ip", "ip6tables": "ipv6"}


class QosTcTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 0

    def skip_test_if_missing_module(self):
        self.skip_if_platform_not_posix()
        if shutil.which("bash") is None:
            raise SkipTest("bash not found")

    def setup_network(self):
        pass

    def run_script(self):
        bindir = Path(self.options.tmpdir) / "bin"
        bindir.mkdir()
        log = Path(self.options.tmpdir) / "calls"
        for name in ("tc", *PROTOCOLS):
            tool = bindir / name
            tool.write_text(f'#!/bin/sh\necho "{name} $*" >> "{log}"\n', encoding="utf-8")
            tool.chmod(0o755)
        script = Path(self.config["environment"]["SRCDIR"]) / "contrib" / "qos" / "tc.sh"
        env = {**os.environ, "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}"}
        subprocess.run(["bash", str(script)], env=env, check=True)
        return [line.split() for line in log.read_text(encoding="utf-8").splitlines()]

    def run_test(self):
        def value(call, name):
            return call[call.index(name) + 1]

        calls = self.run_script()
        filters = {(value(c, "protocol"), int(value(c, "handle"), 0)): value(c, "classid")
                   for c in calls if c[:3] == ["tc", "filter", "add"]}
        rates = {value(c, "classid"): value(c, "rate") for c in calls if c[:3] == ["tc", "class", "add"]}
        assert rates[LIMITED_CLASS] != rates["1:10"]

        for tool, protocol in PROTOCOLS.items():
            self.log.info("Marks set by %s reach the limited class", tool)
            marks = [c for c in calls if c[0] == tool and "MARK" in c]
            assert_equal([("--dport" in c, "--sport" in c) for c in marks], [(True, False), (False, True)])
            for call in marks:
                assert_equal(filters.get((protocol, int(value(call, "--set-mark"), 0))), LIMITED_CLASS)


if __name__ == "__main__":
    QosTcTest(__file__).main()
