#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""btx-security configure leaves the local.json in use alone when it rejects the new one.

It used to write the new file first and check it afterwards, so a file with a
missing field was reported as an error and had already replaced the good one.
Some files the guard refuses to load were reported as configured.
"""
import json
import os
import subprocess
from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal


class SecurityConfigureTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 0

    def setup_network(self):
        pass

    def run_test(self):
        exeext = self.config["environment"]["EXEEXT"]
        tool = Path(os.getenv("BTX_SECURITY", Path(self.config["environment"]["BUILDDIR"]) / "bin" / f"btx-security{exeext}"))
        if not tool.exists():
            raise SkipTest(f"{tool} not built")
        base = Path(self.options.tmpdir).resolve()
        root = base / "security"
        root.mkdir(mode=0o700)
        source = base / "local-new.json"

        def configure(config):
            source.write_text(json.dumps(config), encoding="utf8")
            source.chmod(0o600)
            done = subprocess.run([str(tool), "configure", "--root", str(root), "--local", str(source)],
                                  stdout=subprocess.PIPE, text=True, timeout=60)
            return done.returncode, json.loads(done.stdout)

        good = {"schema": "BTX/SecurityLocal/v1", "workspaces": {}, "packages": {}, "host": "host-a"}
        code, answer = configure(good)
        assert_equal((code, answer["ok"], answer["configured"]), (0, True, True))
        in_use = root / "local.json"
        assert_equal(json.loads(in_use.read_text(encoding="utf8")), good)

        missing = {k: v for k, v in good.items() if k != "packages"}
        for bad, error in (
            (missing, "SEC_MISSING_FIELD"),
            ({**good, "workspaces": []}, "SEC_LOCAL_CONFIG"),
            ({**good, "packages": 7}, "SEC_LOCAL_CONFIG"),
        ):
            code, answer = configure(bad)
            assert_equal((code, answer["ok"], answer.get("error")), (2, False, error))
            assert_equal(json.loads(in_use.read_text(encoding="utf8")), good)

        # A valid new file still replaces the old one.
        code, answer = configure({**good, "host": "host-b"})
        assert_equal((code, answer["configured"]), (0, True))
        assert_equal(json.loads(in_use.read_text(encoding="utf8"))["host"], "host-b")


if __name__ == "__main__":
    SecurityConfigureTest(__file__).main()
