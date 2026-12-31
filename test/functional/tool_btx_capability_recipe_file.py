#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""btx-capability must not go on with a recipe file it could not read.

`btx-capability ensure <path.btx>` ignored a missing or damaged file, asked for
a placeholder recipe instead and reported a ready lease with exit status 0.
"""

import json
import os
import subprocess
import time
from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, unix_socket_path

RECIPE = {
    "recipe_kind": "FULL_MODEL",
    "components": [{
        "name": "base",
        "resource": {"kind": "MODEL", "digest48": "b" * 96},
        "role": "BASE",
        "required": True,
    }],
    "readiness_contract": "FULL_REQUIRED_SET",
}


class BtxCapabilityRecipeFileTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 0

    def setup_network(self):
        pass

    def run_test(self):
        if os.name == "nt":
            raise SkipTest("unix socket only")
        bindir = Path(self.config["environment"]["BUILDDIR"]) / "bin"
        capd = Path(os.getenv("BTX_CAPABILITYD", bindir / "btx-capabilityd"))
        cli = Path(os.getenv("BTX_CAPABILITY", bindir / "btx-capability"))
        for binary in (capd, cli):
            if not binary.exists():
                raise SkipTest(f"{binary} not built")
        tmp = Path(self.options.tmpdir)
        modeldir = tmp / "capdir"
        sock = unix_socket_path(tmp / "cap.sock")

        missing = tmp / "missing.btx"
        truncated = tmp / "truncated.btx"
        truncated.write_text(json.dumps(RECIPE)[:40], encoding="utf-8")
        good = tmp / "good.btx"
        good.write_text(json.dumps(RECIPE), encoding="utf-8")

        def run(*args):
            return subprocess.run([str(cli), f"-modeldir={modeldir}", f"-capabilitysocket={sock}", *map(str, args)],
                                  capture_output=True, text=True, timeout=60)

        proc = subprocess.Popen([str(capd), f"-modeldir={modeldir}", f"-capabilitysocket={sock}"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.time() + 30
            while not sock.exists():
                assert proc.poll() is None, f"btx-capabilityd exited {proc.returncode}"
                assert time.time() < deadline, "capability socket did not appear"
                time.sleep(0.1)

            for verb in ("ensure", "plan", "resolve"):
                self.log.info(f"{verb} refuses a recipe file it cannot use")
                for args, reason in (((missing,), "cannot open"),
                                     (("--recipe", missing), "cannot open"),
                                     ((truncated,), "is not a JSON recipe")):
                    res = run(verb, *args)
                    assert_equal((res.returncode, res.stdout), (1, ""))
                    assert reason in res.stderr, res.stderr

            self.log.info("ensure without a recipe is refused")
            res = run("ensure")
            assert_equal((res.returncode, res.stdout), (1, ""))
            assert "recipe or path.btx required" in res.stderr, res.stderr

            self.log.info("A readable recipe file is the recipe that is used")
            inline = json.loads(run("plan", "--recipe", json.dumps(RECIPE)).stdout)["recipe_id"]
            assert_equal(json.loads(run("plan", good).stdout)["recipe_id"], inline)
            assert_equal(json.loads(run("resolve", good).stdout)["candidates"][0]["recipe_id"], inline)
            res = run("ensure", good)
            assert_equal(res.returncode, 0)
            assert "lease_id=" in res.stdout, res.stdout

            self.log.info("prefetch refuses a recipe file it cannot use")
            for args, reason in ((("--recipe", missing), "cannot open"),
                                 (("--recipe", truncated), "is not a JSON recipe")):
                res = run("prefetch", *args)
                assert_equal((res.returncode, res.stdout), (1, ""))
                assert reason in res.stderr, res.stderr

            self.log.info("prefetch of a recipe file uses that recipe; a plain id still works")
            pref = run("prefetch", "--recipe", good)
            assert_equal(pref.returncode, 0)
            assert_equal(json.loads(pref.stdout)["recipe_id"], inline)
            pref_id = run("prefetch", "--recipe", "base")
            assert_equal(pref_id.returncode, 0)
            assert_equal(json.loads(pref_id.stdout)["recipe_id"], "base")
        finally:
            proc.terminate()
            proc.wait(timeout=30)


if __name__ == "__main__":
    BtxCapabilityRecipeFileTest(__file__).main()
