#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A limit that cannot be read is refused, not dropped.

setcloudstorage takes caps on the requests and bytes read from the origin,
which a provider bills. A cap such as "500 GB" must not become 500 bytes, and
"10k" or "none" must not leave the origin with another cap or without one.
setmodelmirror and a capability grant read their numbers the same way.
"""

import os
import subprocess
from pathlib import Path

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, assert_raises_rpc_error, get_datadir_path

MATMUL_OFF_ARGS = [
    "-regtestmatmulbindingheight=2147483647",
    "-regtestmatmulproductdigestheight=2147483647",
    "-regtestmatmulv4height=2147483647",
    "-regtestmatmulrequireproductpayload=0",
]

CAPS = ("budget_gets", "budget_origin_bytes", "budget_gets_per_day", "budget_gets_per_month",
        "budget_bytes_per_day", "budget_bytes_per_month")
# How getcloudstorageinfo names the state of each cap.
LIMITED = {cap: f"{cap}_limited" for cap in CAPS} | {"budget_origin_bytes": "budget_bytes_limited"}
UNREADABLE = ("500 GB", "10k", "1e6", "none", "", "-1", "1.5", "18446744073709551616", -1, 1.5, True, [5])


class ModelNetUnreadableLimitsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.modeld_proc = None
        self.modeld_log = None

    def skip_test_if_missing_module(self):
        self.skip_if_platform_not_posix()
        if self.modeld_path() is None:
            raise SkipTest("btx-modeld not found")

    def modeld_path(self):
        name = "btx-modeld" + self.config["environment"].get("EXEEXT", "")
        candidates = [Path(os.environ[v]) for v in ("BTXMODELD", "BTX_MODELD") if os.environ.get(v)]
        builddir = self.config["environment"].get("BUILDDIR")
        if builddir:
            candidates.append(Path(builddir) / "bin" / name)
        for cand in candidates:
            if cand.is_file() and os.access(cand, os.X_OK):
                return cand
        return None

    def start_helper(self):
        datadir = Path(get_datadir_path(self.options.tmpdir, 0))
        datadir.mkdir(parents=True, exist_ok=True)
        self.modeldir = datadir / "md"
        self.modeldir.mkdir(parents=True, exist_ok=True)
        self.modeld_socket = self.modeldir / "m.sock"
        if self.modeld_socket.exists():
            self.modeld_socket.unlink()
        self.modeld_log = open(self.modeldir / "modeld.log", "a", encoding="utf-8")
        self.modeld_proc = subprocess.Popen(
            [str(self.modeld_path()), f"-modeldir={self.modeldir}", "-modelstorage=8MiB",
             f"-modelrpcsocket={self.modeld_socket}"],
            stdout=self.modeld_log, stderr=subprocess.STDOUT, cwd=str(datadir))

    def stop_helper(self):
        proc, self.modeld_proc = self.modeld_proc, None
        if proc is not None and proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=60)
        if self.modeld_log is not None:
            self.modeld_log.close()
            self.modeld_log = None

    def wait_helper(self):
        def ready():
            assert self.modeld_proc.poll() is None, "btx-modeld exited"
            try:
                self.nodes[0].listmodels()
                return True
            except JSONRPCException:
                return False
        self.wait_until(ready, timeout=60)

    def setup_nodes(self):
        self.start_helper()
        self.add_nodes(1, extra_args=[["-modelnet=1", f"-modelrpcsocket={self.modeld_socket}", *MATMUL_OFF_ARGS]])
        self.start_nodes()

    def shutdown(self):
        self.stop_helper()
        return super().shutdown()

    def run_test(self):
        node = self.nodes[0]
        self.wait_helper()
        cred = self.modeldir / "origin.cred"
        cred.write_text("access_key_id=fixture\nsecret_access_key=fixture\n")
        cred.chmod(0o600)
        self.calls = 0

        def store(**caps):
            self.calls += 1
            return node.setcloudstorage({"endpoint": "https://origin.invalid", "bucket": "fixture", "use_fake": True,
                                         "credential_ref": str(cred), "idempotency_key": f"store-{self.calls}", **caps})

        def limited():
            info = node.getcloudstorageinfo()
            return {cap: info[key] for cap, key in LIMITED.items()}

        self.log.info("Every cap is taken as a number and as the same number in text")
        for value in (1000, "1000", 0, "0"):
            store(**{cap: value for cap in CAPS})
            assert_equal(limited(), {cap: True for cap in CAPS})
        store()
        assert_equal(limited(), {cap: False for cap in CAPS})
        store(**{cap: None for cap in CAPS})
        assert_equal(limited(), {cap: False for cap in CAPS})

        self.log.info("A cap that cannot be read is refused by name, and the caps in force stay")
        store(**{cap: "1000" for cap in CAPS})
        for cap in CAPS:
            for value in UNREADABLE:
                assert_raises_rpc_error(-8, f"{cap} must be a whole number", store, **{cap: value})
        assert_equal(limited(), {cap: True for cap in CAPS})

        self.log.info("setmodelmirror refuses such a number too")
        for key in ("keep_latest", "min_independent_origins"):
            for i, value in enumerate(("three", "5x", "", 1.5, True)):
                assert_raises_rpc_error(-8, f"{key} must be a whole number", node.setmodelmirror,
                                        {"publisher_id": "p", key: value, "idempotency_key": f"{key}-{i}"})
        kept = node.setmodelmirror({"publisher_id": "p", "keep_latest": "3", "min_independent_origins": 2,
                                    "idempotency_key": "mirror"})
        assert_equal((kept["keep_latest"], kept["min_independent_origins"]), (3, 2))

        self.log.info("An unreadable expiry does not make a grant that never expires")
        for key in ("expires_at_ms", "host_bytes"):
            for value in ("tomorrow", "8GiB", "", 1.5, True):
                assert_raises_rpc_error(-8, f"{key} must be a whole number", node.sethcplocalgrant, {key: value})
        node.sethcplocalgrant({"expires_at_ms": "4102444800000", "host_bytes": 8388608})


if __name__ == "__main__":
    ModelNetUnreadableLimitsTest(__file__).main()
