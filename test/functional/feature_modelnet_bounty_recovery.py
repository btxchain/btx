#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A bounty recovery manifest keeps which lots are spent.

exportbountyrecovery lists the observed lots of a bounty, and
importbountyrecovery reads that list back. A lot that was paid out must not
count as confirmed funding again after the import.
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


class ModelNetBountyRecoveryTest(BitcoinTestFramework):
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
        bounty = "ab" * 48

        def observe(lot, **fields):
            return node.observebountychain({"outpoint": f"{lot:064x}:0", "bounty_id": bounty, "lot_id": f"lot{lot}",
                                            "amount_atoms": "500000000", "confirmations": 20, "height": 100 + lot, **fields})

        def view():
            funding = node.getbountyfunding(bounty)
            return funding["confirmed_atoms"], sorted(
                (f["lot_id"], f["confirmations"], f["height"], f["spent"]) for f in funding["facts"])

        observe(1)
        observe(2, spent=True)
        before = view()
        assert_equal(before, ("500000000", [("lot1", 20, 101, False), ("lot2", 20, 102, True)]))
        manifest = node.exportbountyrecovery({"bounty_id": bounty})

        self.log.info("The export read back changes nothing")
        assert_equal(node.importbountyrecovery({"manifest": manifest})["imported"], True)
        assert_equal(view(), before)

        self.log.info("A manifest of an earlier version does not make a spent lot funding again")
        old = {**manifest, "lots": [{k: lot[k] for k in ("lot_id", "outpoint", "amount_atoms")} for lot in manifest["lots"]]}
        node.importbountyrecovery({"manifest": old})
        assert_equal(view(), before)

        self.log.info("A manifest exported before a lot was paid out does not make it funding again")
        observe(3)
        early = node.exportbountyrecovery({"bounty_id": bounty})
        observe(3, spent=True, confirmations=30)
        after = view()
        assert_equal(after[0], "500000000")
        node.importbountyrecovery({"manifest": early})
        assert_equal(view(), after)
        manifest, before = node.exportbountyrecovery({"bounty_id": bounty}), after

        self.log.info("A new observation can still set the lot back to unspent")
        observe(3, confirmations=30)
        assert_equal(view()[0], "1000000000")
        observe(3, spent=True, confirmations=30)

        self.log.info("A field that cannot be read is refused, and nothing is imported")
        for field, value in (("spent", "yes"), ("height", -1), ("height", "101"), ("confirmations", 1.5)):
            bad = {**manifest, "lots": [{**lot, field: value} for lot in manifest["lots"]]}
            assert_raises_rpc_error(-8, field, node.importbountyrecovery, {"manifest": bad})
        assert_equal(view(), before)

        self.log.info("A helper that never saw the lots gets the same view from the manifest")
        self.stop_helper()
        (self.modeldir / "bounty-store.json").rename(self.modeldir / "bounty-store.old")
        self.start_helper()
        self.wait_helper()
        assert_equal(node.getbountyfunding(bounty)["facts"], [])
        node.importbountyrecovery({"manifest": manifest})
        assert_equal(view(), before)

        self.log.info("There a manifest of an earlier version still imports its lots")
        for lot in old["lots"]:
            lot["outpoint"] = lot["outpoint"].replace(":0", ":1")
        node.importbountyrecovery({"manifest": old})
        assert_equal(view()[0], "1500000000")


if __name__ == "__main__":
    ModelNetBountyRecoveryTest(__file__).main()
