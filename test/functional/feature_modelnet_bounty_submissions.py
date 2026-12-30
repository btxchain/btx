#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A bounty submission is listed once, and withdrawn means withdrawn.

commitbountysubmission and revealbountysubmission are two steps of one
submission. listbountysubmissions must not list it once for each step, and
after withdrawbountysubmission no answer may still show it as active.
"""

import os
import subprocess
from pathlib import Path

from feature_modelnet_bounty_lifecycle import sample_terms
from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, assert_raises_rpc_error, get_datadir_path

MATMUL_OFF_ARGS = [
    "-regtestmatmulbindingheight=2147483647",
    "-regtestmatmulproductdigestheight=2147483647",
    "-regtestmatmulv4height=2147483647",
    "-regtestmatmulrequireproductpayload=0",
]


class ModelNetBountySubmissionsTest(BitcoinTestFramework):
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
        draft = node.createbountydraft(sample_terms(["ab" * 1312, "cd" * 1312]))
        bounty = node.publishbounty({"draft_id": draft["draft_id"]})["bounty_id"]

        def commit(tag):
            return node.commitbountysubmission({"bounty_id": bounty, "commitment": {"hash": tag * 32}})["commitment_id"]

        def reveal(commitment, tag):
            return node.revealbountysubmission({"commitment_id": commitment, "submission": {"model_id": tag * 48}})["submission_id"]

        def listed():
            return sorted((s["commitment_id"], s.get("submission_id"), s["revealed"], s.get("withdrawn", False))
                          for s in node.listbountysubmissions(bounty)["submissions"])

        self.log.info("A submission is one entry before and after the reveal")
        first, second, third = commit("11"), commit("22"), commit("33")
        assert_equal(listed(), sorted((c, None, False, False) for c in (first, second, third)))
        first_id, second_id = reveal(first, "aa"), reveal(second, "bb")
        assert_equal(listed(), sorted([(first, first_id, True, False), (second, second_id, True, False),
                                       (third, None, False, False)]))
        assert_equal(node.getbountysubmission(first)["submission_id"], first_id)

        self.log.info("Withdrawn by its submission id, by its commitment id, or before the reveal: it shows everywhere")
        node.withdrawbountysubmission({"submission_id": first_id})
        node.withdrawbountysubmission({"submission_id": second})
        node.withdrawbountysubmission({"submission_id": third})
        assert_equal(listed(), sorted([(first, first_id, True, True), (second, second_id, True, True),
                                       (third, None, False, True)]))
        for key in (first, first_id, second, second_id, third):
            assert_equal(node.getbountysubmission(key).get("withdrawn"), True)
        assert_raises_rpc_error(-8, "submission withdrawn", node.proposebountyaward,
                                {"bounty_id": bounty, "submission_id": first_id})

        self.log.info("The same content under another commitment is a submission of its own")
        again = commit("44")
        assert_equal(reveal(again, "aa"), first_id)
        states = {s["commitment_id"]: s.get("withdrawn", False) for s in node.listbountysubmissions(bounty)["submissions"]}
        assert_equal(states, {first: True, second: True, third: True, again: False})


if __name__ == "__main__":
    ModelNetBountySubmissionsTest(__file__).main()
