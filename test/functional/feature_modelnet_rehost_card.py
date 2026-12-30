#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Hosting a model again keeps the card the operator wrote for it.

btx-model unhost tells the user to run hostmodel <path> to serve the model
again. The names, tags, description and aliases set before must survive that.
"""

import os
import subprocess
from pathlib import Path

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, get_datadir_path

MATMUL_OFF_ARGS = [
    "-regtestmatmulbindingheight=2147483647",
    "-regtestmatmulproductdigestheight=2147483647",
    "-regtestmatmulv4height=2147483647",
    "-regtestmatmulrequireproductpayload=0",
]


class ModelNetRehostCardTest(BitcoinTestFramework):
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
        path = self.write_model("weights.safetensors")
        mid = node.hostmodel(path)["model_id"]

        self.log.info("A first import drafts the card from the file")
        assert_equal(self.card(mid)["canonical_name"], "weights.safetensors")

        written = {
            "canonical_name": "My Model",
            "display_name": "My Model 7B",
            "short_description": "Written by hand",
            "description": "A longer text written by hand",
            "family": "myfamily",
            "tags": ["license:mit", "german"],
            "languages": ["de"],
        }
        node.updatemodelsearchrecord(mid, written)
        node.setmodelalias(mid, "mine:7b")
        written["aliases"] = ["mine:7b"]

        for method in ("hostmodel", "importmodel"):
            self.log.info("unhostmodel, then %s of the same file", method)
            before = self.card(mid)
            node.unhostmodel("mine:7b")
            res = getattr(node, method)(path)
            assert_equal(res["model_id"], mid)
            assert_equal(res["search_published"], True)
            card = self.card(mid)
            for field, value in written.items():
                assert_equal(card[field], value)
            assert_equal(card["file_count"], 1)
            assert_equal(card["size_bytes"], before["size_bytes"])
            assert card["metadata_sequence"] > before["metadata_sequence"]
            assert_equal(self.card("mine:7b")["model_id"], mid)

        self.log.info("A card that was removed is drafted again from the file")
        node.removemodelsearchrecord(mid)
        node.hostmodel(path)
        card = self.card(mid)
        assert_equal(card["canonical_name"], "weights.safetensors")
        assert_equal(card["aliases"], [])

        self.log.info("The card of a model with a running release still names the release")
        fields = ("release_id", "release_state", "release_target_atoms", "key_hash", "refund_height")
        node.createmodelrelease({"uri": res["uri"], "secret32_hex": "ab" * 32, "target_atoms": 5000000,
                                 "refund_height": node.getblockcount() + 300, "display_name": "Sealed model"})
        before = self.card(mid)
        assert_equal(before["release_state"], "FUNDING")
        assert_equal(node.hostmodel(path)["search_published"], True)
        card = self.card(mid)
        assert card["metadata_sequence"] > before["metadata_sequence"]
        assert_equal({f: card[f] for f in fields}, {f: before[f] for f in fields})

    def card(self, name):
        res = self.nodes[0].getmodelsearchrecord(name)
        return res.get("record", res)

    def write_model(self, name):
        header = b'{"w":{"dtype":"U8","shape":[4096],"data_offsets":[0,4096]}}'
        header += b" " * (-len(header) % 8)
        path = self.modeldir / name
        path.write_bytes(len(header).to_bytes(8, "little") + header + bytes(range(256)) * 16)
        return str(path)


if __name__ == "__main__":
    ModelNetRehostCardTest(__file__).main()
