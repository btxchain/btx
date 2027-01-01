#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A query watch acts only on models that the same search finds.

watchmodelquery takes the query and the filters of searchmodels. A part it
cannot use must be refused: a watch with FREE_DOWNLOAD that leaves it out would
fetch models the user excluded.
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


class ModelNetWatchQueryTest(BitcoinTestFramework):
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
        models = {}
        for index, name in enumerate(("llama-small", "qwen-large")):
            folder = Path(self.options.tmpdir) / name
            folder.mkdir()
            header = b'{"t":{"dtype":"U8","shape":[8],"data_offsets":[0,8]}}'
            (folder / "model.safetensors").write_bytes(len(header).to_bytes(8, "little") + header + bytes([index]) * 8)
            models[name] = node.importmodel(str(folder), {"wait": True})["model_id"]

        self.log.info("Each watch names a search that finds one model, or none")
        searches = {
            "query": ({"query": "qwen", "filters": {"family": "fam"}}, ["qwen-large"]),
            "text": ({"text": "llama", "filters": {"family": "fam"}}, ["llama-small"]),
            "filter": ({"text": "large", "filter": {"family": "other"}}, []),
            "modality": ({"filters": {"family": "fam", "modalities": ["image"]}}, ["qwen-large"]),
        }
        watches = {name: node.watchmodelquery({**query, "action": "FREE_DOWNLOAD"})["watch_id"]
                   for name, (query, _) in searches.items()}
        assert_equal(len(set(watches.values())), len(searches))

        for name, modality in (("llama-small", "text"), ("qwen-large", "image")):
            node.publishmodelsearchrecord(models[name], {"canonical_name": name, "display_name": name,
                                                         "family": "fam", "modalities": [modality]})
        actions = node.getmodelwatchactions({"drain": False})["actions"]
        for name, (query, expected) in searches.items():
            wanted = sorted(models[m] for m in expected)
            found = node.searchmodels({**query, "scope": "LOCAL"})["results"]
            assert_equal(sorted(hit["model_id"] for hit in found), wanted)
            assert_equal(sorted({a["object_id"] for a in actions if a["watch_id"] == watches[name]}), wanted)

        self.log.info("What a watch cannot check is refused")
        for name, value in (("min_provider_count", 5), ("pinned", True), ("max_remaining_atoms", 10)):
            assert_raises_rpc_error(-8, f"a watch cannot check the filter {name}", node.watchmodelquery,
                                    {"text": "llama", "filters": {name: value}})
        assert_raises_rpc_error(-8, "text type", node.watchmodelquery, {"text": 5, "family": "fam"})
        assert_raises_rpc_error(-8, "query filters required", node.watchmodelquery, {"action": "NOTIFY"})

        self.log.info("Filters next to the text still work, and the watches survive a restart")
        beside = node.watchmodelquery({"text": "llama", "family": "fam", "action": "NOTIFY"})
        assert_equal((beside["query_text"], beside["filters"]), ("llama", {"family": "fam"}))
        self.restart_node(0)
        self.wait_helper()
        assert_equal(node.getmodelwatch({"watch_id": watches["modality"]})["filters"],
                     {"family": "fam", "modalities": ["image"]})


if __name__ == "__main__":
    ModelNetWatchQueryTest(__file__).main()
