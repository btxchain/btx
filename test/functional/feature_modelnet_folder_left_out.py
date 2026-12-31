#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A model folder is not shared without one of its weight files.

hostmodel leaves out symlinks and names with other characters than A-Z a-z 0-9
_ . -. It did so silently: with one of two weight files left out it answered
like for a whole model, and other nodes fetched a model that cannot run.
"""
import json
import os
import struct

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

FIRST = "model-00001-of-00002.safetensors"
SECOND = "model-00002-of-00002.safetensors"


def write_weights(path, tag):
    header = json.dumps({tag: {"dtype": "U8", "shape": [64], "data_offsets": [0, 64]}}).encode()
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(header)) + header + os.path.basename(path).encode().ljust(64, b"."))


class ModelFolderLeftOutTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-modelnet=1", "-modellandiscovery=0", "-modelbind=off", "-disablewallet=1"]]

    def skip_test_if_missing_module(self):
        self.skip_if_platform_not_posix()

    def folder(self, name, second):
        path = os.path.join(self.options.tmpdir, name)
        os.mkdir(path)
        write_weights(os.path.join(path, FIRST), "a")
        write_weights(os.path.join(path, second), "b")
        with open(os.path.join(path, "model.safetensors.index.json"), "w", encoding="utf8") as f:
            json.dump({"weight_map": {"a": FIRST, "b": second}}, f)
        return path

    def refused(self, path, name, reason):
        message = f'weight file "{name}" cannot be imported: {reason}'
        assert_raises_rpc_error(-8, message, self.nodes[0].previewmodelimport, path)
        assert_raises_rpc_error(-8, message, self.nodes[0].hostmodel, path)
        assert_equal(self.nodes[0].listmodels()["models"], [])

    def run_test(self):
        node = self.nodes[0]
        self.wait_until(lambda: node.getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)

        self.log.info("A weight file with a space in its name")
        self.refused(self.folder("space", "model 00002-of-00002.safetensors"), "model 00002-of-00002.safetensors",
                     "the name may only have")

        self.log.info("A weight file that is a symlink")
        path = self.folder("link", SECOND)
        outside = os.path.join(self.options.tmpdir, "blob")
        os.rename(os.path.join(path, SECOND), outside)
        os.symlink(outside, os.path.join(path, SECOND))
        self.refused(path, SECOND, "it is a symlink")

        self.log.info("Other files are left out as before, and the answer names them")
        path = self.folder("whole", SECOND)
        for name in ("spiece.model", "read me.txt", ".hidden"):
            with open(os.path.join(path, name), "w", encoding="utf8") as f:
                f.write("x")
        os.symlink(outside, os.path.join(path, "tokenizer.json"))
        left_out = ["read me.txt", "spiece.model", "tokenizer.json"]
        for answer in (node.previewmodelimport(path), node.hostmodel(path)):
            assert_equal(answer["skipped_count"], 3)
            assert_equal([row["path"] for row in answer["skipped_files"]], left_out)
        model = node.listmodels()["models"][0]["model_id"]
        files = sorted(row["path"] for row in node.getmodelmanifest(model)["files"])
        assert_equal(files, [FIRST, SECOND, "model.safetensors.index.json"])

        self.log.info("Nothing to name in a folder that is taken whole")
        answer = node.hostmodel(self.folder("clean", "weights-2.safetensors"))
        assert "skipped_files" not in answer


if __name__ == '__main__':
    ModelFolderLeftOutTest(__file__).main()
