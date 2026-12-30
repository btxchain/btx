#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""An import that does not match its plan is refused and not shared.

A plan can pin the model id (expected_btx_manifest) and the sha384 of each
file. executemodelimport must compare both before it stores the model, so a
model that fails the check is not listed and not offered to other nodes.
"""

import hashlib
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


class ModelNetImportRefusedTest(BitcoinTestFramework):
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

    def write_model(self, name, tag):
        path = self.modeldir / name
        path.mkdir()
        header = ('{"t":{"dtype":"F32","shape":[4],"data_offsets":[0,16]},"__metadata__":{"tag":"%s"}}' % tag).encode()
        data = len(header).to_bytes(8, "little") + header + bytes(16)
        (path / "model.safetensors").write_bytes(data)
        return path, hashlib.sha384(data).hexdigest()

    def plan(self, tag, path, files, **extra):
        return {"plan_id": tag * 96, "idempotency_key": f"refused-{tag}",
                "source": {"kind": "LOCAL", "locator": str(path), "snapshot_token": "r"},
                "files": files, **extra}

    def models(self):
        return {m["model_id"]: m["state"] for m in self.nodes[0].listmodels()["models"]}

    def run_test(self):
        node = self.nodes[0]
        self.wait_helper()
        path, sha384 = self.write_model("model", "good")
        file = {"source_path": "model.safetensors", "destination_path": "model.safetensors", "size_bytes": 1}

        self.log.info("A wrong checksum refuses the import, and the model is not listed")
        assert_raises_rpc_error(-8, "HASH_MISMATCH", node.executemodelimport,
                                self.plan("a", path, [{**file, "sha384": "ab" * 48}]))
        assert_equal(self.models(), {})

        self.log.info("So does another model id than the plan names")
        assert_raises_rpc_error(-8, "ID_MISMATCH", node.executemodelimport,
                                self.plan("b", path, [file], expected_btx_manifest="cd" * 48))
        assert_equal(self.models(), {})

        self.log.info("A renamed file is compared too, and a pinned file that is missing is an error")
        assert_raises_rpc_error(-8, "HASH_MISMATCH", node.executemodelimport,
                                self.plan("c", path, [{**file, "destination_path": "other.safetensors", "sha384": "ab" * 48}]))
        assert_raises_rpc_error(-8, "not in the source", node.executemodelimport,
                                self.plan("d", path, [{**file, "source_path": "gone.safetensors",
                                                       "destination_path": "gone.safetensors", "sha384": sha384}]))
        assert_equal(self.models(), {})

        self.log.info("A plan that matches imports, and so does one without checksums")
        good = node.executemodelimport(self.plan("e", path, [{**file, "sha384": sha384}]))
        assert_equal([good["phase"], good["imported"]], ["PUBLISH_READY", True])
        assert_equal(list(self.models()), [good["model_id"]])
        other, _ = self.write_model("other", "second")
        second = node.executemodelimport(self.plan("f", other, [file]))
        assert_equal(second["phase"], "PUBLISH_READY")
        assert_equal(set(self.models()), {good["model_id"], second["model_id"]})
        named = node.executemodelimport(self.plan("1", path, [{**file, "sha384": sha384}],
                                                  expected_btx_manifest=good["model_id"]))
        assert_equal([named["phase"], named["model_id"]], ["PUBLISH_READY", good["model_id"]])

        self.log.info("A refused plan leaves a model that is already here alone")
        before = self.models()
        assert_raises_rpc_error(-8, "HASH_MISMATCH", node.executemodelimport,
                                self.plan("2", path, [{**file, "sha384": "ab" * 48}]))
        assert_equal(self.models(), before)


if __name__ == "__main__":
    ModelNetImportRefusedTest(__file__).main()
