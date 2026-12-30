#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""executemodelimport does not pile up copies and can be repeated.

The import copies the files into a staging directory. That copy has to go once
the catalog holds the model, when the import is refused or cancelled, and when
the helper starts again. A plan whose source could not be read runs again when
it is sent again.
"""

import json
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


class ModelNetImportJobsTest(BitcoinTestFramework):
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

    def write_model(self, path, tag):
        path.mkdir(exist_ok=True)
        header = ('{"t":{"dtype":"F32","shape":[4],"data_offsets":[0,16]},"__metadata__":{"tag":"%s"}}' % tag).encode()
        (path / "model.safetensors").write_bytes(len(header).to_bytes(8, "little") + header + bytes(16))
        return path

    def plan(self, tag, key, *paths, **extra):
        origins = [{"type": "local", "locator": str(p), "snapshot_token": "r", "priority": i} for i, p in enumerate(paths)]
        where = {"source": {"kind": "LOCAL", "locator": str(paths[0]), "snapshot_token": "r"}} if len(paths) == 1 else \
            {"source": {"kind": "HUGGINGFACE", "locator": "https://huggingface.co/example/fixture", "snapshot_token": "r",
                        "resolved_revision": "r"}, "origins": origins}
        size = max([(p if p.is_file() else p / "model.safetensors").stat().st_size for p in paths if p.exists()], default=120)
        return {"plan_id": tag * 96, "idempotency_key": key, **where,
                "files": [{"source_path": "model.safetensors", "destination_path": "model.safetensors", "size_bytes": size}],
                **extra}

    def copies(self):
        """The staged model files, and the staging directories."""
        jobs = self.modeldir / "import-jobs"
        return [len(list(jobs.glob("*/model.safetensors"))), len(list(jobs.glob("*")))]

    def models(self):
        return [m["model_id"] for m in self.nodes[0].listmodels()["models"]]

    def run_test(self):
        node = self.nodes[0]
        self.wait_helper()

        self.log.info("A LOCAL import leaves one copy of the model, the one in the catalog")
        one = self.write_model(self.modeldir / "one", "one")
        done = node.executemodelimport(self.plan("a", "a1", one))
        assert_equal([done["phase"], done["imported"]], ["PUBLISH_READY", True])
        assert_equal(self.models(), [done["model_id"]])
        assert_equal(self.copies(), [0, 0])
        assert_equal(node.getmodelimport({"plan_id": "a" * 96})["publish_ready"], True)
        assert_equal(node.executemodelimport(self.plan("a", "a2", one))["idempotent"], True)

        self.log.info("The same plan imports the model again after it was removed")
        node.removemodel(done["model_id"])
        assert_equal(self.models(), [])
        assert_equal(node.executemodelimport(self.plan("a", "a3", one))["imported"], True)
        assert_equal(self.models(), [done["model_id"]])

        self.log.info("A refused import leaves no copy")
        assert_raises_rpc_error(-8, "ID_MISMATCH", node.executemodelimport,
                                self.plan("b", "b1", one, expected_btx_manifest="cd" * 48))
        assert_equal(self.copies(), [0, 0])

        self.log.info("A plan whose source was not there runs when it is sent again")
        late = self.modeldir / "late"
        first = node.executemodelimport(self.plan("c", "c1", late))
        assert_equal(first["phase"], "STAGING")
        self.write_model(late, "late")
        again = node.executemodelimport(self.plan("c", "c2", late))
        assert_equal([again["phase"], again.get("imported")], ["PUBLISH_READY", True])
        assert again["model_id"] in self.models()
        assert_equal(self.copies(), [0, 0])

        self.log.info("The same with several origins, whose staged files are the only copy and stay")
        origins = [self.modeldir / "x.safetensors", self.modeldir / "y.safetensors"]
        failed = node.executemodelimport(self.plan("d", "d1", *origins, files=[
            {"source_path": "model.safetensors", "size_bytes": (one / "model.safetensors").stat().st_size}]))
        assert_equal([failed["phase"], failed["staged"]], ["STAGING", False])
        for origin in origins:
            origin.write_bytes((one / "model.safetensors").read_bytes())
        fetched = node.executemodelimport(self.plan("d", "d2", *origins))
        assert_equal([fetched["phase"], fetched["staged"]], ["PUBLISH_READY", True])
        assert_equal(self.copies(), [1, 1])

        self.log.info("Cancelling deletes them, and the catalog keeps its models")
        before = self.models()
        assert_equal(node.cancelmodelimport({"plan_id": "d" * 96})["cancelled"], True)
        assert_equal(self.copies(), [0, 0])
        assert_equal(node.cancelmodelimport({"plan_id": "a" * 96})["cancelled"], True)
        assert_equal(self.models(), before)

        self.log.info("A restart clears what earlier versions and stopped imports left, not a finished download")
        node.executemodelimport(self.plan("e", "e1", *origins))
        jobs = self.modeldir / "import-jobs"
        left = {"local": {"kind": "LOCAL", "phase": "PUBLISH_READY", "origins": [{}]},
                "stopped": {"kind": "HUGGINGFACE", "phase": "STAGING", "origins": [{}, {}]},
                "fetched": {"kind": "HUGGINGFACE", "phase": "PUBLISH_READY", "origins": [{}]},
                "mixed": {"kind": "LOCAL", "phase": "PUBLISH_READY", "origins": [{}, {}]}}
        for name, status in left.items():
            self.write_model(jobs / name, name)
            (jobs / name / "staging.json").write_text(json.dumps(status))
        (jobs / "unknown").mkdir()
        assert_equal(self.copies(), [5, 6])
        self.stop_helper()
        self.start_helper()
        self.wait_helper()
        kept = {p.name for p in jobs.iterdir()}
        assert_equal(kept & {*left, "unknown"}, {"fetched", "mixed", "unknown"})
        assert_equal(self.copies(), [3, 4])
        assert_equal(self.models(), before)


if __name__ == "__main__":
    ModelNetImportJobsTest(__file__).main()
