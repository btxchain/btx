#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A model in use is not evicted.

A download that needs room evicts unpinned models. The eviction also deletes the
checkout, so it must leave alone a model that generatemodel runs, that loadmodel
is loading, or that it still holds: the local program reads the checkout, and
unloadmodel finds the worker through the catalog. Once the model is unloaded it
can be evicted as before.
"""

import json
import os
import signal
import struct
import subprocess
import threading

from feature_modelnet_release_search_sync import MATMUL_OFF
from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, assert_raises_rpc_error, get_rpc_proxy, p2p_port

WEIGHT_BYTES = 3 << 20  # two models fit into the 8 MiB store of the peer
# Both programs report that they started and wait for the test to let them go on.
WAIT = """#!/usr/bin/env python3
import glob, json, os, sys, time
model = sys.argv[sys.argv.index("--dir") + 1]
open(sys.argv[0] + ".started", "w").close()
while not os.path.exists(sys.argv[0] + ".go"):
    time.sleep(0.05)
"""
LOADER = WAIT + """
print(json.dumps({"ok": True, "bytes_on_device": 4, "device_name": "test"}), flush=True)
time.sleep(600)
"""
ADAPTER = WAIT + """
print(json.dumps({"ok": True, "generated": True, "text": str(len(glob.glob(model + "/*.safetensors")))}), flush=True)
"""


class ModelnetLoadedModelEvictionTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.rpc_timeout = 120
        self.model_ports = [p2p_port(self.num_nodes + 1), p2p_port(self.num_nodes + 2)]
        common = ["-modelnet=1", "-modellandiscovery=0", "-swapnet=0", *MATMUL_OFF]
        self.extra_args = [
            [*common, "-modelstorage=64MiB", f"-modelbind=127.0.0.1:{self.model_ports[0]}", "-modelhost=1"],
            [*common, "-modelstorage=8MiB", f"-modelbind=127.0.0.1:{self.model_ports[1]}", "-modelfollowpeers=0"],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_platform_not_posix()
        exeext = self.config["environment"].get("EXEEXT", "")
        builddir = self.config["environment"].get("BUILDDIR")
        if not builddir or not os.path.isfile(os.path.join(builddir, "bin", f"btx-modeld{exeext}")):
            if not os.environ.get("BTXMODELD"):
                raise SkipTest("btx-modeld not found")

    def setup_network(self):
        self.loader = os.path.join(self.options.tmpdir, "loader.py")
        self.adapter = os.path.join(self.options.tmpdir, "adapter.py")
        for path, source in ((self.loader, LOADER), (self.adapter, ADAPTER)):
            with open(path, "w", encoding="utf8") as f:
                f.write(source)
            os.chmod(path, 0o755)
        env = {**os.environ, "BTX_MODEL_CUDA_LOADER": self.loader, "BTX_MODEL_GENERATE": self.adapter}
        self.add_nodes(self.num_nodes, self.extra_args)
        for node in self.nodes:
            node.start(env=env)
            node.wait_for_rpc_connection()

    def host(self, tag):
        model_dir = os.path.join(self.options.tmpdir, f"model-{tag}")
        os.makedirs(model_dir)
        header = json.dumps({
            "__metadata__": {"case": tag},
            "w": {"dtype": "U8", "shape": [WEIGHT_BYTES], "data_offsets": [0, WEIGHT_BYTES]},
        }).encode()
        with open(os.path.join(model_dir, f"{tag}.safetensors"), "wb") as f:
            f.write(struct.pack("<Q", len(header)) + header + tag.encode() * WEIGHT_BYTES)
        with open(os.path.join(model_dir, "config.json"), "w", encoding="utf8") as f:
            json.dump({"architectures": ["LlamaForCausalLM"], "model_type": "llama"}, f)
        return self.nodes[0].hostmodel(model_dir)

    def start_download(self, tag):
        return self.nodes[1].getmodel(self.models[tag]["uri"], "FREE_ONLY")["job_id"]

    def finish_download(self, job_id):
        def finished():
            self.job = self.nodes[1].getmodeljob(job_id)["jobs"][0]
            return self.job["status"] not in ("queued", "running")
        self.wait_until(finished, timeout=60)
        assert_equal(self.job["status"], "done")

    def held(self):
        have = {m["model_id"] for m in self.nodes[1].listmodels()["models"]}
        return [tag for tag, model in self.models.items() if model["model_id"] in have]

    def download_while_running(self, tag, program, method, *args):
        """Download a model while the program works on model a, and return the reply of the call.

        The helper refuses a new download during the call, so the download
        starts first and waits for the publisher, which is stopped meanwhile.
        """
        peer = self.nodes[1]
        publisher = int(subprocess.check_output(["pgrep", "-P", str(self.nodes[0].process.pid), "btx-modeld"]).split()[0])
        reply = {}

        def call():
            rpc = get_rpc_proxy(peer.url, 1, timeout=120, coveragedir=peer.coverage_dir)
            reply["result"] = getattr(rpc, method)(self.models["a"]["model_id"], *args)
        thread = threading.Thread(target=call)
        os.kill(publisher, signal.SIGSTOP)
        try:
            job_id = self.start_download(tag)
            thread.start()
            self.wait_until(lambda: os.path.exists(program + ".started"), timeout=60)
            os.kill(publisher, signal.SIGCONT)
            self.finish_download(job_id)
        finally:
            os.kill(publisher, signal.SIGCONT)
            with open(program + ".go", "w", encoding="utf8"):
                pass
            thread.join()
        return reply["result"]

    def run_test(self):
        peer = self.nodes[1]
        for node in self.nodes:
            def ready(node=node):
                try:
                    return bool(node.getmodelnetworkinfo().get("helper_ready"))
                except JSONRPCException:
                    return False
            self.wait_until(ready, timeout=60)
        assert_equal(peer.addmodelnode(f"127.0.0.1:{self.model_ports[0]}")["ok"], True)
        self.models = {tag: self.host(tag) for tag in "abcd"}

        for tag in "ab":
            self.finish_download(self.start_download(tag))

        self.log.info("A download evicts the idle model and keeps the one that generates")
        generated = self.download_while_running("c", self.adapter, "generatemodel", {"prompt": "test"})
        assert_equal(generated["text"], "1")
        assert_equal(self.held(), ["a", "c"])

        self.log.info("The same holds while a model is being loaded")
        loaded = self.download_while_running("d", self.loader, "loadmodel")
        assert_equal(loaded["weights_resident"], True)
        assert_equal(self.held(), ["a", "d"])

        self.log.info("The same holds for as long as the model is loaded")
        self.finish_download(self.start_download("b"))
        assert_equal(self.held(), ["a", "b"])
        assert os.path.isfile(os.path.join(loaded["path"], "a.safetensors"))
        assert_raises_rpc_error(-8, "IN_USE", peer.removemodel, self.models["a"]["model_id"])

        self.log.info("unloadmodel stops the worker, twice is harmless")
        for _ in range(2):
            assert_equal(peer.unloadmodel(self.models["a"]["model_id"])["unloaded"], True)
        try:
            os.kill(loaded["loader_pid"], 0)
            raise AssertionError("the worker still runs")
        except ProcessLookupError:
            pass

        self.log.info("An unloaded model can be evicted")
        self.finish_download(self.start_download("c"))
        assert_equal(self.held(), ["b", "c"])
        assert not os.path.exists(loaded["path"])


if __name__ == "__main__":
    ModelnetLoadedModelEvictionTest(__file__).main()
