#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Mining and seeding make way for what the user asks btx-modeld to do.

A local model that runs pauses mining. A model that the user downloads lowers
the upload for seeding. A download that nobody asked for changes neither.
"""

import json
import os
import struct
import threading
import time
from pathlib import Path

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, get_rpc_proxy, p2p_port

# Runs as the model until the test creates the .go file.
ADAPTER = """#!/usr/bin/env python3
import json, os, sys, time
while not os.path.exists(sys.argv[0] + ".go"):
    time.sleep(0.05)
print(json.dumps({"ok": True, "generated": True, "text": "hello"}))
"""
MODEL_BYTES = 16 << 20


class ModelNetForegroundWorkTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.rpc_timeout = 120

    def skip_test_if_missing_module(self):
        self.skip_if_platform_not_posix()

    def setup_network(self):
        directory = Path(self.options.tmpdir)
        self.adapter = directory / "adapter.py"
        self.adapter.write_text(ADAPTER, encoding="utf8")
        self.adapter.chmod(0o755)
        signals = directory / "signals.json"
        signals.write_text(json.dumps({"on_ac": True, "gpu_type": "test", "gpu_utilization_pct": 1, "gpu_temperature_c": 40}), encoding="utf8")
        address = f"127.0.0.1:{p2p_port(self.num_nodes + 1)}"
        common = ["-modellandiscovery=0", "-disablewallet=1", "-modelstorage=64MiB"]
        peer = [*common, "-modelbind=0", f"-modelpeer={address}"]
        self.add_nodes(self.num_nodes, [
            # A slow host, so that a download lasts for some seconds.
            [*common, "-modelhost=1", f"-modelbind={address}", "-modeluploadlimit=1MiB"],
            [*peer, "-modelfollowpeers=0", "-automining=1", "-governoridleseconds=1", "-governorcooldownseconds=1"],
            [*peer, "-modelfollowpeers=1"],
        ])
        env = {**os.environ, "BTX_MODEL_GENERATE": str(self.adapter), "BTX_GOV_SIGNALS_FILE": str(signals)}
        for node in self.nodes:
            node.start(env=env)
            node.wait_for_rpc_connection()
        for node in self.nodes:
            self.wait_until(lambda: self.ready(node), timeout=60)

    def ready(self, node):
        try:
            return node.getmodelnetworkinfo().get("helper_ready") is True
        except JSONRPCException:
            return False

    def host_model(self):
        path = Path(self.options.tmpdir) / "model"
        path.mkdir()
        header = json.dumps({"w": {"dtype": "U8", "shape": [MODEL_BYTES], "data_offsets": [0, MODEL_BYTES]}}).encode()
        (path / "a.safetensors").write_bytes(struct.pack("<Q", len(header)) + header + bytes(MODEL_BYTES))
        (path / "config.json").write_text(json.dumps({"architectures": ["LlamaForCausalLM"], "model_type": "llama"}), encoding="utf8")
        return self.nodes[0].hostmodel(str(path))["model_id"]

    def run_test(self):
        _, user, follower = self.nodes

        def mining():
            return user.getmininggovernorinfo()

        def bandwidth(node):
            return node.getmodelbandwidthinfo()

        self.wait_until(lambda: mining()["intensity"] > 0, timeout=60)
        upload = bandwidth(user)["seed_upload"]
        model_id = self.host_model()

        self.log.info("A download that nobody asked for does not count as user work")
        self.wait_until(lambda: any(j["status"] == "running" for j in follower.getmodeljob()["jobs"]), timeout=60)
        for _ in range(4):
            assert_equal(bandwidth(follower)["foreground_download"], False)
            assert_equal(bandwidth(follower)["seed_upload"], upload)
            time.sleep(1)
        self.wait_until(lambda: follower.getmodeljob()["jobs"][0]["status"] == "done", timeout=120)

        self.log.info("A download that the user asked for lowers the upload while it runs")
        job = user.getmodel(model_id, "FREE_ONLY")["job_id"]
        self.wait_until(lambda: bandwidth(user)["foreground_download"], timeout=10)
        assert_equal(user.getmodeljob(job)["jobs"][0]["status"], "running")
        assert_equal(bandwidth(user)["seed_upload"], upload // 4)
        assert mining()["intensity"] > 0
        self.wait_until(lambda: user.getmodeljob(job)["jobs"][0]["status"] == "done", timeout=120)
        self.wait_until(lambda: not bandwidth(user)["foreground_download"], timeout=10)
        assert_equal(bandwidth(user)["seed_upload"], upload)

        self.log.info("A local model pauses mining while it runs")
        reply = {}

        def generate():
            rpc = get_rpc_proxy(user.url, 1, timeout=120, coveragedir=user.coverage_dir)
            reply.update(rpc.generatemodel(model_id, {"prompt": "hi"}))
        thread = threading.Thread(target=generate)
        thread.start()
        try:
            self.wait_until(lambda: mining()["intensity"] == 0, timeout=20)
            assert_equal(mining()["pause_reason"], "FOREGROUND_GPU_LOAD")
        finally:
            Path(f"{self.adapter}.go").touch()
            thread.join()
        assert_equal(reply["text"], "hello")
        self.wait_until(lambda: mining()["intensity"] > 0, timeout=60)

        self.log.info("A helper that was killed does not pause mining for good")
        model_dir = user.chain_path / "modelnet"
        assert not (model_dir / "foreground-work.json").exists()
        (model_dir / "foreground-work.json").write_text(json.dumps({"local_ai": True, "user_download": True, "time_ms": int(time.time() * 1000)}), encoding="utf8")
        self.wait_until(lambda: mining()["intensity"] == 0, timeout=10)
        self.wait_until(lambda: mining()["intensity"] > 0, timeout=60)


if __name__ == "__main__":
    ModelNetForegroundWorkTest(__file__).main()
