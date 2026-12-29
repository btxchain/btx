#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A running whole-file download ends when the host withdraws it.

A file of up to 64 MiB is sent as one stream of 4 MiB pieces. The host paces the
stream here, so that the peer is taken off the allowlist, or the model is no
longer hosted, while the stream runs. The peer must not get the rest of it.
"""

import json
import os
import struct
import time

from feature_modelnet_release_search_sync import MATMUL_OFF
from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, p2p_port

MIB = 1 << 20
MODEL_BYTES = 16 * MIB


class ModelnetStreamWithdrawnTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.rpc_timeout = 120
        self.model_ports = [p2p_port(self.num_nodes + 1), p2p_port(self.num_nodes + 2)]
        common = ["-modelnet=1", "-modellandiscovery=0", "-modelstorage=256MiB", "-swapnet=0",
                  "-computenetowner=__cookie__", *MATMUL_OFF]
        self.extra_args = [
            [*common, f"-modelbind=127.0.0.1:{self.model_ports[0]}", "-modelhost=1", "-modeluploadlimit=4MiB"],
            [*common, f"-modelbind=127.0.0.1:{self.model_ports[1]}", "-modelfollowpeers=0"],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_platform_not_posix()
        exeext = self.config["environment"].get("EXEEXT", "")
        builddir = self.config["environment"].get("BUILDDIR")
        if not builddir or not os.path.isfile(os.path.join(builddir, "bin", f"btx-modeld{exeext}")):
            if not os.environ.get("BTXMODELD"):
                raise SkipTest("btx-modeld not found")

    def setup_network(self):
        self.setup_nodes()

    def wait_for_helper(self, node):
        def ready():
            try:
                return bool(node.getmodelnetworkinfo().get("helper_ready"))
            except JSONRPCException:
                return False
        self.wait_until(ready, timeout=60)

    def host_model(self, fill, data_bytes=MODEL_BYTES):
        model_dir = os.path.join(self.nodes[0].datadir_path, f"model-{fill}")
        os.makedirs(model_dir)
        header = json.dumps({"t": {"dtype": "U8", "shape": [data_bytes], "data_offsets": [0, data_bytes]}}).encode()
        with open(os.path.join(model_dir, "model.safetensors"), "wb") as f:
            f.write(struct.pack("<Q", len(header)) + header + bytes([fill]) * data_bytes)
        return self.nodes[0].hostmodel(model_dir)

    def download(self, model, withdraw=None):
        """Download a model, call `withdraw` while its stream runs, and return
        whether the peer holds the whole model in the end."""
        host, peer = self.nodes
        # The upload budget holds one second, which is one piece here. Let it
        # fill up: when the first piece is late, the peer leaves the stream and
        # asks for single pieces.
        time.sleep(2)
        before = host.getmodeluploadinfo()
        job = peer.getmodel(model["uri"], "FREE_ONLY")

        # The upload slot of a stream covers the whole file, that of a piece
        # request only one piece.
        def streaming():
            info = host.getmodeluploadinfo()
            return info["active"] == 1 and int(info["admitted_bytes"]) - int(before["admitted_bytes"]) > MODEL_BYTES
        self.wait_until(streaming, timeout=60, check_interval=0.05)
        if withdraw:
            withdraw()

        def finished():
            self.last_job = peer.getmodeljob(job["job_id"])["jobs"][0]
            return self.last_job["status"] not in ("queued", "running")
        self.wait_until(finished, timeout=120)
        self.requests = int(host.getmodeluploadinfo()["admitted_requests"]) - int(before["admitted_requests"])
        held = [m for m in peer.listmodels()["models"] if m["model_id"] == model["model_id"]]
        return bool(held) and not held[0]["incomplete"]

    def run_test(self):
        host, peer = self.nodes
        for node in self.nodes:
            self.wait_for_helper(node)
        models = [self.host_model(fill) for fill in range(1, 7)]
        assert_equal(peer.addmodelnode(f"127.0.0.1:{self.model_ports[0]}")["ok"], True)

        self.log.info("The first upload starts the upload budget of the host")
        first = self.host_model(9, data_bytes=64)
        peer.getmodel(first["uri"], "FREE_ONLY")
        self.wait_until(lambda: int(host.getmodeluploadinfo()["admitted_requests"]) > 0 and
                        host.getmodeluploadinfo()["active"] == 0, timeout=60)

        self.log.info("A stream that nobody withdraws is complete")
        # A slow machine can miss the time for the first piece, and the peer then
        # gets the whole model piece by piece. Take the next model in that case.
        for model in models[2:]:
            assert self.download(model), self.last_job
            if self.requests == 1:
                break
        assert_equal(self.requests, 1)

        self.log.info("A model that is no longer hosted stops a running stream")
        assert not self.download(models[0], lambda: host.unhostmodel(models[0]["model_id"])), self.last_job

        self.log.info("A peer taken off the allowlist does not get the rest of a running stream")
        assert not self.download(models[1], lambda: host.setmodelnetallowlist({"identities": ["cd" * 32]})), self.last_job


if __name__ == "__main__":
    ModelnetStreamWithdrawnTest(__file__).main()
