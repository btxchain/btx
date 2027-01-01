#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""setmodelpolicy: the upload and storage limits are applied, not only stored."""

import json
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, p2p_port

MIB = 1 << 20


class ModelnetPolicyLimitsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        host = f"127.0.0.1:{p2p_port(self.num_nodes)}"
        self.extra_args = [
            ["-modelnet=1", f"-modelbind={host}", "-modelhost=1", "-modelstorage=64MiB", "-dnsseed=0"],
            ["-modelnet=1", f"-modelbind=127.0.0.1:{p2p_port(self.num_nodes + 1)}", f"-modelpeer={host}",
             "-modelstorage=64MiB", "-modelfollowpeers=0", "-dnsseed=0"],
        ]

    def weights(self, name, size, fill):
        path = self.nodes[0].datadir_path / f"{name}.safetensors"
        header = json.dumps({"w": {"dtype": "U8", "shape": [size], "data_offsets": [0, size]}}).encode()
        path.write_bytes(len(header).to_bytes(8, "little") + header + bytes([fill]) * size)
        return str(path)

    def helper_ready(self, node):
        try:
            return "models" in node.listmodels()
        except Exception:
            return False

    def fetch_seconds(self, model_id):
        client = self.nodes[1]
        start = time.monotonic()
        client.getmodel(model_id, "FREE_ONLY")
        self.wait_until(lambda: any(m["model_id"] == model_id and m.get("complete") for m in client.listmodels()["models"]), timeout=90)
        return time.monotonic() - start

    def run_test(self):
        host = self.nodes[0]
        for node in self.nodes:
            self.wait_until(lambda: self.helper_ready(node), timeout=60)

        self.log.info("The upload limit is reported and slows a download down")
        assert_equal(host.setmodelpolicy({"upload_bps": 500000})["upload_bps"], 500000)
        assert_equal(host.getmodelnetworkinfo()["upload_limit"], 500000)
        model = host.hostmodel(self.weights("limited", 4 * MIB, 1))["model_id"]
        # 4 MiB at 500 kB/s take more than 8 s. The first second may come from the idle bucket.
        assert self.fetch_seconds(model) > 5

        self.log.info("0 removes the upload limit")
        host.setmodelpolicy({"upload_bps": 0})
        assert_equal(host.getmodelnetworkinfo()["upload_limit"], 0)

        self.log.info("An import over the storage limit is refused, as with -modelstorage")
        limit = host.getmodelnetworkinfo()["used_bytes"] + 2 * MIB
        assert_equal(host.setmodelpolicy({"storage_quota_bytes": limit})["storage_quota_bytes"], limit)
        big = self.weights("big", 3 * MIB, 2)
        preview = host.previewmodelimport(big)
        assert_equal(preview["would_fit"], False)
        assert_equal(preview["quota_bytes"], limit)
        for method in ("importmodel", "hostmodel"):
            assert_raises_rpc_error(None, "disk quota", getattr(host, method), big)
        host.importmodel(self.weights("small", MIB, 3))

        self.log.info("Without the limit the same file is imported")
        host.setmodelpolicy({"storage_quota_bytes": 0})
        assert_equal(host.previewmodelimport(big)["would_fit"], True)
        host.importmodel(big)


if __name__ == "__main__":
    ModelnetPolicyLimitsTest(__file__).main()
