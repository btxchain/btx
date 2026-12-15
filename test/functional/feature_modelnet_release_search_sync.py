#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A release campaign's search record reaches a model peer.

createmodelrelease signs the campaign's search record and marks it as this
node's own (local_catalog), while the campaign holds its model back: the model
is not seeded and its plaintext is not served. ext/search dropped such records
for peers like unsigned catalog rows, so the search sync between helpers carried
an ordinary hosted model but never the campaign.
"""

import json
import os
import struct

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, p2p_port

MATMUL_OFF = [
    "-regtestmatmulbindingheight=2147483647",
    "-regtestmatmulproductdigestheight=2147483647",
    "-regtestmatmulv4height=2147483647",
    "-regtestmatmulrequireproductpayload=0",
]


def write_safetensors(path, tag):
    hdr = json.dumps({
        "__metadata__": {"format": "pt", "case": tag},
        "w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]},
    }).encode()
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(hdr)) + hdr + b"\0\0\0\0")


class ModelnetReleaseSearchSyncTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.model_ports = [p2p_port(self.num_nodes + 1), p2p_port(self.num_nodes + 2)]
        common = ["-modelnet=1", "-modellandiscovery=0", "-modelstorage=64MiB", *MATMUL_OFF]
        self.extra_args = [
            [*common, f"-modelbind=127.0.0.1:{self.model_ports[0]}", "-modelhost=1"],
            [*common, f"-modelbind=127.0.0.1:{self.model_ports[1]}",
             f"-modelpeer=127.0.0.1:{self.model_ports[0]}"],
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

    def host(self, node, tag):
        model_dir = os.path.join(node.datadir_path, f"model-{tag}")
        os.makedirs(model_dir, exist_ok=True)
        write_safetensors(os.path.join(model_dir, f"{tag}.safetensors"), tag)
        return node.hostmodel(model_dir)

    def local_hit(self, node, text, model_id):
        res = node.searchmodels({"query": text, "scope": "LOCAL"})
        for hit in res.get("results", []):
            if hit.get("model_id") == model_id:
                return hit
        return None

    def run_test(self):
        publisher, peer = self.nodes
        for node in self.nodes:
            self.wait_until(lambda: node.getmodelnetworkinfo().get("helper_ready"), timeout=60)
        assert_equal(peer.addmodelnode(f"127.0.0.1:{self.model_ports[0]}")["ok"], True)

        self.log.info("an ordinary hosted model reaches the peer through the search sync")
        control = self.host(publisher, "plaincontrol")
        self.wait_until(lambda: self.local_hit(peer, "plaincontrol", control["model_id"]) is not None, timeout=60)

        self.log.info("a release campaign's record reaches the peer while its model is held back")
        hosted = self.host(publisher, "heldrelease")
        rel = publisher.createmodelrelease({
            "uri": hosted["uri"],
            "secret32_hex": "cd" * 32,
            "refund_height": 100000,
            "target_atoms": 5_000_000,
            "display_name": "held release sync",
            "short_description": "regtest",
        })
        assert_equal(rel["publish_state"], "published")
        assert_equal(rel["lifecycle_state"], "FUNDING")
        release_id = rel["release_id"]
        self.wait_until(lambda: self.local_hit(peer, "held release sync", rel["model_id"]) is not None, timeout=60)
        hit = self.local_hit(peer, "held release sync", rel["model_id"])
        assert release_id in json.dumps(hit), hit
        assert_equal(peer.getmodelreleaseeconomics(release_id)["lifecycle_state"], "FUNDING")


if __name__ == '__main__':
    ModelnetReleaseSearchSyncTest(__file__).main()
