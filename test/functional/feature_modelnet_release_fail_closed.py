#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""createmodelrelease refuses a model it cannot encrypt; claimmodelrelease says
why nothing was unlocked.

createmodelrelease used to create the campaign anyway when the wrap failed and
name the plaintext object as the ciphertext. For a model with several files only
the first file in path order (here config.json) was wrapped. claimmodelrelease
marked the secret disclosed and reported nothing else when the secret did not
open the ciphertext.
"""

import json
import os
import struct

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, assert_raises_rpc_error

MATMUL_OFF = [
    "-regtestmatmulbindingheight=2147483647",
    "-regtestmatmulproductdigestheight=2147483647",
    "-regtestmatmulv4height=2147483647",
    "-regtestmatmulrequireproductpayload=0",
]


def safetensors_bytes(tag):
    hdr = json.dumps({
        "__metadata__": {"format": "pt", "case": tag},
        "w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]},
    }).encode()
    return struct.pack("<Q", len(hdr)) + hdr + b"\0\0\0\0"


class ModelnetReleaseFailClosedTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-modelnet=1", "-modellandiscovery=0", "-modelbind=off", "-modelstorage=64MiB", *MATMUL_OFF]]

    def skip_test_if_missing_module(self):
        self.skip_if_platform_not_posix()
        exeext = self.config["environment"].get("EXEEXT", "")
        builddir = self.config["environment"].get("BUILDDIR")
        if not builddir or not os.path.isfile(os.path.join(builddir, "bin", f"btx-modeld{exeext}")):
            if not os.environ.get("BTXMODELD"):
                raise SkipTest("btx-modeld not found")

    def host(self, tag, files):
        model_dir = os.path.join(self.nodes[0].datadir_path, f"model-{tag}")
        os.makedirs(model_dir, exist_ok=True)
        for name, data in files.items():
            with open(os.path.join(model_dir, name), "wb") as f:
                f.write(data)
        return self.nodes[0].hostmodel(model_dir)

    def create(self, uri, secret):
        return self.nodes[0].createmodelrelease({
            "uri": uri,
            "secret32_hex": secret * 32,
            "refund_height": 100000,
            "target_atoms": 5_000_000,
        })

    def run_test(self):
        node = self.nodes[0]
        self.wait_until(lambda: node.getmodelnetworkinfo().get("helper_ready"), timeout=60)

        self.log.info("a model with two files gets no campaign")
        two = self.host("two", {"config.json": b"{}", "w.safetensors": safetensors_bytes("two")})
        assert_raises_rpc_error(None, "single-file model", self.create, two["uri"], "aa")
        assert_equal(len(node.getmodelrelease().get("campaigns", [])), 0)

        self.log.info("an encrypted campaign unlocks with its own secret")
        one = self.host("one", {"w.safetensors": safetensors_bytes("one")})
        rel = self.create(one["uri"], "aa")
        assert rel["ciphertext_artifact_id"] != rel["artifact_id"]
        claim = node.claimmodelrelease(rel["release_id"], "aa" * 32)
        assert_equal(claim["plaintext_verified"], True)
        assert_equal(claim["lifecycle_state"], "PUBLIC_RELEASED")
        assert "unlock_error_code" not in claim, claim

        self.log.info("a ciphertext the secret does not open is reported")
        # A BTXENC2 object (magic, nonce, ciphertext and tag) that no key opens.
        fake = b"BTXENC2\0" + os.urandom(24) + os.urandom(64)
        enc = self.host("enc", {"model.btxenc": fake})
        rel = self.create(enc["uri"], "bb")
        assert_equal(rel["ciphertext_artifact_id"], rel["artifact_id"])
        claim = node.claimmodelrelease(rel["release_id"], "bb" * 32)
        assert_equal(claim["secret_disclosed"], True)
        assert_equal(claim["unlocked_locally"], False)
        assert_equal(claim["plaintext_verified"], False)
        assert_equal(claim["lifecycle_state"], "SECRET_DISCLOSED")
        assert_equal(claim["unlock_error_code"], "DECRYPT_FAILED")


if __name__ == '__main__':
    ModelnetReleaseFailClosedTest(__file__).main()
