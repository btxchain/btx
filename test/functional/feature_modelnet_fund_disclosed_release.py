#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""The wallet refuses to fund a release whose secret is already disclosed.

preparemodelfunding and submitmodelfunding accepted a campaign that this node
already showed as PUBLIC_RELEASED, without a warning. Its secret is public, so
the funding buys nothing and can only be refunded after refund_height. Both
calls now refuse unless allow_disclosed is set. A funding that is already in
the wallet or the mempool is still remembered (duplicate path), so its refund
terms are kept.
"""
import hashlib
import json
import os
import struct

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

MATMUL_OFF = ["-regtestmatmulbindingheight=2147483647", "-regtestmatmulproductdigestheight=2147483647",
              "-regtestmatmulv4height=2147483647", "-regtestmatmulrequireproductpayload=0"]


def write_safetensors(path, tag):
    hdr = json.dumps({"__metadata__": {"format": "pt", "case": tag},
                      "w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}).encode()
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(hdr)) + hdr + b"\0\0\0\0")


class ModelnetFundDisclosedReleaseTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-modelnet=1", "-modelbind=off", "-modelstorage=8MiB", *MATMUL_OFF]]
        self.rpc_timeout = 600

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def host_release(self, tag):
        node = self.nodes[0]
        model_dir = os.path.join(node.datadir_path, f"model-{tag}")
        os.makedirs(model_dir, exist_ok=True)
        write_safetensors(os.path.join(model_dir, f"{tag}.safetensors"), tag)
        hosted = node.hostmodel(model_dir)
        secret = hashlib.sha256(tag.encode()).hexdigest()
        rel = node.createmodelrelease({"uri": hosted["uri"], "secret32_hex": secret,
                                       "refund_height": self.refund_height, "target_atoms": 5_000_000})
        return rel["release_id"], hashlib.sha256(bytes.fromhex(secret)).hexdigest(), secret

    def terms(self, key_hash, **extra):
        return {"key_hash": key_hash, "claimant": self.claimant, "refund_height": self.refund_height,
                "amount_atoms": "2000000", "fee_cap_atoms": "1000000", "auto_pay": False, **extra}

    def disclose(self, rid, secret):
        claim = self.nodes[0].claimmodelrelease(rid, secret)
        assert_equal(claim["lifecycle_state"], "PUBLIC_RELEASED")

    def run_test(self):
        node = self.nodes[0]
        self.wait_until(lambda: node.getmodelnetworkinfo().get("helper_ready"), timeout=60)
        node.createwallet("w")
        w = node.get_wallet_rpc("w")
        self.generatetoaddress(node, 110, w.getnewaddress(), sync_fun=self.no_op)
        self.refund_height = node.getblockcount() + 40
        self.claimant = w.exportpqkey(w.getnewaddress())["pubkey"]

        self.log.info("a campaign still funding is funded as before")
        rid, key_hash, secret = self.host_release("open")
        frozen = w.preparemodelfunding(rid, self.terms(key_hash))
        signed = w.signmodelfunding(frozen["unsigned_hex"], frozen)

        self.log.info("after disclosure, prepare refuses unless allow_disclosed")
        self.disclose(rid, secret)
        assert_raises_rpc_error(-8, "PUBLIC_RELEASED: its secret is public", w.preparemodelfunding, rid, self.terms(key_hash))
        late = w.preparemodelfunding(rid, self.terms(key_hash, allow_disclosed=True))
        assert_equal(late["release_id"], rid)

        self.log.info("a funding prepared before disclosure is not broadcast after it")
        assert_raises_rpc_error(-8, "its secret is public", w.submitmodelfunding, signed["hex"], frozen)
        assert_equal(node.getmempoolinfo()["size"], 0)
        sub = w.submitmodelfunding(signed["hex"], {**frozen, "allow_disclosed": True})
        assert_equal(sub["submitted"], True)

        self.log.info("a funding already broadcast is still remembered after disclosure")
        rid2, key_hash2, secret2 = self.host_release("sent")
        frozen2 = w.preparemodelfunding(rid2, self.terms(key_hash2))
        signed2 = w.signmodelfunding(frozen2["unsigned_hex"], frozen2)
        node.sendrawtransaction(signed2["hex"])
        self.disclose(rid2, secret2)
        sub2 = w.submitmodelfunding(signed2["hex"], frozen2)
        assert_equal(sub2["duplicate"], True)
        assert_equal(node.exportmodelrecovery(rid2)["descriptor"], frozen2["descriptor"])


if __name__ == '__main__':
    ModelnetFundDisclosedReleaseTest(__file__).main()
