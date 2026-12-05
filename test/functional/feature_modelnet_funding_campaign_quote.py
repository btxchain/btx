#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A funding quote is checked against the campaign its release_id names.

preparemodelfunding with an options object, signmodelfunding,
submitmodelfunding and exportmodelrecovery with an options object pass no
positional release_id; the release_id is in the options or the frozen quote.
The signed-campaign refund_height check must use that release_id:
- with one local campaign, a quote for another release is not held to the
  local campaign's refund_height;
- with two local campaigns, an options object is still held to the campaign
  it names, and an empty refund_height is filled from it;
- exportmodelrecovery with an options object finds the persisted terms;
- exportmodelrecovery keeps the refund_height a funding was made with, also
  when the signed campaign names another one.
"""
import hashlib
import json
import os
import struct

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

MATMUL_OFF = ["-regtestmatmulbindingheight=2147483647", "-regtestmatmulproductdigestheight=2147483647",
              "-regtestmatmulv4height=2147483647", "-regtestmatmulrequireproductpayload=0"]
MISMATCH = "refund_height does not match the signed release campaign"


def write_safetensors(path):
    hdr = json.dumps({"__metadata__": {"format": "pt"},
                      "w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}).encode()
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(hdr)) + hdr + b"\0\0\0\0")


class ModelnetFundingCampaignQuoteTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-modelnet=1", "-modelbind=off", "-modelstorage=8MiB", *MATMUL_OFF]]
        self.rpc_timeout = 600

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def host_release(self, node, tag, refund_height):
        model_dir = os.path.join(node.datadir_path, "model")
        os.makedirs(model_dir, exist_ok=True)
        mp = os.path.join(model_dir, f"{tag}.safetensors")
        write_safetensors(mp)
        hosted = node.hostmodel(mp)
        secret = hashlib.sha256(tag.encode()).digest()
        rel = node.createmodelrelease({"uri": hosted["uri"], "secret32_hex": secret.hex(),
                                       "refund_height": refund_height, "target_atoms": 5_000_000,
                                       "display_name": tag})
        rid = rel["release_id"]
        camp = node.getmodelrelease(rid)["campaigns"][0]
        assert_equal(camp["signed_static"], True)
        assert_equal(camp["refund_height"], refund_height)
        return rid, rel.get("key_hash") or hashlib.sha256(secret).hexdigest()

    def terms(self, w, key_hash, refund_height=None):
        t = {"key_hash": key_hash, "claimant": w.exportpqkey(w.getnewaddress())["pubkey"],
             "amount_atoms": "2000000", "fee_cap_atoms": "1000000", "auto_pay": False,
             "automatic_spend_atoms": "0"}
        if refund_height is not None:
            t["refund_height"] = refund_height
        return t

    def run_test(self):
        node = self.nodes[0]
        self.wait_until(lambda: node.getmodelnetworkinfo().get("helper_ready"), timeout=60)
        node.createwallet("w")
        w = node.get_wallet_rpc("w")
        self.generatetoaddress(node, 110, w.getnewaddress(), sync_fun=self.no_op)
        h = node.getblockcount()

        rid_a, kh_a = self.host_release(node, "relA", h + 40)

        self.log.info("One local campaign: a quote for another release is not held to its refund_height")
        other = hashlib.sha384(b"no local campaign").hexdigest()
        frozen = w.preparemodelfunding(other, self.terms(w, hashlib.sha256(b"other").hexdigest(), h + 50))
        assert_equal(frozen["refund_height"], h + 50)
        signed = w.signmodelfunding(frozen["unsigned_hex"], frozen)
        assert signed["hex"]

        self.host_release(node, "relB", h + 60)

        self.log.info("Two local campaigns: an options object is held to the campaign it names")
        named = {**self.terms(w, kh_a, h + 50), "release_id": rid_a}
        assert_raises_rpc_error(-8, MISMATCH, w.preparemodelfunding, named)
        assert_raises_rpc_error(-8, MISMATCH, w.preparemodelfunding, rid_a, self.terms(w, kh_a, h + 50))

        self.log.info("Two local campaigns: an options object without refund_height takes the named campaign's")
        frozen_a = w.preparemodelfunding({**self.terms(w, kh_a), "release_id": rid_a})
        assert_equal(frozen_a["release_id"], rid_a)
        assert_equal(frozen_a["refund_height"], h + 40)
        signed_a = w.signmodelfunding(frozen_a["unsigned_hex"], frozen_a)
        assert_equal(w.submitmodelfunding(signed_a["hex"], frozen_a)["submitted"], True)

        self.log.info("exportmodelrecovery with an options object finds the persisted terms")
        rec = node.exportmodelrecovery({"release_id": rid_a})
        assert "error" not in rec, rec.get("error")
        assert_equal(rec.get("descriptor"), frozen_a["descriptor"])
        assert_equal(rec.get("output_script"), frozen_a["output_script"])

        self.log.info("exportmodelrecovery keeps the refund_height a funding was made with")
        rid_c, kh_c = self.host_release(node, "relC", h + 70)
        # While the helper is down nothing checks a quote against the signed
        # campaign, so this funding keeps a refund_height of its own.
        self.restart_node(0, extra_args=["-modelnet=0", "-modelbind=off", "-modelstorage=8MiB", *MATMUL_OFF])
        if "w" not in node.listwallets():
            node.loadwallet("w")
        w = node.get_wallet_rpc("w")
        frozen_c = w.preparemodelfunding(rid_c, self.terms(w, kh_c, h + 80))
        assert_equal(frozen_c["refund_height"], h + 80)
        assert f"refund({h + 80}," in frozen_c["descriptor"], frozen_c["descriptor"]
        signed_c = w.signmodelfunding(frozen_c["unsigned_hex"], frozen_c)
        assert_equal(w.submitmodelfunding(signed_c["hex"], frozen_c)["submitted"], True)

        self.restart_node(0, extra_args=self.extra_args[0])
        self.wait_until(lambda: node.getmodelnetworkinfo().get("helper_ready"), timeout=60)
        if "w" not in node.listwallets():
            node.loadwallet("w")
        assert_equal(node.getmodelrelease(rid_c)["campaigns"][0]["refund_height"], h + 70)
        # The persisted refund_height, not the campaign's: it is the height in
        # the descriptor of the output being recovered.
        rec = node.exportmodelrecovery(rid_c)
        assert "error" not in rec, rec.get("error")
        assert_equal(rec.get("descriptor"), frozen_c["descriptor"])
        assert_equal(rec.get("refund_height"), h + 80)
        # The funding's own terms are not refused for differing from the campaign.
        own_terms = {"release_id": rid_c, "key_hash": kh_c, "claimant": frozen_c["claimant"],
                     "refund_pubkey": frozen_c["refund_pubkey"], "refund_height": h + 80}
        rec = node.exportmodelrecovery(own_terms)
        assert "error" not in rec, rec.get("error")
        assert_equal(rec.get("descriptor"), frozen_c["descriptor"])
        assert_equal(rec.get("refund_height"), h + 80)
        # Without the wallet the same terms still give the funding's descriptor.
        node.unloadwallet("w")  # w was taken before the last restart; its RPC cookie is stale
        rec = node.exportmodelrecovery(own_terms)
        assert "error" not in rec, rec.get("error")
        assert_equal(rec.get("output_script"), frozen_c["output_script"])
        assert_equal(rec.get("refund_height"), h + 80)
        # Terms without a refund_height still take the signed campaign's.
        rec = node.exportmodelrecovery({k: v for k, v in own_terms.items() if k != "refund_height"})
        assert_equal(rec.get("refund_height"), h + 70)


if __name__ == "__main__":
    ModelnetFundingCampaignQuoteTest(__file__).main()
