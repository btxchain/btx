#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit/.
"""Test that walletcreatefundedpsbt sizes P2MR inputs for the selected p2mr_leaf."""

from decimal import Decimal
import hashlib

from test_framework.messages import COIN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than_or_equal,
    assert_raises_rpc_error,
)


class WalletFundedPsbtP2MRLeafTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[
            "-corepolicy=0",
            "-fallbackfee=0.00001",
            "-autoshieldcoinbase=0",
            "-modelnet=0",
            "-modelbind=off",
            "-regtestmatmulbindingheight=2147483647",
            "-regtestmatmulproductdigestheight=2147483647",
            "-regtestmatmulv4height=2147483647",
            "-regtestmatmulrequireproductpayload=0",
        ]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def checksummed(self, desc):
        return f"{desc}#{self.nodes[0].getdescriptorinfo(desc)['checksum']}"

    def sign_and_check_relay(self, wallet, funded_res, expected_min_rate=Decimal("1"), expected_inputs=None, check_max_rate=True):
        node = self.nodes[0]
        processed = wallet.walletprocesspsbt(funded_res["psbt"])
        assert_equal(processed["complete"], True)
        finalized = node.finalizepsbt(processed["psbt"])
        assert_equal(finalized["complete"], True)
        if expected_inputs is not None:
            dec = node.decoderawtransaction(finalized["hex"])
            assert_equal(len(dec["vin"]), expected_inputs)
        accept = node.testmempoolaccept([finalized["hex"]])[0]
        assert accept["allowed"], f"testmempoolaccept rejected funded tx: {accept}"
        paid_rate = Decimal(accept["fees"]["base"]) * COIN / Decimal(accept["vsize"])
        assert_greater_than_or_equal(paid_rate, expected_min_rate)
        if check_max_rate:
            assert paid_rate < expected_min_rate * Decimal("1.05"), f"unexpectedly high rate {paid_rate}"
        return accept, finalized["hex"]

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="funder")
        node.createwallet(wallet_name="spender")
        funder = node.get_wallet_rpc("funder")
        spender = node.get_wallet_rpc("spender")

        mine_addr = funder.getnewaddress()
        self.generatetoaddress(node, 110, mine_addr, sync_fun=self.no_op)

        addr_a = spender.getnewaddress()
        addr_b = spender.getnewaddress()
        addr_tight = spender.getnewaddress()
        addr_extra = spender.getnewaddress()
        dest = funder.getnewaddress()

        funder.send(
            outputs=[
                {addr_a: Decimal("1.0")},
                {addr_b: Decimal("1.0")},
                {addr_tight: Decimal("0.00015000")},
                {addr_extra: Decimal("0.01000000")},
            ],
            options={"fee_rate": 5},
        )
        self.generatetoaddress(node, 1, mine_addr, sync_fun=self.no_op)

        utxos = {u["address"]: u for u in spender.listunspent()}

        self.log.info("1. p2mr_leaf index 1 (SLH-DSA leaf) sizes fee for 10,000 vB sigops")
        u_a = utxos[addr_a]
        funded_idx = spender.walletcreatefundedpsbt(
            inputs=[{"txid": u_a["txid"], "vout": u_a["vout"], "p2mr_leaf": 1}],
            outputs=[{dest: Decimal("0.5")}],
            options={"fee_rate": 1, "add_inputs": False},
        )
        accept_idx, _ = self.sign_and_check_relay(spender, funded_idx, expected_inputs=1)
        assert_greater_than_or_equal(accept_idx["vsize"], 10000)

        decoded_psbt = node.decodepsbt(funded_idx["psbt"])
        slh_leaf_hex = decoded_psbt["inputs"][0]["p2mr_leaf_script"]

        self.log.info("2. p2mr_leaf script hex selects and sizes the same SLH-DSA leaf")
        u_b = utxos[addr_b]
        psbt_b_raw = node.createpsbt([{"txid": u_b["txid"], "vout": u_b["vout"]}], [{dest: Decimal("0.5")}])
        psbt_b_leaf = spender.walletprocesspsbt(
            psbt_b_raw,
            {"sign": False, "finalize": False, "p2mr_leaf": {f"{u_b['txid']}:{u_b['vout']}": 1}},
        )["psbt"]
        slh_leaf_hex_b = node.decodepsbt(psbt_b_leaf)["inputs"][0]["p2mr_leaf_script"]
        funded_hex = spender.walletcreatefundedpsbt(
            inputs=[{"txid": u_b["txid"], "vout": u_b["vout"], "p2mr_leaf": slh_leaf_hex_b}],
            outputs=[{dest: Decimal("0.5")}],
            options={"fee_rate": 1, "add_inputs": False},
        )
        accept_hex, _ = self.sign_and_check_relay(spender, funded_hex, expected_inputs=1)
        assert_equal(accept_hex["vsize"], accept_idx["vsize"])
        assert_equal(funded_hex["fee"], funded_idx["fee"])

        self.log.info("3. Control: p2mr_leaf 0 uses ML-DSA-44 and needs only u_tight")
        u_tight = utxos[addr_tight]
        u_extra = utxos[addr_extra]
        funded_ml = spender.walletcreatefundedpsbt(
            inputs=[{"txid": u_tight["txid"], "vout": u_tight["vout"], "p2mr_leaf": 0}],
            outputs=[{dest: Decimal("0.00010000")}],
            options={"fee_rate": 1, "add_inputs": True},
        )
        # Only u_tight is needed when using ML-DSA-44 (~3,917 sat fee <= 5,000 sat slack).
        self.sign_and_check_relay(spender, funded_ml, expected_inputs=1, check_max_rate=False)

        self.log.info("4. With p2mr_leaf 1 (SLH-DSA), coin selection must add u_extra")
        funded_slh_add = spender.walletcreatefundedpsbt(
            inputs=[{"txid": u_tight["txid"], "vout": u_tight["vout"], "p2mr_leaf": 1}],
            outputs=[{dest: Decimal("0.00010000")}],
            options={"fee_rate": 1, "add_inputs": True},
        )
        self.sign_and_check_relay(spender, funded_slh_add, expected_inputs=2)

        self.log.info("5. HTLC descriptor: explicit p2mr_leaf sizes chosen SLH-DSA claim leaf")
        desc = [d for d in spender.listdescriptors(True)["descriptors"] if d["active"] and not d["internal"]][0]["desc"]
        seed_expr = desc[desc.index("pqhd("):desc.index("/*)") + 3]
        slh_pub = spender.exportpqkey(addr_a, "slh-dsa-shake-128s")["key"]
        refund_pub = funder.exportpqkey(funder.getnewaddress())["key"]
        secret = bytes.fromhex("42" * 32)
        hashlock = hashlib.sha256(secret).hexdigest()
        lock = node.getblockcount() + 100
        htlc_desc_priv = self.checksummed(
            f"mr(htlc_sha256({hashlock},pk_slh({seed_expr})),refund({lock},{refund_pub}))"
        )
        htlc_desc_pub = self.checksummed(
            f"mr(htlc_sha256({hashlock},{slh_pub}),refund({lock},{refund_pub}))"
        )
        # Use a fixed pubkey / index-0 derived key at index 0
        htlc_wallet_name = "htlc_w"
        node.createwallet(wallet_name=htlc_wallet_name, blank=True)
        htlc_w = node.get_wallet_rpc(htlc_wallet_name)
        res_imp = htlc_w.importdescriptors([{"desc": htlc_desc_priv, "range": [0, 0], "timestamp": "now", "active": False}])
        assert res_imp[0]["success"], res_imp
        htlc_addr = node.deriveaddresses(htlc_desc_pub)[0]
        htlc_txid = funder.sendtoaddress(htlc_addr, Decimal("1.0"))
        self.generatetoaddress(node, 1, mine_addr, sync_fun=self.no_op)
        htlc_utxo = htlc_w.listunspent()[0]
        funded_htlc = htlc_w.walletcreatefundedpsbt(
            inputs=[{"txid": htlc_utxo["txid"], "vout": htlc_utxo["vout"], "p2mr_leaf": 0}],
            outputs=[{dest: Decimal("0.999")}],
            options={"fee_rate": 1, "add_inputs": False, "changeAddress": dest},
        )
        presigned = htlc_w.walletprocesspsbt(funded_htlc["psbt"], {"htlc_presign": True})
        final_htlc = node.finalizepsbt(presigned["psbt"], True, [secret.hex()])
        assert_equal(final_htlc["complete"], True)
        accept_htlc = node.testmempoolaccept([final_htlc["hex"]])[0]
        assert accept_htlc["allowed"], f"HTLC claim rejected: {accept_htlc}"

        self.log.info("6. Invalid p2mr_leaf rejects before locking UTXOs")
        assert_equal(spender.listlockunspent(), [])
        for bad_leaf in (99, "deadbeef"):
            assert_raises_rpc_error(
                None,
                None,
                spender.walletcreatefundedpsbt,
                inputs=[{"txid": u_extra["txid"], "vout": u_extra["vout"], "p2mr_leaf": bad_leaf}],
                outputs=[{dest: Decimal("0.001")}],
                options={"fee_rate": 1, "add_inputs": False, "lock_unspents": True},
            )
            assert_equal(spender.listlockunspent(), [])


if __name__ == "__main__":
    WalletFundedPsbtP2MRLeafTest(__file__).main()
