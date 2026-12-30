#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Verify bumpfee and psbtbumpfee preserve SLH-DSA sizing and mempool-valid fees."""
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than


class WalletP2MRBumpfeeSlhdsaTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.wallet_names = []
        self.extra_args = [[
            "-autoshieldcoinbase=0", "-modelnet=0", "-modelbind=off", "-txindex=1",
            "-regtestmatmulbindingheight=2147483647",
            "-regtestmatmulproductdigestheight=2147483647",
            "-regtestmatmulv4height=2147483647",
            "-regtestmatmulrequireproductpayload=0",
            "-fallbackfee=0.0001",
        ]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet("miner")
        miner = node.get_wallet_rpc("miner")
        miner_addr = miner.getnewaddress("", "p2mr")
        self.generatetoaddress(node, 105, miner_addr)

        node.createwallet("sender")
        w = node.get_wallet_rpc("sender")
        src = w.getnewaddress("", "p2mr")
        dest = miner.getnewaddress("", "p2mr")
        miner.sendtoaddress(src, Decimal("5.0"))
        self.generatetoaddress(node, 1, miner_addr)

        # 1. Create an SLH-DSA transaction at 10 sat/vB (~10,000 vB, 0.001 BTX fee).
        sent1 = w.send(outputs=[{dest: Decimal("1.0")}], options={"preferred_pq_algo": "slh-dsa-128s", "fee_rate": 10})
        txid1 = sent1["txid"]
        assert txid1 in node.getrawmempool()
        orig_fee1 = Decimal("0.001")

        # 2. psbtbumpfee with omitted fee_rate must produce a fee > origfee and sign+pass mempool accept.
        psbt_bump = w.psbtbumpfee(txid1)
        assert_equal(psbt_bump.get("errors", []), [])
        assert_greater_than(Decimal(str(psbt_bump["fee"])), orig_fee1)
        proc_psbt = w.walletprocesspsbt(psbt_bump["psbt"])
        assert_equal(proc_psbt["complete"], True)
        fin_psbt = w.finalizepsbt(proc_psbt["psbt"])
        assert_equal(fin_psbt["complete"], True)
        dec_psbt = node.decoderawtransaction(fin_psbt["hex"])
        assert_greater_than(dec_psbt["vsize"], 7000)
        tma = node.testmempoolaccept([fin_psbt["hex"]])
        assert_equal(tma[0]["allowed"], True)

        # 3. bumpfee with explicit slightly higher fee_rate (12 > 10 sat/vB) on SLH-DSA tx must succeed and replace in mempool.
        bump_tight = w.bumpfee(txid1, {"fee_rate": 12})
        txid1_tight = bump_tight["txid"]
        assert_greater_than(Decimal(str(bump_tight["fee"])), orig_fee1)
        assert txid1_tight in node.getrawmempool()
        assert txid1 not in node.getrawmempool()
        dec_tight = node.getrawtransaction(txid1_tight, True)
        assert_greater_than(dec_tight["vsize"], 7000)

        # 4. Mine and test default bumpfee (omitted fee_rate) on another SLH-DSA tx.
        self.generatetoaddress(node, 1, miner_addr)
        sent2 = w.send(outputs=[{dest: Decimal("0.5")}], options={"preferred_pq_algo": "slh-dsa-128s", "fee_rate": 10})
        txid2 = sent2["txid"]
        bump_def = w.bumpfee(txid2)
        txid2_def = bump_def["txid"]
        assert_greater_than(Decimal(str(bump_def["fee"])), Decimal(str(bump_def["origfee"])))
        assert txid2_def in node.getrawmempool()
        assert txid2 not in node.getrawmempool()
        dec_def = node.getrawtransaction(txid2_def, True)
        assert_greater_than(dec_def["vsize"], 7000)


if __name__ == "__main__":
    WalletP2MRBumpfeeSlhdsaTest(__file__).main()
