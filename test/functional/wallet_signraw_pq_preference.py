#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit/.
"""Test that signrawtransactionwithwallet signs the P2MR leaf fundrawtransaction sized the fee for."""

from decimal import Decimal

from test_framework.messages import COIN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than_or_equal,
    assert_raises_rpc_error,
)

FEE_RATE = 2


class WalletSignrawPQPreferenceTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[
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

    def paid_rate(self, tx_hex):
        accept = self.nodes[0].testmempoolaccept([tx_hex])[0]
        assert accept["allowed"], accept
        return accept["vsize"], Decimal(accept["fees"]["base"]) * COIN / accept["vsize"]

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="funder")
        funder = node.get_wallet_rpc("funder")
        node.createwallet(wallet_name="w")
        w = node.get_wallet_rpc("w")
        self.generatetoaddress(node, 110, funder.getnewaddress(), sync_fun=self.no_op)
        funder.sendtoaddress(w.getnewaddress(), Decimal("1"))
        self.generatetoaddress(node, 1, funder.getnewaddress(), sync_fun=self.no_op)
        dest = funder.getnewaddress()

        for algo in ("slh_dsa_128s", "ml_dsa_44"):
            self.log.info(f"fundrawtransaction and signrawtransactionwithwallet with preferred_pq_algo {algo}")
            raw = w.createrawtransaction([], [{dest: Decimal("0.5")}])
            funded = w.fundrawtransaction(raw, {"fee_rate": FEE_RATE, "preferred_pq_algo": algo})
            signed = w.signrawtransactionwithwallet(hexstring=funded["hex"], preferred_pq_algo=algo)
            assert_equal(signed["complete"], True)
            vsize, rate = self.paid_rate(signed["hex"])
            self.log.info(f"  vsize {vsize}, paid {rate:.3f} sat/vB for {FEE_RATE} requested")
            assert_greater_than_or_equal(rate, Decimal(FEE_RATE))
            assert rate < Decimal(FEE_RATE) * Decimal("1.05"), f"paid {rate} sat/vB for {FEE_RATE} requested"
            if algo == "slh_dsa_128s":
                assert_greater_than_or_equal(vsize, 10000)

        self.log.info("An unknown algorithm is refused")
        raw = w.createrawtransaction([], [{dest: Decimal("0.5")}])
        funded = w.fundrawtransaction(raw, {"fee_rate": FEE_RATE})
        assert_raises_rpc_error(-8, None, w.signrawtransactionwithwallet, hexstring=funded["hex"], preferred_pq_algo="rsa")


if __name__ == "__main__":
    WalletSignrawPQPreferenceTest(__file__).main()
