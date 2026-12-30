#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A low -maxscriptsize restricts relay but still loads existing wallets.

The descriptors of a P2MR wallet have leaf scripts of about 1.3 kB. They were
checked against the relay limit while the wallet was read, so the node stopped
with "Unrecognized descriptor found" below that size.
"""
from decimal import Decimal

from test_framework.blocktools import REGTEST_GENERIC_P2P_MATMUL_ARGS
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class WalletLoadMaxScriptSizeTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [list(REGTEST_GENERIC_P2P_MATMUL_ARGS) + ["-nomodelnet", "-autoshieldcoinbase=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet("w", load_on_startup=True)
        wallet = node.get_wallet_rpc("w")
        self.generatetoaddress(node, 105, wallet.getnewaddress())
        balance = wallet.getbalance()
        descriptors = wallet.listdescriptors()
        payment = wallet.send(outputs=[{wallet.getnewaddress(): Decimal("1")}], options={"add_to_wallet": False})["hex"]
        assert_equal(node.testmempoolaccept([payment])[0]["allowed"], True)

        self.log.info("The wallet loads with a relay limit below its leaf scripts")
        self.restart_node(0, self.extra_args[0] + ["-maxscriptsize=1000"])
        assert "w" in node.listwallets()
        wallet = node.get_wallet_rpc("w")
        assert_equal(wallet.getbalance(), balance)
        assert_equal([d["desc"] for d in wallet.listdescriptors()["descriptors"]], [d["desc"] for d in descriptors["descriptors"]])
        address = wallet.getnewaddress()
        assert_equal(wallet.getaddressinfo(address)["ismine"], True)
        node.createwallet("second")

        self.log.info("The relay limit itself still applies")
        result = node.testmempoolaccept([payment])[0]
        assert_equal(result["allowed"], False)
        assert "script-size" in result["reject-reason"], result

        self.log.info("The default limit accepts the payment again")
        self.restart_node(0)
        assert_equal(node.testmempoolaccept([payment])[0]["allowed"], True)


if __name__ == '__main__':
    WalletLoadMaxScriptSizeTest(__file__).main()
