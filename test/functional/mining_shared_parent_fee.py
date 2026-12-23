#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A transaction enters the block template once another child has paid for its parent.

Parent P pays less than -blockmintxfee. Child c1 pays enough for P and itself.
Child c2 pays more than -blockmintxfee for itself, but not for P and itself.
When c1 brings P into the template, c2 has no unconfirmed parent left to pay
for, so it belongs in the same block.
"""
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework

SAT = Decimal("0.00000001")
BLOCK_MIN_FEE = Decimal("0.001")


class MiningSharedParentFeeTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-nomodelnet", "-modelbind=off", "-swapnet=0", "-autoshieldcoinbase=0",
                            "-minrelaytxfee=0.00001", f"-blockmintxfee={BLOCK_MIN_FEE}"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def send(self, inputs, outputs):
        node = self.nodes[0]
        signed = self.wallet.signrawtransactionwithwallet(node.createrawtransaction(inputs, outputs))
        assert signed["complete"], signed
        txid = node.sendrawtransaction(signed["hex"], 0)
        return txid, node.getmempoolentry(txid)["vsize"]

    def run_test(self):
        node = self.nodes[0]
        self.wallet = node.get_wallet_rpc(self.default_wallet_name)
        self.generatetoaddress(node, 103, self.wallet.getnewaddress())

        coin = self.wallet.listunspent()[0]
        value = coin["amount"]
        count = 40
        each = (value / count).quantize(SAT)
        parent_fee = Decimal("0.0002")
        outputs = [{self.wallet.getnewaddress(): each} for _ in range(count - 1)]
        outputs.append({self.wallet.getnewaddress(): value - each * (count - 1) - parent_fee})
        parent, parent_size = self.send([{"txid": coin["txid"], "vout": coin["vout"]}], outputs)

        paying, child_size = self.send([{"txid": parent, "vout": 0}],
                                       [{self.wallet.getnewaddress(): each - Decimal("0.05")}])
        fee = (BLOCK_MIN_FEE * 3 / 2 * child_size / 1000).quantize(SAT)
        other, other_size = self.send([{"txid": parent, "vout": 1}], [{self.wallet.getnewaddress(): each - fee}])

        # The case under test: enough alone, not enough together with the parent.
        assert parent_fee * 1000 / parent_size < BLOCK_MIN_FEE
        assert fee * 1000 / other_size > BLOCK_MIN_FEE
        assert (fee + parent_fee) * 1000 / (other_size + parent_size) < BLOCK_MIN_FEE

        self.log.info("The block holds the parent and both children")
        block = node.getblock(self.generatetoaddress(node, 1, self.wallet.getnewaddress())[0])["tx"]
        assert parent in block
        assert paying in block
        assert other in block, "the second child was left out although its parent is in the block"


if __name__ == "__main__":
    MiningSharedParentFeeTest(__file__).main()
