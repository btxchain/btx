#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""The block template leaves out a non-financial P2MR witness once content elimination is active.

From the activation height ConnectBlock rejects a non-financial P2MR witness
(bad-txns-nonfinancial-witness). Relay policy keeps such a spend out of the
mempool by default, but not with -acceptnonstdtxn, and a spend admitted before
the fork stays. If the template selected it, TestBlockValidity failed and the
miner fell back to an empty block, leaving out every other transaction too.
"""

from decimal import Decimal

from test_framework.address import program_to_witness
from test_framework.messages import CTransaction, CTxInWitness, from_hex, ser_compact_size, sha256
from test_framework.script import CScript, OP_DROP, OP_TRUE
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

ACTIVATION_HEIGHT = 130
P2MR_LEAF_VERSION = 0xC2
COIN = 100_000_000


class MiningContentEliminationWitnessTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.rpc_timeout = 240
        self.extra_args = [[f"-regtestcontenteliminationheight={ACTIVATION_HEIGHT}", "-acceptnonstdtxn=1"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    @staticmethod
    def _tagged_hash(tag, payload):
        tag_hash = sha256(tag.encode("utf8"))
        return sha256(tag_hash + tag_hash + payload)

    def fund_leaf(self, wallet, tag_byte):
        """A single-leaf P2MR output whose leaf `<data> OP_DROP OP_TRUE` is non-financial."""
        leaf = CScript([bytes([tag_byte]) * 64, OP_DROP, OP_TRUE])
        payload = bytes([P2MR_LEAF_VERSION]) + ser_compact_size(len(leaf)) + bytes(leaf)
        address = program_to_witness(2, self._tagged_hash("P2MRLeaf", payload))
        return {"leaf": leaf, "address": address, "txid": wallet.sendtoaddress(address, Decimal("1.0"))}

    def spend_leaf(self, node, wallet, funded):
        decoded = node.decoderawtransaction(wallet.gettransaction(funded["txid"])["hex"])
        vout = next(o["n"] for o in decoded["vout"] if o.get("scriptPubKey", {}).get("address") == funded["address"])
        raw = node.createrawtransaction([{"txid": funded["txid"], "vout": vout}],
                                        {wallet.getnewaddress(address_type="p2mr"): Decimal("0.999")})
        tx = from_hex(CTransaction(), raw)
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(funded["leaf"]), bytes([P2MR_LEAF_VERSION])]
        return node.sendrawtransaction(tx.serialize_with_witness().hex())

    def assert_template_block_skips(self, node, wallet):
        payment = wallet.sendtoaddress(wallet.getnewaddress(address_type="p2mr"), Decimal("0.1"))
        with node.assert_debug_log([], unexpected_msgs=["TestBlockValidity failed", "retrying with an empty template"]):
            block_hash = self.generatetoaddress(node, 1, wallet.getnewaddress(address_type="p2mr"))[0]
        # The other transactions are mined; the non-financial spend stays behind in the mempool.
        assert payment in node.getblock(block_hash, 1)["tx"]

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="w", descriptors=True)
        wallet = node.get_wallet_rpc("w")
        self.generatetoaddress(node, 110, wallet.getnewaddress(address_type="p2mr"))
        before = self.fund_leaf(wallet, 0x43)
        after = self.fund_leaf(wallet, 0x44)
        self.generate(node, 1)

        self.log.info("A non-financial spend admitted before the fork and kept out of blocks until then")
        early = self.spend_leaf(node, wallet, before)
        node.prioritisetransaction(early, 0, -COIN)
        self.generate(node, (ACTIVATION_HEIGHT - 1) - node.getblockcount())
        node.prioritisetransaction(early, 0, COIN)
        assert early in node.getrawmempool()

        self.log.info("The block at the activation height leaves it out and keeps the other transactions")
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT - 1)
        self.assert_template_block_skips(node, wallet)

        self.log.info("A non-financial spend sent after the fork is admitted with -acceptnonstdtxn and also left out")
        node.prioritisetransaction(early, 0, -COIN)
        late = self.spend_leaf(node, wallet, after)
        assert late in node.getrawmempool()
        self.assert_template_block_skips(node, wallet)


if __name__ == "__main__":
    MiningContentEliminationWitnessTest(__file__).main()
