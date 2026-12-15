#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Mempool admission and recheck at the content-elimination height.

From nContentEliminationHeight a block cannot include a non-coinbase OP_RETURN
output or a non-financial P2MR witness. Relay policy keeps both out by default,
but -datacarrier=1 and -acceptnonstdtxn=1 let them in. The mempool applies the
block rules for the next block on top of that:

- next block below the height: both are admitted (under that policy);
- the tip reaches the height minus one: the ones in the mempool are removed;
- next block at the height: both are refused;
- a reorg back below the height admits them again, and reconnecting the block
  removes them again;
- a normal payment is still admitted.
"""
from decimal import Decimal

from test_framework.address import program_to_witness
from test_framework.messages import (
    CTransaction,
    CTxInWitness,
    CTxOut,
    from_hex,
    ser_compact_size,
    sha256,
)
from test_framework.script import CScript, OP_DROP, OP_RETURN, OP_TRUE
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

ACTIVATION_HEIGHT = 130
P2MR_LEAF_VERSION = 0xC2
OP_RETURN_PAYLOAD = b"META" + b"\xa1" * 32


class MempoolContentEliminationTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[
            f"-regtestcontenteliminationheight={ACTIVATION_HEIGHT}",
            "-acceptnonstdtxn=1",
            "-datacarrier=1",
            "-debug=mempool",
        ]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    @staticmethod
    def tagged_hash(tag, payload):
        tag_hash = sha256(tag.encode("utf8"))
        return sha256(tag_hash + tag_hash + payload)

    def fund_data_leaf(self, tag_byte):
        """A P2MR output whose only leaf is `<64 bytes> OP_DROP OP_TRUE`."""
        leaf = CScript([bytes([tag_byte]) * 64, OP_DROP, OP_TRUE])
        leaf_hash = self.tagged_hash(
            "P2MRLeaf", bytes([P2MR_LEAF_VERSION]) + ser_compact_size(len(leaf)) + bytes(leaf))
        address = program_to_witness(2, leaf_hash)
        txid = self.wallet.sendtoaddress(address, Decimal("1.0"))
        decoded = self.nodes[0].decoderawtransaction(self.wallet.gettransaction(txid)["hex"])
        vout = [o["n"] for o in decoded["vout"] if o["scriptPubKey"].get("address") == address][0]
        return {"leaf": leaf, "txid": txid, "vout": vout}

    def data_leaf_spend(self, coin):
        raw = self.nodes[0].createrawtransaction(
            [{"txid": coin["txid"], "vout": coin["vout"]}],
            {self.wallet.getnewaddress(address_type="p2mr"): Decimal("0.999")})
        tx = from_hex(CTransaction(), raw)
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(coin["leaf"]), bytes([P2MR_LEAF_VERSION])]
        return tx.serialize_with_witness().hex()

    def opreturn_tx(self, utxo):
        raw = self.nodes[0].createrawtransaction(
            [{"txid": utxo["txid"], "vout": utxo["vout"]}],
            {self.wallet.getnewaddress(address_type="p2mr"): utxo["amount"] - Decimal("0.001")})
        tx = from_hex(CTransaction(), raw)
        tx.vout.append(CTxOut(nValue=0, scriptPubKey=CScript([OP_RETURN, OP_RETURN_PAYLOAD])))
        signed = self.wallet.signrawtransactionwithwallet(tx.serialize().hex())
        assert_equal(signed["complete"], True)
        return signed["hex"]

    def empty_block(self):
        return self.generateblock(self.nodes[0], self.burn_addr, [], sync_fun=self.no_op)["hash"]

    def removal_log(self, txid, reason):
        return f"removing mempool tx {txid}: {reason} at height {ACTIVATION_HEIGHT}"

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="w")
        node.createwallet(wallet_name="miner")
        self.wallet = node.get_wallet_rpc("w")
        # Coinbases after setup go to another wallet, so no spend below depends
        # on a coinbase that a one-block reorg makes immature again.
        self.burn_addr = node.get_wallet_rpc("miner").getnewaddress(address_type="p2mr")
        self.generatetoaddress(node, 110, self.wallet.getnewaddress(address_type="p2mr"), sync_fun=self.no_op)

        leaf_a = self.fund_data_leaf(0x41)
        leaf_b = self.fund_data_leaf(0x42)
        self.generatetoaddress(node, 1, self.burn_addr, sync_fun=self.no_op)
        utxos = sorted(self.wallet.listunspent(1), key=lambda u: u["amount"], reverse=True)
        self.generatetoaddress(node, ACTIVATION_HEIGHT - 2 - node.getblockcount(), self.burn_addr, sync_fun=self.no_op)
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT - 2)

        self.log.info("Next block below the height: both kinds are admitted")
        spend_a = node.sendrawtransaction(self.data_leaf_spend(leaf_a))
        opreturn_1 = node.sendrawtransaction(self.opreturn_tx(utxos[0]))
        assert_equal(set(node.getrawmempool()), {spend_a, opreturn_1})

        self.log.info("Tip reaches the height minus one: both are removed")
        with node.assert_debug_log(expected_msgs=[
                self.removal_log(spend_a, "bad-txns-nonfinancial-witness"),
                self.removal_log(opreturn_1, "bad-txns-opreturn-forbidden")]):
            crossing_block = self.empty_block()
        assert_equal(node.getrawmempool(), [])

        self.log.info("Next block at the height: both are refused")
        spend_b_hex = self.data_leaf_spend(leaf_b)
        assert_raises_rpc_error(-26, "bad-txns-nonfinancial-witness", node.sendrawtransaction, spend_b_hex)
        assert_raises_rpc_error(-26, "bad-txns-opreturn-forbidden", node.sendrawtransaction, self.opreturn_tx(utxos[1]))
        assert_equal(node.getrawmempool(), [])

        self.log.info("Reorg back below the height: the spend is admitted again")
        node.invalidateblock(crossing_block)
        assert_equal(node.getblockcount(), ACTIVATION_HEIGHT - 2)
        spend_b = node.sendrawtransaction(spend_b_hex)
        assert_equal(node.getrawmempool(), [spend_b])

        self.log.info("Reconnecting the block removes it again")
        with node.assert_debug_log(expected_msgs=[self.removal_log(spend_b, "bad-txns-nonfinancial-witness")]):
            node.reconsiderblock(crossing_block)
        assert_equal(node.getbestblockhash(), crossing_block)
        assert_equal(node.getrawmempool(), [])

        self.log.info("A normal payment is still admitted")
        payment = self.wallet.sendtoaddress(self.wallet.getnewaddress(address_type="p2mr"), Decimal("0.1"))
        assert_equal(node.getrawmempool(), [payment])


if __name__ == "__main__":
    MempoolContentEliminationTest(__file__).main()
