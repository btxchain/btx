#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""preferred_pq_algo reaches the signer of send, sendall and walletprocesspsbt.

A default wallet coin commits to an ML-DSA-44 leaf and an SLH-DSA-128s backup
leaf. send, sendall and walletprocesspsbt sign through FillPSBT. The fee is
sized for the leaf preferred_pq_algo picks, so the signer must use that leaf.

Checks (every signed spend pays the requested fee rate on the mempool vsize):
- without a preference send, sendall and walletprocesspsbt sign the ML-DSA leaf;
- send and sendall with "slh_dsa_128s" sign the SLH-DSA leaf (send used to
  size for SLH-DSA and sign ML-DSA, paying about 2.5 times the rate);
- send with "ml_dsa_44" signs the ML-DSA leaf;
- walletprocesspsbt with the "slh_dsa_128s" that walletcreatefundedpsbt sized
  for signs the SLH-DSA leaf;
- a leaf selected with p2mr_leaf is kept whatever the preference;
- walletprocesspsbt refuses an invalid preferred_pq_algo.
"""
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than_or_equal,
    assert_raises_rpc_error,
)

MLDSA_SIG_SIZES = {2420, 2421}
SLH_SIG_SIZES = {7856, 7857}
FEE_RATE = 3


class WalletPQPSBTLeafPreferenceTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        # Same policy and cheap-mining settings as wallet_pq_sigop_fee.py.
        self.extra_args = [[
            "-corepolicy=0", "-fallbackfee=0.00001", "-autoshieldcoinbase=0",
            "-modelnet=0", "-modelbind=off",
            "-regtestmatmulbindingheight=2147483647", "-regtestmatmulproductdigestheight=2147483647",
            "-regtestmatmulv4height=2147483647", "-regtestmatmulrequireproductpayload=0",
        ]]
        # SLH-DSA-128s signing is slow.
        self.rpc_timeout = 240

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def leaf_algos(self, tx_hex):
        """Leaf algorithm per input of a spend of default two-leaf wallet coins."""
        algos = []
        for vin in self.nodes[0].decoderawtransaction(tx_hex)["vin"]:
            witness = vin.get("txinwitness", [])
            # P2MR spend: [signature, leaf script, control block].
            assert_equal(len(witness), 3)
            sig_size = len(bytes.fromhex(witness[0]))
            if sig_size in MLDSA_SIG_SIZES:
                algos.append("ml_dsa_44")
            elif sig_size in SLH_SIG_SIZES:
                algos.append("slh_dsa_128s")
            else:
                raise AssertionError(f"unexpected P2MR signature size {sig_size}")
        return algos

    def check_spend(self, tx_hex, algo, inputs=None):
        """Every input signs the `algo` leaf and the tx pays FEE_RATE on the mempool vsize."""
        algos = self.leaf_algos(tx_hex)
        result = self.nodes[0].testmempoolaccept([tx_hex])[0]
        assert_equal(result["allowed"], True)
        paid = Decimal(result["fees"]["base"]) * 100_000_000 / result["vsize"]
        self.log.info(f"  signed {algos}, vsize {result['vsize']}, paid {paid:.3f} sat/vB, asked {FEE_RATE}")
        if inputs is not None:
            assert_equal(len(algos), inputs)
        assert_equal(set(algos), {algo})
        assert_greater_than_or_equal(paid, Decimal(FEE_RATE))
        assert paid < Decimal(FEE_RATE) * Decimal("1.02"), f"overpaid: {paid}"

    def run_test(self):
        node = self.nodes[0]
        for name in ("funder", "sender", "sweeper", "receiver"):
            node.createwallet(wallet_name=name)
        funder = node.get_wallet_rpc("funder")
        sender = node.get_wallet_rpc("sender")
        sweeper = node.get_wallet_rpc("sweeper")
        receiver = node.get_wallet_rpc("receiver")

        self.generatetoaddress(node, 120, funder.getnewaddress(), sync_fun=self.no_op)
        outputs = [{sender.getnewaddress(): 1} for _ in range(2)]
        outputs += [{sweeper.getnewaddress(): 1} for _ in range(2)]
        funder.send(outputs=outputs, options={"fee_rate": 5})
        self.generatetoaddress(node, 1, funder.getnewaddress(), sync_fun=self.no_op)

        # Nothing below is added to the wallet or locks coins, so every call
        # starts from the same coins.
        def send(options):
            result = sender.send(outputs=[{receiver.getnewaddress(): Decimal("0.1")}],
                                 options={"add_to_wallet": False, "fee_rate": FEE_RATE, **options})
            assert_equal(result["complete"], True)
            return result["hex"]

        def sendall(options):
            result = sweeper.sendall(recipients=[receiver.getnewaddress()],
                                     options={"add_to_wallet": False, "fee_rate": FEE_RATE, **options})
            assert_equal(result["complete"], True)
            return result["hex"]

        def fund_psbt(options):
            return sender.walletcreatefundedpsbt(inputs=[], outputs=[{receiver.getnewaddress(): Decimal("0.1")}],
                                                 options={"fee_rate": FEE_RATE, **options})["psbt"]

        def process(psbt, options):
            result = sender.walletprocesspsbt(psbt, options)
            assert_equal(result["complete"], True)
            return result["hex"]

        self.log.info("send without a preference signs the ML-DSA leaf")
        self.check_spend(send({}), "ml_dsa_44")
        self.log.info("send with slh_dsa_128s signs the SLH-DSA leaf it was sized for")
        self.check_spend(send({"preferred_pq_algo": "slh_dsa_128s"}), "slh_dsa_128s")
        self.log.info("send with ml_dsa_44 signs the ML-DSA leaf")
        self.check_spend(send({"preferred_pq_algo": "ml_dsa_44"}), "ml_dsa_44")

        self.log.info("sendall without a preference signs the ML-DSA leaf")
        self.check_spend(sendall({}), "ml_dsa_44", inputs=2)
        self.log.info("sendall with slh_dsa_128s sizes and signs the SLH-DSA leaf")
        self.check_spend(sendall({"preferred_pq_algo": "slh_dsa_128s"}), "slh_dsa_128s", inputs=2)

        self.log.info("walletprocesspsbt without a preference signs the ML-DSA leaf")
        psbt = fund_psbt({})
        mldsa_hex = process(psbt, {})
        self.check_spend(mldsa_hex, "ml_dsa_44")
        self.log.info("walletprocesspsbt with the preference walletcreatefundedpsbt sized for")
        self.check_spend(process(fund_psbt({"preferred_pq_algo": "slh_dsa_128s"}), {"preferred_pq_algo": "slh_dsa_128s"}), "slh_dsa_128s")

        self.log.info("A leaf selected with p2mr_leaf is kept whatever the preference")
        # Select the ML-DSA leaf each input signed above.
        mldsa_leaves = [vin["txinwitness"][1] for vin in node.decoderawtransaction(mldsa_hex)["vin"]]
        selected = {f"{vin['txid']}:{vin['vout']}": leaf for vin, leaf in zip(node.decodepsbt(psbt)["tx"]["vin"], mldsa_leaves)}
        kept_hex = process(psbt, {"p2mr_leaf": selected, "preferred_pq_algo": "slh_dsa_128s"})
        self.check_spend(kept_hex, "ml_dsa_44")
        assert_equal([vin["txinwitness"][1] for vin in node.decoderawtransaction(kept_hex)["vin"]], mldsa_leaves)

        self.log.info("walletprocesspsbt refuses an invalid preferred_pq_algo")
        assert_raises_rpc_error(-8, "Invalid preferred_pq_algo", sender.walletprocesspsbt, psbt, {"preferred_pq_algo": "invalid"})


if __name__ == "__main__":
    WalletPQPSBTLeafPreferenceTest(__file__).main()
