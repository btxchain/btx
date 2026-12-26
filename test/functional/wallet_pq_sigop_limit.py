#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Test that the wallet refuses a P2MR spend over the standard sigop limit.

The mempool refuses a transaction whose sigop cost is over
MAX_STANDARD_TX_SIGOPS_COST (160,000) with bad-txns-too-many-sigops. Every key
of a P2MR multisig leaf is counted, whatever the signatures, and an SLH-DSA
CHECKSIGADD costs 5,000. The wallet here holds the ML-DSA key of a 1-of-8 leaf
whose other seven keys are SLH-DSA public keys: one ML-DSA signature per input,
but 50 + 7 * 5,000 = 35,050 sigops. Five such inputs pass the sigop limit at a
few percent of the weight limit. sendall and send with preset inputs must refuse
the transaction instead of storing one that can never relay. sweeptoself sweeps
the inputs that fit and reports how many are left.
"""
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
)

MAX_STANDARD_TX_SIGOPS_COST = 160_000
MAX_STANDARD_TX_WEIGHT = 1_200_000
SIGOPS_PER_INPUT = 50 + 7 * 5_000
TOO_MANY_SIGOPS = "Transaction has too many signature operations to relay"


class WalletPQSigopLimitTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        # Same node options as wallet_pq_sigop_fee.py.
        self.extra_args = [[
            "-corepolicy=0", "-fallbackfee=0.00001", "-autoshieldcoinbase=0",
            "-modelnet=0", "-modelbind=off",
            "-regtestmatmulbindingheight=2147483647", "-regtestmatmulproductdigestheight=2147483647",
            "-regtestmatmulv4height=2147483647", "-regtestmatmulrequireproductpayload=0",
        ]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="funder")
        node.createwallet(wallet_name="receiver")
        funder = node.get_wallet_rpc("funder")
        receiver = node.get_wallet_rpc("receiver")
        self.generatetoaddress(node, 120, funder.getnewaddress(), sync_fun=self.no_op)

        desc = [d for d in funder.listdescriptors(True)["descriptors"] if d["active"] and not d["internal"]][0]["desc"]
        assert desc.startswith("mr(pqhd(")
        seed = desc[len("mr(pqhd("):].split("/")[0]

        self.log.info("Import a 1-of-8 multisig wallet: its own ML-DSA key and seven SLH-DSA public keys")
        node.createwallet(wallet_name="msig_1of8", blank=True)
        wallet = node.get_wallet_rpc("msig_1of8")
        slh_keys = ",".join(f"pk_slh({i:064x})" for i in range(1, 8))
        requests = []
        for branch, internal in ((0, False), (1, True)):
            multisig = f"mr(multi_pq(1,pqhd({seed}/1h/10h/{branch}/*),{slh_keys}))"
            multisig += "#" + node.getdescriptorinfo(multisig)["checksum"]
            requests.append({"desc": multisig, "active": True, "internal": internal, "timestamp": "now", "range": [0, 20]})
        assert all(r["success"] for r in wallet.importdescriptors(requests))

        n_inputs = MAX_STANDARD_TX_SIGOPS_COST // SIGOPS_PER_INPUT + 1
        assert_equal(n_inputs, 5)
        funder.send(outputs=[{wallet.getnewaddress(): 1} for _ in range(n_inputs)], options={"fee_rate": 5})
        self.generatetoaddress(node, 1, funder.getnewaddress(), sync_fun=self.no_op)
        utxos = wallet.listunspent()
        assert_equal(len(utxos), n_inputs)
        inputs = [{"txid": u["txid"], "vout": u["vout"]} for u in utxos]

        self.log.info(f"The mempool refuses {n_inputs} inputs ({n_inputs * SIGOPS_PER_INPUT} sigops) far below the weight limit")
        psbt = node.createpsbt(inputs, [{receiver.getnewaddress(): Decimal(n_inputs) - Decimal("0.02")}])
        signed = wallet.walletprocesspsbt(psbt)
        assert signed["complete"]
        weight = node.decoderawtransaction(signed["hex"])["weight"]
        self.log.info(f"  weight {weight}")
        assert_greater_than(MAX_STANDARD_TX_WEIGHT // 10, weight)
        result = node.testmempoolaccept(rawtxs=[signed["hex"]], maxfeerate=0)[0]
        assert_equal(result["allowed"], False)
        assert_equal(result["reject-reason"], "bad-txns-too-many-sigops")

        self.log.info("sendall refuses it")
        assert_raises_rpc_error(-4, TOO_MANY_SIGOPS, wallet.sendall, recipients=[receiver.getnewaddress()])
        self.log.info("send with the inputs preset refuses it")
        assert_raises_rpc_error(-4, TOO_MANY_SIGOPS, wallet.send,
                                outputs=[{receiver.getnewaddress(): 1}], options={"inputs": inputs, "add_inputs": False})

        self.log.info("Nothing was stored or broadcast")
        assert_equal(node.getrawmempool(), [])
        assert_equal(len(wallet.listunspent()), n_inputs)
        assert_equal(len(wallet.listtransactions()), n_inputs)

        self.log.info(f"{n_inputs - 1} inputs ({(n_inputs - 1) * SIGOPS_PER_INPUT} sigops) stay under the limit and relay")
        txid = wallet.sendall(recipients=[receiver.getnewaddress()], options={"inputs": inputs[:-1], "fee_rate": 2})["txid"]
        assert_equal(node.getrawmempool(), [txid])

        self.log.info("sweeptoself sweeps the inputs under the limit and reports the one it left out")
        funder.send(outputs=[{wallet.getnewaddress(): 1} for _ in range(n_inputs - 1)], options={"fee_rate": 5})
        self.generatetoaddress(node, 1, funder.getnewaddress(), sync_fun=self.no_op)
        assert_equal(len(wallet.listunspent()), n_inputs)
        result = wallet.sweeptoself()
        assert_equal(result["inputs_swept"], n_inputs - 1)
        assert_equal(result["inputs_remaining"], 1)
        assert_equal(node.getrawmempool(), [result["txid"]])


if __name__ == "__main__":
    WalletPQSigopLimitTest(__file__).main()
