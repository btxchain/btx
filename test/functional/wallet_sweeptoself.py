#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Test the sweeptoself wallet RPC command."""

from decimal import Decimal

from test_framework.blocktools import REGTEST_GENERIC_P2P_MATMUL_ARGS
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)


class WalletSweepToSelfTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        # Without these the coinbase outputs never mature here and the test
        # only checks the empty-wallet errors.
        self.extra_args = [list(REGTEST_GENERIC_P2P_MATMUL_ARGS)]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="funder", descriptors=True)
        node.createwallet(wallet_name="sweep", descriptors=True)
        funder = node.get_wallet_rpc("funder")
        sweep = node.get_wallet_rpc("sweep")

        mine_addr = funder.getnewaddress()
        self.log.info("funding wallet with mature coinbase outputs")
        self.generatetoaddress(node, 110, mine_addr, sync_fun=self.no_op)

        funder_balance = Decimal(str(funder.getbalances()["mine"]["trusted"]))
        if funder_balance <= Decimal("0"):
            self.log.info(
                "no mature spendable balance under current regtest profile; "
                "validating sweeptoself option/error handling only"
            )
            assert_raises_rpc_error(
                -8,
                "Invalid preferred_pq_algo",
                sweep.sweeptoself,
                {"preferred_pq_algo": "invalid"},
            )
            assert_raises_rpc_error(
                -6,
                "No spendable UTXOs available for sweep",
                sweep.sweeptoself,
                {"preferred_pq_algo": "slh_dsa_128s"},
            )
            return

        self.log.info("create multiple UTXOs in sweep wallet")
        spend_budget = (funder_balance * Decimal("0.75")).quantize(Decimal("0.00000001"))
        base = (spend_budget / Decimal("6")).quantize(Decimal("0.00000001"))
        min_amount = Decimal("0.00010000")
        if base < min_amount:
            base = min_amount
        amounts = [base, base * 2, base * 3]
        if sum(amounts) >= funder_balance:
            raise AssertionError(
                f"insufficient mature balance for sweep funding: balance={funder_balance}"
            )

        for amount in amounts:
            funder.sendtoaddress(sweep.getnewaddress(), amount)
        self.generatetoaddress(node, 1, mine_addr, sync_fun=self.no_op)

        pre_utxos = sweep.listunspent()
        assert_equal(len(pre_utxos), 3)

        self.log.info("reject invalid preferred_pq_algo and malformed options")
        assert_raises_rpc_error(
            -8,
            "Invalid preferred_pq_algo",
            sweep.sweeptoself,
            {"preferred_pq_algo": "invalid"},
        )
        assert_raises_rpc_error(
            -8,
            "Use preferred_pq_algo instead of preferredPQAlgo",
            sweep.sweeptoself,
            {"preferredPQAlgo": "slh_dsa_128s"},
        )
        assert_raises_rpc_error(
            -3,
            "Unexpected key",
            sweep.sweeptoself,
            {"unknown_option": True},
        )
        assert_raises_rpc_error(
            -3,
            "not of expected type bool",
            sweep.sweeptoself,
            {"lock_unspents": "yes"},
        )
        for bad_opt in ({"minconf": 1.5}, {"maxconf": 1.5}, {"minconf": 2**32}, {"maxconf": 2**32}):
            assert_raises_rpc_error(
                -8,
                "must be an integer",
                sweep.sweeptoself,
                bad_opt,
            )

        self.log.info("sweep to a new internal destination using SLH-DSA preference with explicit null options")
        result = sweep.sweeptoself({
            "preferred_pq_algo": "slh_dsa_128s",
            "include_unsafe": None,
            "minconf": None,
            "maxconf": None,
            "fee_rate": None,
            "lock_unspents": None,
        })
        assert "txid" in result
        assert "destination" in result
        assert_equal(result["inputs_swept"], 3)
        assert_equal(result["inputs_remaining"], 0)

        tx = sweep.gettransaction(result["txid"], verbose=True)
        assert_equal(len(tx["decoded"]["vin"]), 3)
        assert_equal(len(tx["decoded"]["vout"]), 1)

        self.generatetoaddress(node, 1, mine_addr, sync_fun=self.no_op)

        post_utxos = sweep.listunspent()
        assert_equal(len(post_utxos), 1)
        assert_equal(post_utxos[0]["txid"], result["txid"])

        self.log.info("minconf filter should reject when no UTXOs qualify")
        assert_raises_rpc_error(
            -6,
            "No spendable UTXOs available for sweep",
            sweep.sweeptoself,
            {"minconf": 999999},
        )

        self.log.info("a locked wallet is asked for the passphrase, not reported as empty")
        node.createwallet(wallet_name="locked_sweep", passphrase="sweep pass", descriptors=True)
        locked = node.get_wallet_rpc("locked_sweep")
        locked.walletpassphrase("sweep pass", 60)
        funder.sendtoaddress(locked.getnewaddress(), 1)
        self.generatetoaddress(node, 1, mine_addr, sync_fun=self.no_op)
        locked.walletlock()
        assert_raises_rpc_error(
            -13,
            "Please enter the wallet passphrase with walletpassphrase first",
            locked.sweeptoself,
        )
        locked.walletpassphrase("sweep pass", 60)
        assert "txid" in locked.sweeptoself()

        self.log.info("a wallet with more UTXOs than fit in one transaction is swept in several calls")
        node.createwallet(wallet_name="many_coins")
        many = node.get_wallet_rpc("many_coins")
        address = many.getnewaddress()
        # A spend of an ML-DSA leaf weighs about 3,800, so MAX_STANDARD_TX_WEIGHT holds fewer than 320.
        n_coins = 320
        funder.send(outputs=[{many.getnewaddress(): Decimal("0.01")} for _ in range(n_coins - 1)] + [{address: Decimal("0.02")}])
        self.generatetoaddress(node, 1, mine_addr, sync_fun=self.no_op)
        assert_equal(len(many.listunspent()), n_coins)

        first = many.sweeptoself({"fee_rate": 1})
        assert first["inputs_remaining"] > 0
        assert_equal(first["inputs_swept"] + first["inputs_remaining"], n_coins)
        assert first["txid"] in node.getrawmempool()
        weight = many.gettransaction(first["txid"], verbose=True)["decoded"]["weight"]
        self.log.info(f"  first call: {first['inputs_swept']} inputs, weight {weight}")
        assert 1_190_000 < weight <= 1_200_000
        assert_equal(many.listunspent(1, 9999999, [address]), [])

        second = many.sweeptoself({"minconf": 1, "fee_rate": 1})
        assert_equal(second["inputs_swept"], first["inputs_remaining"])
        assert_equal(second["inputs_remaining"], 0)
        self.generatetoaddress(node, 1, mine_addr, sync_fun=self.no_op)
        assert_equal({u["txid"] for u in many.listunspent()}, {first["txid"], second["txid"]})

        self.log.info("the inputs of one call also stay under -maxtxfee")
        funder.send(outputs=[{many.getnewaddress(): Decimal("0.1")} for _ in range(60)])
        self.generatetoaddress(node, 1, mine_addr, sync_fun=self.no_op)
        capped = many.sweeptoself({"fee_rate": 50})
        assert_equal(capped["inputs_swept"] + capped["inputs_remaining"], 62)
        assert capped["inputs_remaining"] > 0
        assert Decimal("0.09") < capped["fee"] <= Decimal("0.1")


if __name__ == "__main__":
    WalletSweepToSelfTest(__file__).main()
