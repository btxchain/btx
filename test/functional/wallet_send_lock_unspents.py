#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Check input lock ownership through send and sendall finalization."""

from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.blocktools import COINBASE_MATURITY, REGTEST_GENERIC_P2P_MATMUL_ARGS
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class WalletSendLockUnspentsTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[
            "-fallbackfee=0.0002",
            "-walletbroadcast=0",
        ] + REGTEST_GENERIC_P2P_MATMUL_ARGS]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        miner = node.get_wallet_rpc(self.default_wallet_name)
        mining_address = miner.getnewaddress(address_type="p2mr")
        self.generatetoaddress(node, COINBASE_MATURITY + 2, mining_address)
        wallets = {}
        funding_outputs = {}
        for rpc in ("send", "sendall"):
            name = f"test_{rpc}"
            node.createwallet(wallet_name=name, descriptors=True)
            wallets[rpc] = node.get_wallet_rpc(name)
            funding_outputs[wallets[rpc].getnewaddress(address_type="p2mr")] = Decimal("5")
        funding_txid = miner.sendmany("", funding_outputs)
        assert_equal(node.sendrawtransaction(miner.gettransaction(funding_txid)["hex"]), funding_txid)
        self.generatetoaddress(node, 1, mining_address)

        failures = []
        for rpc, wallet in wallets.items():
            destination = miner.getnewaddress(address_type="p2mr")
            self.check_lifecycle(rpc, wallet, destination, funding_txid, failures)
        assert_equal(failures, [])

    def check_lifecycle(self, rpc, wallet, destination, funding_txid, failures):
        # Each wallet has exactly one confirmed output so selection is unambiguous.
        coin, = wallet.listunspent()
        assert_equal(coin["txid"], funding_txid)
        outpoint = {"txid": coin["txid"], "vout": coin["vout"]}
        assert_equal(wallet.listlockunspent(), [])

        def submit(**extra):
            options = {"lock_unspents": True, "fee_rate": 2, **extra}
            if rpc == "send":
                return wallet.send(outputs=[{destination: Decimal("1")}], options=options)
            return wallet.sendall(recipients=[destination], options=options)

        def record(check, passed):
            self.log.info("LOCK_LIFECYCLE %s %s %s", rpc, check, "PASS" if passed else "FAIL")
            if not passed:
                failures.append(f"{rpc}: {check}")

        passphrase = "wallet-lock-regtest-only"
        wallet.encryptwallet(passphrase)
        assert_raises_rpc_error(-13, "walletpassphrase", submit)
        locked = wallet.listlockunspent()
        record("failed-signing", locked == [])
        # Let both independent paths run on stock even when the first leaks a lock.
        if locked:
            assert_equal(locked, [outpoint])
            assert_equal(wallet.lockunspent(True, locked), True)
        wallet.walletpassphrase(passphrase, 120)

        prepared = submit(add_to_wallet=False)
        assert_equal(prepared["complete"], True)
        assert_raises_rpc_error(-5, "Invalid or non-wallet transaction id", wallet.gettransaction, prepared["txid"])
        locked = wallet.listlockunspent()
        record("uncommitted-reservation", locked == [outpoint])
        if locked:
            assert_equal(locked, [outpoint])
            assert_equal(wallet.lockunspent(True, locked), True)

        committed = submit()
        assert_equal(committed["complete"], True)
        txid = committed["txid"]
        assert_equal(wallet.gettransaction(txid)["confirmations"], 0)
        assert_equal(self.nodes[0].getrawmempool(), [])
        record("successful-commit", wallet.listlockunspent() == [])
        wallet.abandontransaction(txid)
        unlocked = [
            {"txid": entry["txid"], "vout": entry["vout"]}
            for entry in wallet.listunspent()
        ]
        record("abandon-restores-input", wallet.listlockunspent() == [] and unlocked == [outpoint])
        try:
            reused = wallet.sendtoaddress(destination, Decimal("1"))
        except JSONRPCException as exc:
            if exc.error["code"] != -6:
                raise
            reused = None
        record("spend-after-abandon", reused is not None)


if __name__ == "__main__":
    WalletSendLockUnspentsTest(__file__).main()
