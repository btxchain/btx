#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Test which P2MR coins the wallet picks on its own.

- A coin whose signing leaf is still timelocked (refund, cltv_multi_pq,
  csv_multi_pq) is left out until the next block can include the spend.
  Before, sendtoaddress returned a txid for a non-final transaction that never
  reached the mempool.
- A swap, escrow, or HTLC output stays out of automatic selection after that
  lock matures, even when a seed descriptor holds the refund key. The caller
  can still select that input.
- A descriptor made of fixed PQ pubkeys is spendable when the wallet holds all
  of the keys in other descriptors, and stays unspendable when it does not.
"""
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

HASH = "11" * 32
COIN = Decimal("5")
CSV_TIME_FLAG = 1 << 22


class WalletP2MRCoinSelectionTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[
            "-autoshieldcoinbase=0",
            "-modelnet=0",
            "-modelbind=off",
            # Regtest-only MatMul knobs that keep block generation fast.
            "-regtestmatmulbindingheight=2147483647",
            "-regtestmatmulproductdigestheight=2147483647",
            "-regtestmatmulv4height=2147483647",
            "-regtestmatmulrequireproductpayload=0",
        ]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, n=1):
        self.generatetoaddress(self.nodes[0], n, self.miner_addr, sync_fun=self.no_op)

    def mtp(self):
        return self.nodes[0].getblockchaininfo()["mediantime"]

    def new_wallet(self, name, **kwargs):
        self.nodes[0].createwallet(wallet_name=name, descriptors=True, **kwargs)
        wallet = self.nodes[0].get_wallet_rpc(name)
        return wallet

    def new_key(self, wallet):
        return wallet.exportpqkey(wallet.getnewaddress())["pubkey"]

    def fund(self, wallet, desc):
        """Import desc into wallet and confirm one coin on it."""
        node = self.nodes[0]
        info = node.getdescriptorinfo(desc)
        checked = f"{desc}#{info['checksum']}"
        request = {"desc": checked, "timestamp": "now"}
        if info["isrange"]:
            request["range"] = [0, 1]
        assert_equal(wallet.importdescriptors([request])[0]["success"], True)
        address = node.deriveaddresses(checked, [0, 0])[0] if info["isrange"] else node.deriveaddresses(checked)[0]
        txid = self.miner.sendtoaddress(address, COIN)
        self.mine()
        utxo = next(u for u in wallet.listunspent() if u["txid"] == txid)
        return utxo

    def assert_not_selected(self, wallet):
        assert_raises_rpc_error(-6, "Insufficient funds", wallet.sendtoaddress, self.miner_addr, 1)

    def assert_sends(self, wallet):
        txid = wallet.sendtoaddress(self.miner_addr, 1)
        assert txid in self.nodes[0].getrawmempool()
        self.mine()
        assert_equal(wallet.gettransaction(txid)["confirmations"], 1)

    def seed_key_expression(self):
        """The first ranged key expression of a fresh wallet, private seed included."""
        wallet = self.new_wallet("seed")
        desc = next(d["desc"] for d in wallet.listdescriptors(True)["descriptors"] if d["desc"].startswith("mr("))
        depth = 0
        key = ""
        for char in desc.split("#")[0][len("mr("):-1]:
            if char == "," and depth == 0:
                break
            depth += (char in "([{") - (char in ")]}")
            key += char
        return key

    def test_height_locks(self):
        node = self.nodes[0]
        seed_key = self.seed_key_expression()
        cases = {
            "cltv_multi_pq": lambda lock, a, b: f"mr(cltv_multi_pq({lock},1,{a},{b}))",
            # The wallet signs with the refund leaf although it holds the multisig keys too.
            "refund beside multisig": lambda lock, a, b: f"mr(multi_pq(1,{a},{b}),refund({lock},{a}))",
        }
        for i, (name, make_desc) in enumerate(cases.items()):
            self.log.info(f"Height lock: {name}")
            wallet = self.new_wallet(f"height{i}")
            lock = node.getblockcount() + 4
            utxo = self.fund(wallet, make_desc(lock, self.new_key(wallet), self.new_key(wallet)))
            assert_equal((utxo["solvable"], utxo["spendable"]), (True, False))

            self.log.info("- an ordinary coin is used, the locked one is not")
            ordinary = self.miner.sendtoaddress(wallet.getnewaddress(), 3)
            self.mine()
            assert_raises_rpc_error(-6, "Insufficient funds", wallet.sendtoaddress, self.miner_addr, 4)
            swept = wallet.sendall([self.miner_addr])["txid"]
            assert swept in node.getrawmempool()
            assert_equal([vin["txid"] for vin in node.getrawtransaction(swept, 1)["vin"]], [ordinary])
            self.mine()

            self.log.info("- one block early it is still left out")
            assert_equal(node.getblockcount(), lock - 1)
            self.assert_not_selected(wallet)
            self.mine()
            assert_equal(wallet.listunspent()[0]["spendable"], True)
            self.assert_sends(wallet)

        self.log.info("Height lock: seed-descriptor HTLC stays out after the refund matures")
        wallet = self.new_wallet("height_htlc")
        lock = node.getblockcount() + 4
        utxo = self.fund(wallet, f"mr(htlc_sha256({HASH},{self.foreign_key}),refund({lock},{seed_key}))")
        assert_equal((utxo["solvable"], utxo["spendable"]), (True, False))

        self.log.info("- an ordinary coin is used, the locked HTLC is not")
        ordinary = self.miner.sendtoaddress(wallet.getnewaddress(), 3)
        self.mine()
        assert_raises_rpc_error(-6, "Insufficient funds", wallet.sendtoaddress, self.miner_addr, 4)
        swept = wallet.sendall([self.miner_addr])["txid"]
        assert swept in node.getrawmempool()
        assert_equal([vin["txid"] for vin in node.getrawtransaction(swept, 1)["vin"]], [ordinary])
        self.mine()

        self.log.info("- one block early it is still left out")
        assert_equal(node.getblockcount(), lock - 1)
        self.assert_not_selected(wallet)
        self.mine()
        matured = next(u for u in wallet.listunspent() if u["txid"] == utxo["txid"])
        assert_equal((matured["solvable"], matured["spendable"]), (True, False))
        self.assert_not_selected(wallet)
        assert_raises_rpc_error(-6, "Total value of UTXO pool too low", wallet.sendall, [self.miner_addr])

        self.log.info("- the caller can still select the matured HTLC input")
        selected = {"txid": utxo["txid"], "vout": utxo["vout"], "p2mr_leaf": 1}
        funded = wallet.walletcreatefundedpsbt(
            [selected],
            [{self.miner_addr: 1}],
            0,
            {"add_inputs": False, "subtractFeeFromOutputs": [0], "fee_rate": 30},
        )
        signed = wallet.walletprocesspsbt(funded["psbt"])
        assert_equal(signed["complete"], True)
        decoded = node.decodepsbt(signed["psbt"])
        assert_equal(decoded["tx"]["vin"][0]["txid"], utxo["txid"])
        assert_equal(decoded["tx"]["vin"][0]["vout"], utxo["vout"])

        self.log.info("Height lock: seed-descriptor council escrow stays out after the refund matures")
        wallet = self.new_wallet("height_escrow")
        award = node.getblockcount() + 2
        refund_lock = award + 2
        council_a, council_b = self.new_key(self.new_wallet("council_a")), self.new_key(self.new_wallet("council_b"))
        escrow = self.fund(
            wallet,
            f"mr(cltv_multi_pq({award},1,{council_a},{council_b}),refund({refund_lock},{seed_key}))",
        )
        assert_equal((escrow["solvable"], escrow["spendable"]), (True, False))
        while node.getblockcount() < refund_lock:
            self.mine()
        matured = next(u for u in wallet.listunspent() if u["txid"] == escrow["txid"])
        assert_equal((matured["solvable"], matured["spendable"]), (True, False))
        self.assert_not_selected(wallet)

    def test_csv_blocks(self):
        self.log.info("Relative lock in blocks")
        wallet = self.new_wallet("csv_blocks")
        self.fund(wallet, f"mr(csv_multi_pq(3,1,{self.new_key(wallet)},{self.new_key(wallet)}))")
        self.assert_not_selected(wallet)  # 1 confirmation
        self.mine()
        self.assert_not_selected(wallet)  # 2 confirmations
        self.mine()
        self.assert_sends(wallet)

    def test_time_locks(self):
        node = self.nodes[0]

        def step_time_to(mtp):
            node.setmocktime(mtp)
            self.mine(11)
            assert_equal(self.mtp() >= mtp, True)

        self.log.info("Absolute lock by median time past")
        now = max(self.mtp(), node.getblockheader(node.getbestblockhash())["time"]) + 100
        step_time_to(now)
        wallet = self.new_wallet("cltv_time")
        lock = self.mtp() + 1000
        self.fund(wallet, f"mr(cltv_multi_pq({lock},1,{self.new_key(wallet)},{self.new_key(wallet)}))")
        self.assert_not_selected(wallet)
        step_time_to(lock + 20)
        self.assert_sends(wallet)

        self.log.info("Relative lock by median time past")
        wallet = self.new_wallet("csv_time")
        self.fund(wallet, f"mr(csv_multi_pq({CSV_TIME_FLAG | 2},1,{self.new_key(wallet)},{self.new_key(wallet)}))")
        # The lock counts from the median time past of the block before the coin's.
        coin_height = node.getblockcount()
        start = node.getblockheader(node.getblockhash(coin_height - 1))["mediantime"]
        self.assert_not_selected(wallet)
        self.mine(3)
        self.assert_not_selected(wallet)
        step_time_to(start + 2 * 512 + 20)
        self.assert_sends(wallet)
        node.setmocktime(0)

    def test_fixed_pubkeys(self):
        node = self.nodes[0]
        for i, make_desc in enumerate((lambda a, b: f"mr({a})", lambda a, b: f"mr(multi_pq(1,{a},{b}))")):
            wallet = self.new_wallet(f"fixed{i}")
            desc = make_desc(self.new_key(wallet), self.new_key(wallet))
            self.log.info(f"Fixed pubkeys with own keys: {desc[:14]}...")
            utxo = self.fund(wallet, desc)
            assert_equal((utxo["solvable"], utxo["spendable"]), (True, True))
            psbt = wallet.walletcreatefundedpsbt([], [{self.miner_addr: 1}])["psbt"]
            assert_equal(wallet.walletprocesspsbt(psbt)["complete"], True)
            self.assert_sends(wallet)

        self.log.info("A locked leaf does not hide an own key leaf the wallet signs with")
        wallet = self.new_wallet("unlocked_leaf")
        key = self.new_key(wallet)
        self.fund(wallet, f"mr({key},cltv_multi_pq(100000,1,{key},{self.new_key(wallet)}))")
        self.assert_sends(wallet)

        self.log.info("An output someone else holds a key to is not picked, even if we could sign")
        wallet = self.new_wallet("not_ours")
        own = self.new_key(wallet)
        for desc in (f"mr({self.foreign_key})",
                     f"mr(multi_pq(2,{own},{self.foreign_key}))",
                     f"mr(multi_pq(1,{own},{self.foreign_key}))",
                     # The refund of a swap: matured, but left to buildhtlcrefund.
                     f"mr(htlc_sha256({HASH},{self.foreign_key}),refund(10,{own}))",
                     f"mr(htlc_sha256({HASH},{own}),refund(100000,{self.foreign_key}))"):
            utxo = self.fund(wallet, desc)
            assert_equal((utxo["solvable"], utxo["spendable"]), (False, False))
        self.assert_not_selected(wallet)

        self.log.info("Encrypted wallet, reloaded while locked")
        wallet = self.new_wallet("encrypted", passphrase="pw")
        wallet.walletpassphrase("pw", 600)
        self.fund(wallet, f"mr(multi_pq(1,{self.new_key(wallet)},{self.new_key(wallet)}))")
        wallet.unloadwallet()
        node.loadwallet("encrypted")
        assert_equal(wallet.listunspent()[0]["spendable"], False)
        wallet.walletpassphrase("pw", 600)
        assert_equal(wallet.listunspent()[0]["spendable"], True)
        self.assert_sends(wallet)

    def run_test(self):
        self.miner = self.new_wallet("miner")
        self.miner_addr = self.miner.getnewaddress()
        self.mine(130)
        self.foreign_key = self.new_key(self.new_wallet("foreign"))

        self.test_height_locks()
        self.test_csv_blocks()
        self.test_fixed_pubkeys()
        self.test_time_locks()


if __name__ == '__main__':
    WalletP2MRCoinSelectionTest(__file__).main()
