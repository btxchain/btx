#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that adjust_timelocks raises a P2MR timelock but never replaces one in the other unit.

nLockTime and nSequence hold either a block height/count or a time. A lock in one
unit says nothing about the other, so replacing it would drop a lock the creator
of the transaction chose.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than_or_equal, assert_raises_rpc_error

COIN = 5
PAST_TIME = 600000010  # a time lock that is met on regtest
TIME_FLAG = 0x00400000  # SEQUENCE_LOCKTIME_TYPE_FLAG
HASH = "11" * 32


class WalletP2MRTimelockDomainsTest(BitcoinTestFramework):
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

    def new_wallet(self, name):
        self.nodes[0].createwallet(wallet_name=name, descriptors=True)
        return self.nodes[0].get_wallet_rpc(name)

    def new_key(self, wallet):
        return wallet.exportpqkey(wallet.getnewaddress())["pubkey"]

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
        self.generatetoaddress(node, 1, self.miner_addr, sync_fun=self.no_op)
        utxo = next(u for u in wallet.listunspent() if u["txid"] == txid)
        return {"txid": utxo["txid"], "vout": utxo["vout"]}

    def sign(self, coin, locktime=0, sequence=None):
        """Sign with adjust_timelocks and return the final nLockTime and nSequence."""
        node = self.nodes[0]
        tx_input = dict(coin) if sequence is None else dict(coin, sequence=sequence)
        psbt = node.createpsbt([tx_input], [{self.miner_addr: COIN - 0.1}], locktime)
        result = self.wallet.walletprocesspsbt(psbt, {"adjust_timelocks": True})
        assert_equal(result["complete"], True)
        assert_equal(node.testmempoolaccept([result["hex"]])[0]["allowed"], True)
        tx = node.decoderawtransaction(result["hex"])
        return tx["locktime"], tx["vin"][0]["sequence"]

    def test_absolute(self):
        a, b = self.new_key(self.wallet), self.new_key(self.wallet)
        by_height = self.fund(self.wallet, f"mr(cltv_multi_pq(110,1,{a},{b}))")
        by_time = self.fund(self.wallet, f"mr(cltv_multi_pq({PAST_TIME},1,{a},{b}))")

        self.log.info("nLockTime: raised from zero or from a lower value in the same unit")
        assert_equal(self.sign(by_height)[0], 110)
        assert_equal(self.sign(by_height, locktime=100)[0], 110)
        assert_equal(self.sign(by_height, locktime=111)[0], 111)
        assert_equal(self.sign(by_time)[0], PAST_TIME)
        assert_equal(self.sign(by_time, locktime=PAST_TIME - 10)[0], PAST_TIME)

        self.log.info("nLockTime: a lock in the other unit is refused")
        error = "but the transaction already has nLockTime"
        assert_raises_rpc_error(-25, f"{error} {PAST_TIME}", self.sign, by_height, locktime=PAST_TIME)
        assert_raises_rpc_error(-25, f"{error} 100", self.sign, by_time, locktime=100)

        self.log.info("nLockTime: signrawtransactionwithwallet does the same")
        for locktime, ok in ((100, True), (PAST_TIME, False)):
            raw = self.nodes[0].createrawtransaction([by_height], [{self.miner_addr: COIN - 0.1}], locktime)
            if ok:
                assert_equal(self.wallet.signrawtransactionwithwallet(raw, None, "DEFAULT", True)["complete"], True)
            else:
                assert_raises_rpc_error(-25, f"{error} {locktime}", self.wallet.signrawtransactionwithwallet, raw, None, "DEFAULT", True)

    def test_relative(self):
        a, b = self.new_key(self.wallet), self.new_key(self.wallet)
        by_blocks = self.fund(self.wallet, f"mr(csv_multi_pq(2,1,{a},{b}))")
        by_time = self.fund(self.wallet, f"mr(csv_multi_pq({TIME_FLAG | 1},1,{a},{b}))")
        for _ in range(12):
            self.nodes[0].bumpmocktime(600)
            self.generatetoaddress(self.nodes[0], 1, self.miner_addr, sync_fun=self.no_op)

        self.log.info("nSequence: raised when no relative lock is active or a lower one in the same unit")
        assert_equal(self.sign(by_blocks)[1], 2)
        assert_equal(self.sign(by_blocks, sequence=1)[1], 2)
        assert_equal(self.sign(by_time)[1], TIME_FLAG | 1)
        # Zero blocks and zero seconds lock nothing, in either unit.
        assert_equal(self.sign(by_time, sequence=0)[1], TIME_FLAG | 1)
        assert_equal(self.sign(by_blocks, sequence=TIME_FLAG)[1], 2)

        self.log.info("nSequence: an active lock in the other unit is refused")
        error = "but input 0 already has nSequence"
        assert_raises_rpc_error(-25, f"{error} {TIME_FLAG | 2}", self.sign, by_blocks, sequence=TIME_FLAG | 2)
        assert_raises_rpc_error(-25, f"{error} 3", self.sign, by_time, sequence=3)

    def test_funded(self):
        node = self.nodes[0]
        seed_key = self.seed_key_expression()
        foreign = self.new_key(self.miner)
        height = node.getblockcount()
        time_lock = node.getblockchaininfo()["mediantime"] + 200000
        funding_options = {"add_inputs": False, "changeAddress": self.miner_addr, "fee_rate": 30}

        def fund_psbt(wallet, coin, locktime=None):
            return wallet.walletcreatefundedpsbt([coin], [{self.miner_addr: 1}], locktime, funding_options)["psbt"]

        def locktime_of(psbt):
            return node.decodepsbt(psbt)["tx"]["locktime"]

        self.log.info("Funding: the wallet's own anti-fee-sniping height does not conflict with a time leaf")
        coins = {}
        for name, lock in {"height": height + 50, "time": time_lock}.items():
            wallet = self.new_wallet(f"refund_{name}")
            coin = self.fund(wallet, f"mr(htlc_sha256({HASH},{foreign}),refund({lock},{seed_key}))")
            select_refund = {"adjust_timelocks": True, "p2mr_leaf": {f"{coin['txid']}:{coin['vout']}": 1}}

            # The leaf is selected while funding.
            psbt = fund_psbt(wallet, dict(coin, p2mr_leaf=1))
            assert_equal(locktime_of(psbt), lock)
            # The leaf is selected later, when signing.
            result = wallet.walletprocesspsbt(fund_psbt(wallet, coin), select_refund)
            assert_equal(result["complete"], True)
            assert_equal(locktime_of(result["psbt"]), lock)

            # A height the caller chose is kept or refused, never replaced by a time.
            if name == "time":
                assert_raises_rpc_error(-25, "already has nLockTime 100", fund_psbt, wallet, dict(coin, p2mr_leaf=1), 100)
                assert_raises_rpc_error(-25, "already has nLockTime 100", wallet.walletprocesspsbt, fund_psbt(wallet, coin, 100), select_refund)

            coins[name] = (wallet, coin, lock)

        self.log.info("Funding: a matured seed HTLC stays out of automatic selection")
        node.setmocktime(time_lock + 7200)
        self.generatetoaddress(node, height + 60 - node.getblockcount(), self.miner_addr, sync_fun=self.no_op)
        assert node.getblockchaininfo()["mediantime"] > time_lock
        for wallet, coin, lock in coins.values():
            matured = next(u for u in wallet.listunspent() if u["txid"] == coin["txid"])
            assert_equal((matured["solvable"], matured["spendable"]), (True, False))
            assert_raises_rpc_error(-6, "Insufficient funds", wallet.sendtoaddress, self.miner_addr, 1)

            self.log.info("Funding: a caller-selected input still spends a coin with a time leaf")
            selected = dict(coin, p2mr_leaf=1)
            psbt = fund_psbt(wallet, selected)
            signed = wallet.walletprocesspsbt(psbt)
            assert_equal(signed["complete"], True)
            txid = node.sendrawtransaction(signed["hex"])
            assert txid in node.getrawmempool()
            assert_greater_than_or_equal(node.decoderawtransaction(signed["hex"])["locktime"], lock)

        self.log.info("Funding: send raises the lock but does not replace the caller's locktime")
        wallet = self.new_wallet("single_leaf")
        coin = self.fund(wallet, f"mr(cltv_multi_pq({PAST_TIME},1,{seed_key},{foreign}))")
        options = {"inputs": [coin], "add_inputs": False, "change_address": self.miner_addr, "fee_rate": 30, "add_to_wallet": False}
        result = wallet.send(outputs=[{self.miner_addr: 1}], options=options)
        assert_equal(node.decoderawtransaction(result["hex"])["locktime"], PAST_TIME)
        assert_raises_rpc_error(-25, "already has nLockTime 100", wallet.send, [{self.miner_addr: 1}], None, None, None, dict(options, locktime=100))

        self.log.info("Funding: anti-fee-sniping still applies to other coins")
        coin = next(u for u in self.miner.listunspent() if u["amount"] > 2)
        heights = [locktime_of(fund_psbt(self.miner, {"txid": coin["txid"], "vout": coin["vout"]})) for _ in range(5)]
        assert max(heights) > 0
        assert max(heights) <= node.getblockcount()
        sent = [self.miner.send(outputs=[{self.miner_addr: 1}], options={"add_to_wallet": False})["hex"] for _ in range(5)]
        heights = [node.decoderawtransaction(tx)["locktime"] for tx in sent]
        assert max(heights) > 0
        assert max(heights) <= node.getblockcount()

    def run_test(self):
        node = self.nodes[0]
        node.setmocktime(node.getblockheader(node.getbestblockhash())["time"] + 600)
        self.miner = self.new_wallet("miner")
        self.miner_addr = self.miner.getnewaddress()
        self.generatetoaddress(node, 115, self.miner_addr, sync_fun=self.no_op)
        self.wallet = self.new_wallet("w")
        self.test_absolute()
        self.test_relative()
        self.test_funded()


if __name__ == '__main__':
    WalletP2MRTimelockDomainsTest(__file__).main()
