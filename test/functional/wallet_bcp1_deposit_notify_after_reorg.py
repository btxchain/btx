#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""-walletdepositnotify after a chain reorganization.

- A deposit whose block is disconnected and that is mined again in another
  block gets transaction.confirmed and deposit.confirmations_changed, and the
  disconnect itself is reported once.
- A payment the wallet makes after the reorg was never in a block. Its change
  is reported like any new deposit, not as transaction.reorged. The wallet keeps
  the height of the reorg in its file, so the same holds after a restart.
"""
import os
import time
from decimal import Decimal

from test_framework.blocktools import REGTEST_GENERIC_P2P_MATMUL_ARGS
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

NEW_DEPOSIT = sorted(["deposit.detected", "utxo.created", "transaction.mempool"])


class WalletBCP1DepositNotifyAfterReorgTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def setup_network(self):
        self.events_file = os.path.join(self.options.tmpdir, "deposit-events.txt")
        self.extra_args = [list(REGTEST_GENERIC_P2P_MATMUL_ARGS) + [
            "-autoshieldcoinbase=0", "-nomodelnet",
            f"-walletdepositnotify=echo %w %e %s >> {self.events_file}"]]
        self.setup_nodes()

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def read_events(self, txid):
        if not os.path.exists(self.events_file):
            return []
        with open(self.events_file, encoding="utf8") as f:
            return [line.split()[1] for line in f if line.startswith("hot ") and txid in line]

    def events(self, txid, count):
        """Sorted events of wallet "hot" for txid. Each notify command runs on its own
        thread, so wait for `count` of them, then until no more are written."""
        self.nodes[0].syncwithvalidationinterfacequeue()
        deadline = time.time() + 30
        while len(self.read_events(txid)) < count and time.time() < deadline:
            time.sleep(0.2)
        names = None
        while names != self.read_events(txid):
            names = self.read_events(txid)
            time.sleep(1)
        return sorted(names)

    def mine(self):
        return self.generatetoaddress(self.nodes[0], 1, self.miner_address, sync_fun=self.no_op)[0]

    def check_new_payment(self):
        hot = self.nodes[0].get_wallet_rpc("hot")
        txid = hot.sendtoaddress(self.miner_address, Decimal("1"))
        assert_equal(self.events(txid, len(NEW_DEPOSIT)), NEW_DEPOSIT)
        change = [u for u in hot.listunspent(0) if u["txid"] == txid]
        assert_equal(len(change), 1)
        assert_equal(hot.getdepositstatus(txid, change[0]["vout"])["status"], "MEMPOOL")
        self.mine()
        assert_equal(self.events(txid, len(NEW_DEPOSIT) + 2),
                     sorted(NEW_DEPOSIT + ["transaction.confirmed", "deposit.confirmations_changed"]))

    def run_test(self):
        node = self.nodes[0]
        node.createwallet("miner")
        miner = node.get_wallet_rpc("miner")
        self.miner_address = miner.getnewaddress()
        self.generatetoaddress(node, 110, self.miner_address, sync_fun=self.no_op)
        node.createwallet("hot", load_on_startup=True)
        hot = node.get_wallet_rpc("hot")

        self.log.info("A payment before any reorg")
        for _ in range(3):
            miner.sendtoaddress(hot.getnewaddress(), Decimal("5"))
        self.mine()
        self.check_new_payment()

        self.log.info("A deposit is disconnected and mined again in another block")
        deposit = miner.sendtoaddress(hot.getnewaddress(), Decimal("3"))
        block = self.mine()
        seen = self.events(deposit, len(NEW_DEPOSIT) + 2)
        assert_equal(seen, sorted(NEW_DEPOSIT + ["transaction.confirmed", "deposit.confirmations_changed"]))
        node.invalidateblock(block)
        reorged = sorted(seen + ["transaction.reorged", "deposit.confirmations_changed"])
        assert_equal(self.events(deposit, len(reorged)), reorged)
        assert deposit in node.getrawmempool()
        self.mine()
        again = sorted(reorged + ["transaction.confirmed", "deposit.confirmations_changed"])
        assert_equal(self.events(deposit, len(again)), again)

        self.log.info("A payment made after the reorg is a new one")
        assert "last_reorg_disconnected_height" in hot.getwalletinfo()
        self.check_new_payment()

        self.log.info("Also after a restart")
        self.restart_node(0)
        assert "last_reorg_disconnected_height" in node.get_wallet_rpc("hot").getwalletinfo()
        self.check_new_payment()


if __name__ == '__main__':
    WalletBCP1DepositNotifyAfterReorgTest(__file__).main()
