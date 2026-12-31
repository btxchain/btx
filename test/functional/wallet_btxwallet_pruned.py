#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Move a wallet with exportwalletbundle and restorewalletbundle on a pruned node.

The export carries the age of the wallet, so a wallet newer than the pruned
blocks can be restored. A restore that fails leaves no wallet behind.
"""

import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

DAY = 24 * 60 * 60


class WalletBtxWalletPrunedTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-prune=1", "-fastprune"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        self.skip_if_no_sqlite()

    def advance(self, seconds):
        self.now += seconds
        self.nodes[0].setmocktime(self.now)

    def on_disk(self, name):
        listed = name in [w["name"] for w in self.nodes[0].listwalletdir()["wallets"]]
        assert_equal(listed, (self.nodes[0].wallets_path / name / "wallet.dat").exists())
        return listed

    def run_test(self):
        node = self.nodes[0]
        self.now = int(time.time())
        self.advance(0)
        miner = node.get_wallet_rpc(self.default_wallet_name)
        mine_to = miner.getnewaddress()
        self.generatetoaddress(node, 150, mine_to)
        self.advance(10 * DAY)
        self.generatetoaddress(node, 300, mine_to)
        assert node.pruneblockchain(node.getblockcount() - 290) > 0

        self.log.info("The bundle of a new wallet starts at the wallet's age")
        self.advance(DAY)
        created = self.now
        node.createwallet("new")
        wallet = node.get_wallet_rpc("new")
        address = wallet.getnewaddress()
        miner.sendtoaddress(address, 3)
        self.generatetoaddress(node, 1, mine_to)
        self.advance(DAY)
        self.generatetoaddress(node, 1, mine_to)
        path = node.datadir_path / "new.btxwallet.json"
        assert_equal(wallet.exportwalletbundle(path)["birthday"], created)

        self.log.info("It can be restored although older blocks are pruned")
        assert_equal(node.restorewalletbundle("moved", path)["success"], True)
        moved = node.get_wallet_rpc("moved")
        assert_equal(moved.getbalance(), 3)
        assert_equal(moved.getaddressinfo(address)["ismine"], True)

        self.log.info("A restore that needs pruned blocks fails and leaves no wallet behind")
        old = node.datadir_path / "old.btxwallet.json"
        miner.exportwalletbundle(old, None, 1)
        kept = node.wallets_path / "kept"
        kept.mkdir()
        (kept / "note.txt").write_text("mine", encoding="utf-8")
        for name, passphrase in (("again", None), ("locked", "pass"), ("kept", None)):
            assert_raises_rpc_error(-4, "Pruned blocks from height", node.restorewalletbundle, name, old, None, True, passphrase)
            assert name not in node.listwallets()
            assert_equal(self.on_disk(name), False)
            assert_equal((node.wallets_path / name).exists(), name == "kept")
        assert_equal([p.name for p in kept.iterdir()], ["note.txt"])

        self.log.info("The same name can be used for the next attempt")
        assert_equal(node.restorewalletbundle("again", old, None, False)["success"], True)
        assert_equal(node.get_wallet_rpc("again").getaddressinfo(mine_to)["ismine"], True)

        self.log.info("A wallet that existed before is not touched")
        assert_raises_rpc_error(-4, "Database already exists", node.restorewalletbundle, "moved", old)
        assert_equal(moved.getbalance(), 3)
        assert_equal(self.on_disk("moved"), True)


if __name__ == "__main__":
    WalletBtxWalletPrunedTest(__file__).main()
