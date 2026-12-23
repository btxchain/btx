#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""SwapNet keeps the signed directory contacts it learned across a restart.

btxd stores each signed contact and checks its signature again when it loads
the contact at startup. That happens during RPC warmup. A check that went
through the RPC table failed there, so the contact was dropped and its stored
record erased, while the replay mark stayed. The peer's next copy of the same
record was then ignored as a replay until the peer signed a new one.

Two nodes learn each other's contact. One restarts without a connection, with
its wallet loaded and then with no wallet loaded, and must still list both. A
stored record that was changed on disk must not come back.
"""

import sqlite3

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

ENDPOINTS = ["node-a.example:29447", "node-b.example:29447"]


class SwapNetDirectoryRestartTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.wallet_names = []
        self.extra_args = [["-swapnet=1", "-modelbind=off", f"-swapnetendpoint={e}"] for e in ENDPOINTS]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def contacts(self, node):
        return sorted(c["endpoint"] for c in node.getswapdirectory()["contacts"])

    def run_test(self):
        for node in self.nodes:
            node.createwallet(wallet_name="w", load_on_startup=True)
        node = self.nodes[1]
        self.log.info("Both nodes learn both signed contacts")
        for n in self.nodes:
            self.wait_until(lambda: self.contacts(n) == ENDPOINTS)

        self.log.info("A restart without a connection keeps the contacts")
        self.restart_node(1)
        assert_equal(node.getconnectioncount(), 0)
        assert_equal(self.contacts(node), ENDPOINTS)

        self.log.info("So does a restart with no wallet loaded")
        node.unloadwallet("w", load_on_startup=False)
        self.restart_node(1)
        assert_equal(node.listwallets(), [])
        assert_equal(self.contacts(node), ENDPOINTS)

        self.log.info("A stored record with a changed endpoint fails its signature check")
        self.stop_node(1)
        db = sqlite3.connect(node.chain_path / "swapnet" / "state.sqlite")
        with db:
            rows = [(key, bytes(raw) if isinstance(raw, bytes) else raw.encode()) for key, raw in db.execute(
                "SELECT rkey, envelope FROM sn_directory_rows WHERE book='directory' AND envelope IS NOT NULL")]
            peer = [(key, raw) for key, raw in rows if ENDPOINTS[0].encode() in raw]
            assert_equal(len(peer), 1)
            key, raw = peer[0]
            db.execute("UPDATE sn_directory_rows SET envelope=? WHERE book='directory' AND rkey=?",
                       (raw.replace(ENDPOINTS[0].encode(), b"node-c.example:29447"), key))
        db.close()
        self.start_node(1)
        assert_equal(self.contacts(node), ENDPOINTS[1:])


if __name__ == "__main__":
    SwapNetDirectoryRestartTest(__file__).main()
