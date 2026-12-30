#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The commercial book survives a restart, and no change is reported as stored when it is not."""

import os

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

FIRST = "ab" * 32
SECOND = "cd" * 32
UNAVAILABLE = "commercial book storage is unavailable"


class CommercialBookTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-computenetowner=__cookie__", "-swapnet=0", "-modelnet=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_platform_not_posix()

    def check_open(self, identities, available=True):
        node = self.nodes[0]
        answer = node.getcomputenetallowlist()
        assert_equal(answer["identities"], identities)
        assert_equal(answer["open"], available and not identities)
        if not available:
            assert_equal(answer["storage_available"], False)

    def run_test(self):
        node = self.nodes[0]
        book = node.chain_path / "commercial" / "book.txt"

        self.log.info("Lists, bindings and the price survive a restart")
        self.check_open([])
        price = {"unit_code": "USD", "unit_account_id": FIRST, "swapnet_operator_id": SECOND,
                 "operator_name": "desk.one", "price_per_hour": "1500", "native_price_atoms_per_hour": "250000"}
        assert_raises_rpc_error(-8, "allowlisted SwapNet operator", node.setcommercialprice, price)
        node.setswapnetallowlist({"identities": [SECOND]})
        node.setcommercialprice(price)
        node.setcomputenetallowlist({"identities": [FIRST]})
        node.bindswapnetoperator({"operator_name": "desk.one", "identity": SECOND})
        exported = node.exportcommercialbook()["book"]
        self.restart_node(0)
        self.check_open([FIRST])
        assert_equal(node.getcommercialprice()["price_per_hour"], "1500")
        assert_equal(node.exportcommercialbook()["book"], exported)

        self.log.info("An unreadable book is reported, and no change pretends to be stored")
        self.stop_node(0)
        good = book.read_bytes()
        damaged = good + b"damaged\n"
        book.write_bytes(damaged)
        self.start_node(0)
        assert_raises_rpc_error(-1, UNAVAILABLE, node.setcomputenetallowlist, {"identities": [SECOND]})
        assert_raises_rpc_error(-1, UNAVAILABLE, node.bindswapnetoperator, {"operator_name": "late", "identity": FIRST})
        assert_raises_rpc_error(-1, UNAVAILABLE, node.exportcommercialbook)
        assert_raises_rpc_error(-8, UNAVAILABLE, node.importcommercialbook, {"book": exported})
        self.check_open([], available=False)
        assert_equal(book.read_bytes(), damaged)

        self.log.info("The repaired book is used again")
        self.stop_node(0)
        book.write_bytes(good)
        self.start_node(0)
        self.check_open([FIRST])

        self.log.info("A data directory behind a symlink keeps its book")
        self.stop_node(0)
        elsewhere = node.chain_path.parent / "elsewhere"
        os.rename(node.chain_path, elsewhere)
        os.symlink(elsewhere, node.chain_path)
        self.start_node(0)
        self.check_open([FIRST])
        node.setcomputenetallowlist({"identities": [SECOND]})
        self.restart_node(0)
        self.check_open([SECOND])

        self.log.info("The book's own directory still may not be a symlink")
        self.stop_node(0)
        os.rename(elsewhere / "commercial", elsewhere / "commercial-moved")
        os.symlink(elsewhere / "commercial-moved", elsewhere / "commercial")
        self.start_node(0)
        self.check_open([], available=False)


if __name__ == "__main__":
    CommercialBookTest(__file__).main()
