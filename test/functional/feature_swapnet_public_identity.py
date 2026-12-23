#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""An interrupted first creation of the public SwapNet identity does not last.

The identity is two files: kek, then key.seal. If the node stops between them,
or kek is cut short, no key was ever used and the next call creates a new one.
A sealed key without its kek stays an error: it must not be replaced silently.
"""
import os

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class SwapnetPublicIdentityRecoveryTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.wallet_names = []
        self.extra_args = [["-modelbind=off"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def invite(self):
        return self.nodes[0].createswapinvite({"endpoints": ["93.184.216.34:29447"], "ttl": 60})["uri"]

    def files(self):
        return {p.name: p.read_bytes() for p in self.store.iterdir()}

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="maker", load_on_startup=True, descriptors=True)
        self.store = node.chain_path / "swapnet-public-identity"
        kek = self.store / "kek"
        seal = self.store / "key.seal"
        assert not self.store.exists()

        self.log.info("Only kek exists, whole or cut short")
        self.store.mkdir(mode=0o700)
        for content in (os.urandom(32), b"abc", b""):
            for path in (kek, seal):
                path.unlink(missing_ok=True)
            kek.write_bytes(content)
            kek.chmod(0o600)
            self.restart_node(0)
            assert self.invite()
            assert_equal(sorted(self.files()), ["kek", "key.seal"])
            assert_equal(kek.stat().st_size, 32)

        self.log.info("A complete identity survives a restart unchanged")
        before = self.files()
        self.restart_node(0)
        assert self.invite()
        assert_equal(self.files(), before)

        self.log.info("A sealed key without its kek is not replaced")
        saved = kek.read_bytes()
        kek.unlink()
        self.restart_node(0)
        assert_raises_rpc_error(None, None, self.invite)
        assert_equal(self.files(), {"key.seal": before["key.seal"]})
        kek.write_bytes(saved)
        kek.chmod(0o600)
        self.restart_node(0)
        assert self.invite()
        assert_equal(self.files(), before)


if __name__ == "__main__":
    SwapnetPublicIdentityRecoveryTest(__file__).main()
