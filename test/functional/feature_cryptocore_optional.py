#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers. MIT license.
"""Optional protected-service failures must not stop monetary chain validation.

No funding, mining, key export, remote service, or public-network connection.
Runs with both public-only and CryptoCore-enabled builds.
"""
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class CryptoCoreOptionalTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            ['-swapnet=0', '-modelnet=0'],
            ['-swapnet=1', '-modelnet=0', '-swapnetprivaterequired=1',
             '-swapnetprivateconfig=/nonexistent/btx-cryptocore-routing.json'],
        ]

    def run_test(self):
        plain, protected = self.nodes
        assert_equal(plain.getblockhash(0), protected.getblockhash(0))
        assert_equal(plain.getblockchaininfo()['bestblockhash'], protected.getblockchaininfo()['bestblockhash'])
        assert_equal(protected.getblockchaininfo()['chain'], 'regtest')
        status = protected.getswapnetworkinfo()
        assert_equal(status['status'], 'PRIVATE_SERVICE_UNAVAILABLE')
        assert_equal(status['runtime_active'], False)
        assert_equal(status['financial_public_fallback'], False)
        assert_equal(status['new_financial_authorization'], False)
        assert_equal(status['monetary_node_independent'], True)
        assert_equal(status['automatic_spend_atoms'], '0')
        assert_equal(status['recovery_worker_active'], False)
        assert_raises_rpc_error(-1, 'SwapNet private service unavailable',
                                protected.requestswapquote,
                                {'sell_asset': 'unqualified', 'buy_asset': 'unqualified', 'sell_atoms': '1'})
        # Validating and reporting chain state continues with the protected
        # service closed, including after a normal process restart.
        self.restart_node(1)
        assert_equal(protected.getblockhash(0), plain.getblockhash(0))
        assert_equal(protected.getswapvalidationinfo()['monetary_node_independent'], True)


if __name__ == '__main__':
    CryptoCoreOptionalTest(__file__).main()
