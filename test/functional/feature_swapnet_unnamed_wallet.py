#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""SwapNet's native wallet bridge supports Core's unnamed wallet."""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class SwapNetUnnamedWalletTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.wallet_names = [False]
        self.extra_args = [[
            '-modelnet=0', '-modelbind=off', '-swapnetmode=taker',
            '-swapnetdirectory=0', '-connect=0',
        ]]

    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        buy = 'btc:' + 'b' * 64 + ':0:native'
        request = {'sell_asset': 'btx:' + node.getblockhash(0) + ':0:native',
                   'buy_asset': buy, 'sell_atoms': '100'}
        initial_tip = node.getbestblockhash()

        assert_equal(node.listwallets(), [])
        assert_equal(node.getswapwalletinfo()['wallet_loaded'], False)
        assert_raises_rpc_error(-1, 'WALLET_SELECTION', node.requestswapquote, request)

        node.createwallet(wallet_name='', load_on_startup=True)
        assert_equal(node.listwallets(), [''])
        assert_equal(node.getswapwalletinfo()['wallet_loaded'], True)
        quote = node.requestswapquote(request)
        assert_equal(len(quote['request_id']), 64)
        identity = node.getswapwalletinfo()['identity']
        assert identity
        assert_equal(node.get_wallet_rpc('').getaddressinfo(identity)['ismine'], True)

        self.restart_node(0)
        assert_equal(node.listwallets(), [''])
        assert_equal(node.getswapwalletinfo()['identity'], identity)
        assert_equal(node.getswapwalletinfo()['wallet_loaded'], True)

        node.createwallet(wallet_name='other')
        node.unloadwallet(wallet_name='')
        assert_equal(node.listwallets(), ['other'])
        assert_equal(node.getswapwalletinfo()['wallet_loaded'], False)
        assert_equal(node.getswapwalletinfo()['identity'], identity)
        assert_equal(node.get_wallet_rpc('other').getaddressinfo(identity)['ismine'], False)

        node.loadwallet(filename='')
        assert_equal(node.getswapwalletinfo()['wallet_loaded'], True)
        assert_equal(node.get_wallet_rpc('').getaddressinfo(identity)['ismine'], True)
        assert_equal(node.get_wallet_rpc('other').getaddressinfo(identity)['ismine'], False)
        assert_equal(node.listswaps()['swaps'], [])
        assert_equal(node.getrawmempool(), [])
        assert_equal(node.getbestblockhash(), initial_tip)


if __name__ == '__main__':
    SwapNetUnnamedWalletTest(__file__).main()
