#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A BCP/1 exchange watch-only wallet refuses the bridge RPCs that sign and broadcast.

send and sendall refuse in-process signing on such a wallet (FinishTransaction),
so it uses the external signing package flow. The bridge submit RPCs and
pending-bridge recovery sign and broadcast in one call as well.
"""

from decimal import Decimal

from test_framework.bridge_utils import (
    bridge_hex,
    create_bridge_wallet,
    find_output,
    mine_block,
    planout,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

REFUSAL = "BCP/1 exchange watch-only"


class WalletBridgeExchangeWatchOnlyTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        self.skip_if_no_sqlite()

    def run_test(self):
        node = self.nodes[0]
        wallet, mine_addr = create_bridge_wallet(self, node, wallet_name="keys", amount=Decimal("12"))

        self.log.info("A blank watch-only wallet, as -exchange-watchonly creates them")
        node.createwallet(wallet_name="exchange", disable_private_keys=True, blank=True, descriptors=True)
        exchange = node.get_wallet_rpc("exchange")

        self.log.info("Fund a bridge-out batch and hand its pending record to the watch-only wallet")
        refund_lock_height = node.getblockcount() + 20
        payout_address = wallet.getnewaddress(address_type="p2mr")
        plan, _, _ = planout(wallet, payout_address, Decimal("2.0"), refund_lock_height,
                             bridge_id=bridge_hex(0x910), operation_id=bridge_hex(0x911))
        funding_txid = wallet.sendtoaddress(plan["bridge_address"], Decimal("2.0") + Decimal("0.00020000"))
        mine_block(self, node, mine_addr)
        vout, value = find_output(node, funding_txid, plan["bridge_address"], wallet)
        pending = exchange.bridge_importpending(plan["plan_hex"], funding_txid, vout, value, {
            "refund_destination": wallet.getnewaddress(address_type="p2mr"),
            "refund_fee": Decimal("0.00010000"),
            "recover_now": False,
        })
        assert_equal(pending["status"], "pending_settlement")

        self.log.info("Restart as a BCP/1 exchange node with only the watch-only wallet")
        self.restart_node(0, extra_args=["-exchange-watchonly=1", "-nowallet"])
        node.loadwallet("exchange")
        exchange = node.get_wallet_rpc("exchange")

        recovery = exchange.bridge_recoverpending(funding_txid, vout, True)
        assert_equal(len(recovery), 1)
        assert_equal(recovery[0]["action"], "settlement_finalize_failed")
        assert REFUSAL in recovery[0]["error"], recovery[0]
        # The operator has to sign through the external package flow, so the record asks for it.
        assert_equal(recovery[0]["status_after"], "manual_action_required")
        assert_equal(node.getrawmempool(), [])

        for method in ("bridge_submitshieldtx", "bridge_submitunshieldtx"):
            assert_raises_rpc_error(-4, REFUSAL, getattr(exchange, method), plan["plan_hex"], funding_txid, vout, value)
        assert_equal(len(exchange.bridge_listpending()), 1)


if __name__ == "__main__":
    WalletBridgeExchangeWatchOnlyTest(__file__).main()
