#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""buildhtlcclaim / buildhtlcrefund on encrypted wallets across walletlock and walletpassphrase.

Both RPCs must refuse to sign while the wallet is locked, sign once it is unlocked
again, and keep the wallet lock order used by walletpassphrase (cs_wallet before
the descriptor manager lock). A Debug build checks that order (DEBUG_LOCKORDER).
"""

import hashlib
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.bridge_utils import create_bridge_wallet, find_output, mine_block
from test_framework.shielded_utils import encrypt_and_unlock_wallet, SHIELDED_WALLET_PASSPHRASE

FEE = 1000


class WalletHtlcLockedTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.bind_to_localhost_only = False
        self.extra_args = [["-listen=0", "-dnsseed=0",
                            "-autoshieldcoinbase=0",
                            "-modelbind=off",
                            "-regtestmatmulbindingheight=2147483647",
                            "-regtestmatmulproductdigestheight=2147483647",
                            "-regtestmatmulv4height=2147483647",
                            "-regtestmatmulrequireproductpayload=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        self.skip_if_no_sqlite()

    def pq_pubkey(self, wallet):
        return wallet.exportpqkey(wallet.getnewaddress(address_type="p2mr"))["pubkey"]

    def run_test(self):
        node = self.nodes[0]
        sender, mine_addr = create_bridge_wallet(self, node, wallet_name="lk_sender", amount=Decimal("6"))
        node.createwallet(wallet_name="lk_claimer", descriptors=True)
        claimer = encrypt_and_unlock_wallet(node, "lk_claimer")
        cpk = self.pq_pubkey(claimer)
        spk = self.pq_pubkey(sender)
        dest_c = claimer.getnewaddress(address_type="p2mr")
        dest_s = sender.getnewaddress(address_type="p2mr")

        preimage = bytes([0x5a]) * 32
        locktime = node.getblockcount() + 10
        d = f"mr(htlc_sha256({hashlib.sha256(preimage).hexdigest()},{cpk}),refund({locktime},{spk}))"
        d = f"{d}#{node.getdescriptorinfo(d)['checksum']}"
        addr = node.deriveaddresses(d)[0]
        for w in (sender, claimer):
            w.importdescriptors([{"desc": d, "timestamp": "now", "internal": False}])
        txid = sender.sendtoaddress(addr, Decimal("2"))
        mine_block(self, node, mine_addr)
        vout, _ = find_output(node, txid, addr, sender)
        outpoint = {"txid": txid, "vout": vout}

        self.log.info("A locked wallet refuses to sign either branch")
        claimer.walletlock()
        sender.walletlock()
        assert_raises_rpc_error(-13, "walletpassphrase", claimer.buildhtlcclaim, d, outpoint, preimage.hex(), dest_c, FEE)
        assert_raises_rpc_error(-13, "walletpassphrase", sender.buildhtlcrefund, d, outpoint, dest_s, locktime, FEE)

        self.log.info("After walletpassphrase both branches sign again")
        claimer.walletpassphrase(SHIELDED_WALLET_PASSPHRASE, 600)
        sender.walletpassphrase(SHIELDED_WALLET_PASSPHRASE, 600)
        claim = claimer.buildhtlcclaim(d, outpoint, preimage.hex(), dest_c, FEE)
        assert_equal(claim["complete"], True)
        assert node.testmempoolaccept([claim["hex"]])[0]["allowed"]
        refund = sender.buildhtlcrefund(d, outpoint, dest_s, locktime, FEE)
        assert_equal(refund["complete"], True)

        self.log.info("Relock and unlock again: the claim still signs and confirms")
        claimer.walletlock()
        assert_raises_rpc_error(-13, "walletpassphrase", claimer.buildhtlcclaim, d, outpoint, preimage.hex(), dest_c, FEE)
        claimer.walletpassphrase(SHIELDED_WALLET_PASSPHRASE, 600)
        claim = claimer.buildhtlcclaim(d, outpoint, preimage.hex(), dest_c, FEE)
        node.sendrawtransaction(claim["hex"])
        mine_block(self, node, mine_addr)
        assert claimer.gettransaction(claim["txid"])["confirmations"] >= 1


if __name__ == "__main__":
    WalletHtlcLockedTest(__file__).main()
