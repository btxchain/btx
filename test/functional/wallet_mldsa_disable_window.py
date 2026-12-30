#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Wallet spends across the ML-DSA disable height.

-mldsadisableheight=H makes the mempool refuse ML-DSA-44 spends from next
block H - 960 (the emergency relay window) and blocks refuse them from H.
A default wallet coin commits to an ML-DSA leaf and an SLH-DSA backup leaf.

Checks:
- the node reports the window where this test expects it
  (getblockchaininfo pq_signing);
- before the window a default sendtoaddress signs the ML-DSA leaf;
- an ML-DSA spend signed before the window is refused inside it;
- a default send signed with the ML-DSA leaf before the window and still
  unconfirmed when it opens: the node drops it from its mempool when the
  window opens, and the wallet keeps it unconfirmed. bumpfee re-signs it with
  the SLH-DSA leaf, and abandontransaction plus a new send also work;
- inside the window a default sendtoaddress, bumpfee and sweeptoself sign the
  SLH-DSA leaf and pay the requested fee rate on the signed size, and
  signrawtransactionwithwallet signs the SLH-DSA leaf; all are mined;
- bumpfee to 5 sat/vB works only if the fee bumper's fee check also sizes the
  SLH-DSA leaf: sized for the ML-DSA leaf, 5 sat/vB is below the original
  SLH-DSA fee plus the incremental relay fee ("Insufficient total fee");
- an explicit ml_dsa_44 preference is kept, and the mempool refuses it;
- a coin whose only leaf is an ML-DSA multisig (the leaf shape
  addpqmultisigaddress builds) cannot be spent once the window opens;
- after H a default sendtoaddress signs the SLH-DSA leaf, pays the requested
  fee rate and is mined.
"""
from decimal import Decimal
import os

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than_or_equal,
)

MLDSA_DISABLE_HEIGHT = 1100
# MLDSA_EMERGENCY_RELAY_WINDOW_BLOCKS in validation.h.
RELAY_WINDOW = 960
# First next-block height at which the mempool refuses ML-DSA spends.
WINDOW_START = MLDSA_DISABLE_HEIGHT - RELAY_WINDOW
FEE_RATE = 3

MLDSA_SIG_SIZES = {2420, 2421}
SLH_SIG_SIZES = {7856, 7857}
DISABLED_OPCODE = "Attempted to use a disabled opcode"
MINE_CHUNK = 200


class WalletMLDSADisableWindowTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        # Same policy and cheap-mining settings as wallet_pq_sigop_fee.py.
        self.extra_args = [[
            f"-mldsadisableheight={MLDSA_DISABLE_HEIGHT}",
            "-corepolicy=0", "-fallbackfee=0.00001", "-autoshieldcoinbase=0",
            "-modelnet=0", "-modelbind=off",
            "-regtestmatmulbindingheight=2147483647", "-regtestmatmulproductdigestheight=2147483647",
            "-regtestmatmulv4height=2147483647", "-regtestmatmulrequireproductpayload=0",
        ]]
        # SLH-DSA-128s signing is slow.
        self.rpc_timeout = 240

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def leaf_algos(self, tx_hex):
        """Leaf algorithm per input of a spend of default two-leaf wallet coins."""
        algos = []
        for vin in self.nodes[0].decoderawtransaction(tx_hex)["vin"]:
            witness = vin.get("txinwitness", [])
            # P2MR spend: [signature, leaf script, control block].
            assert_equal(len(witness), 3)
            sig_size, leaf_size, control_size = (len(bytes.fromhex(item)) for item in witness)
            # Two-leaf coin: the control block carries the sibling leaf hash.
            assert_equal(control_size, 33)
            if sig_size in MLDSA_SIG_SIZES:
                assert leaf_size >= 1316, leaf_size
                algos.append("ml_dsa_44")
            elif sig_size in SLH_SIG_SIZES:
                assert leaf_size >= 34, leaf_size
                algos.append("slh_dsa_128s")
            else:
                raise AssertionError(f"unexpected P2MR signature size {sig_size}")
        return algos

    def check_rate(self, txid, rate):
        """The tx is in the mempool and pays the requested rate on the mempool's vsize."""
        entry = self.nodes[0].getmempoolentry(txid)
        paid = Decimal(entry["fees"]["base"]) * 100_000_000 / entry["vsize"]
        self.log.info(f"  vsize {entry['vsize']}, paid {paid:.3f} sat/vB, asked {rate}")
        assert_greater_than_or_equal(paid, Decimal(rate))
        assert paid < Decimal(rate) * Decimal("1.02"), f"overpaid: {paid}"

    def assert_refused(self, tx_hex):
        result = self.nodes[0].testmempoolaccept([tx_hex])[0]
        assert_equal(result["allowed"], False)
        assert DISABLED_OPCODE in result["reject-reason"], result
        self.log.info(f"  refused: {result['reject-reason']}")

    def assert_allowed(self, tx_hex):
        result = self.nodes[0].testmempoolaccept([tx_hex])[0]
        assert_equal(result["allowed"], True)

    def assert_in_mempool(self, wallet, txid, what):
        if txid not in self.nodes[0].getrawmempool():
            tx_hex = wallet.gettransaction(txid)["hex"]
            raise AssertionError(
                f"{what}: not in the mempool. Wallet signed {self.leaf_algos(tx_hex)}; "
                f"testmempoolaccept: {self.nodes[0].testmempoolaccept([tx_hex])[0]}")

    def mine(self, blocks=1):
        self.generatetoaddress(self.nodes[0], blocks, self.burn_addr, sync_fun=self.no_op)

    def mine_to(self, height):
        while self.nodes[0].getblockcount() < height:
            self.mine(min(MINE_CHUNK, height - self.nodes[0].getblockcount()))
        assert_equal(self.nodes[0].getblockcount(), height)

    def import_wallet(self, name, ext, internal):
        node = self.nodes[0]
        node.createwallet(wallet_name=name, blank=True)
        wallet = node.get_wallet_rpc(name)
        requests = []
        for desc, is_internal in ((ext, False), (internal, True)):
            desc += "#" + node.getdescriptorinfo(desc)["checksum"]
            requests.append({"desc": desc, "active": True, "internal": is_internal, "timestamp": "now", "range": [0, 20]})
        assert all(r["success"] for r in wallet.importdescriptors(requests))
        return wallet

    def run_test(self):
        node = self.nodes[0]
        for name in ("funder", "alice", "carol", "bob", "dave", "erin", "frank", "grace"):
            node.createwallet(wallet_name=name)
        funder = node.get_wallet_rpc("funder")
        alice = node.get_wallet_rpc("alice")
        carol = node.get_wallet_rpc("carol")
        bob = node.get_wallet_rpc("bob")
        # One coin each, for a send that is still unconfirmed when the window opens.
        dave = node.get_wallet_rpc("dave")
        erin = node.get_wallet_rpc("erin")
        frank = node.get_wallet_rpc("frank")
        grace = node.get_wallet_rpc("grace")

        # Blocks after setup go to an address no wallet owns.
        burn_desc = f"mr({os.urandom(1312).hex()},pk_slh({os.urandom(32).hex()}))"
        burn_desc += "#" + node.getdescriptorinfo(burn_desc)["checksum"]
        self.burn_addr = node.deriveaddresses(burn_desc)[0]

        self.generatetoaddress(node, 120, funder.getnewaddress(), sync_fun=self.no_op)

        desc = [d for d in funder.listdescriptors(True)["descriptors"] if d["active"] and not d["internal"]][0]["desc"]
        assert desc.startswith("mr(pqhd(")
        seed = desc[len("mr(pqhd("):].split("/")[0]
        # Single ML-DSA multisig leaf, no SLH-DSA leaf: the leaf shape
        # addpqmultisigaddress builds, with keys this wallet can sign for.
        ml_multi = self.import_wallet(
            "ml_2of3",
            f"mr(multi_pq(2,pqhd({seed}/1h/1h/0/*),pqhd({seed}/1h/2h/0/*),pqhd({seed}/1h/3h/0/*)))",
            f"mr(multi_pq(2,pqhd({seed}/1h/1h/1/*),pqhd({seed}/1h/2h/1/*),pqhd({seed}/1h/3h/1/*)))")

        self.log.info("Fund default two-leaf wallets and an ML-DSA-only multisig wallet before the window")
        outputs = [{alice.getnewaddress(): 1} for _ in range(4)]
        outputs += [{carol.getnewaddress(): 1} for _ in range(2)]
        outputs += [{ml_multi.getnewaddress(): 1} for _ in range(2)]
        outputs += [{dave.getnewaddress(): 1}, {erin.getnewaddress(): 1}, {frank.getnewaddress(): 1}, {grace.getnewaddress(): 1}]
        funder.send(outputs=outputs, options={"fee_rate": 5})
        self.mine()

        self.log.info("Pre-sign ML-DSA spends before the window")
        coin = alice.listunspent()[0]
        outpoint = {"txid": coin["txid"], "vout": coin["vout"]}
        alice.lockunspent(False, [outpoint])
        raw = alice.createrawtransaction([outpoint], [{bob.getnewaddress(): coin["amount"] - Decimal("0.001")}])
        signed = alice.signrawtransactionwithwallet(raw)
        assert_equal(signed["complete"], True)
        mldsa_hex = signed["hex"]
        assert_equal(self.leaf_algos(mldsa_hex), ["ml_dsa_44"])
        self.assert_allowed(mldsa_hex)

        multi = ml_multi.sendall(recipients=[bob.getnewaddress()], options={"add_to_wallet": False, "fee_rate": 5})
        assert_equal(multi["complete"], True)
        multi_hex = multi["hex"]
        self.assert_allowed(multi_hex)

        self.log.info("Last block before the window: a default sendtoaddress signs the ML-DSA leaf")
        self.mine_to(WINDOW_START - 2)
        pq = node.getblockchaininfo()["pq_signing"]
        assert_equal((pq["mldsa_mempool_cutoff_height"], pq["mldsa_mempool_allowed"]), (WINDOW_START, True))
        txid = alice.sendtoaddress(address=bob.getnewaddress(), amount=Decimal("0.1"), fee_rate=FEE_RATE)
        self.assert_in_mempool(alice, txid, "default sendtoaddress before the window")
        assert_equal(set(self.leaf_algos(alice.gettransaction(txid)["hex"])), {"ml_dsa_44"})
        self.check_rate(txid, FEE_RATE)
        self.assert_allowed(mldsa_hex)
        # Two more default sends that the last block before the window leaves out.
        stale_bump = dave.sendtoaddress(address=bob.getnewaddress(), amount=Decimal("0.1"), fee_rate=FEE_RATE)
        stale_abandon = erin.sendtoaddress(address=bob.getnewaddress(), amount=Decimal("0.1"), fee_rate=FEE_RATE)
        stale = ((dave, stale_bump), (erin, stale_abandon))
        for wallet, stale_txid in stale:
            self.assert_in_mempool(wallet, stale_txid, "default sendtoaddress before the window")
            assert_equal(self.leaf_algos(wallet.gettransaction(stale_txid)["hex"]), ["ml_dsa_44"])
        self.generateblock(node, output=self.burn_addr, transactions=[txid], sync_fun=self.no_op)
        assert_equal(alice.gettransaction(txid)["confirmations"], 1)

        self.log.info(f"Window open (next block {WINDOW_START}): ML-DSA spends are refused")
        assert_equal(node.getblockcount(), WINDOW_START - 1)
        assert_equal(node.getblockchaininfo()["pq_signing"]["mldsa_mempool_allowed"], False)
        self.assert_refused(mldsa_hex)
        self.assert_refused(multi_hex)

        self.log.info("A default send signed with the ML-DSA leaf before the window and still unconfirmed")
        # The node re-checks its mempool against the next block's script flags
        # when the window opens, and drops it; the wallet keeps it unconfirmed.
        self.log.info("  the mempool dropped it; the wallet keeps it unconfirmed")
        mempool = node.getrawmempool()
        for wallet, stale_txid in stale:
            assert stale_txid not in mempool
            wtx = wallet.gettransaction(stale_txid)
            assert_equal((wtx["confirmations"], wtx["in_mempool"], wtx["trusted"], wtx["wallet_tx_state"]),
                         (0, False, False, "inactive"))
            self.assert_refused(wtx["hex"])
        self.log.info("  bumpfee re-signs it with the SLH-DSA leaf")
        bumped_stale = dave.bumpfee(stale_bump, fee_rate=5)["txid"]
        self.assert_in_mempool(dave, bumped_stale, "bumpfee of an ML-DSA send signed before the window")
        assert_equal(self.leaf_algos(dave.gettransaction(bumped_stale)["hex"]), ["slh_dsa_128s"])
        self.check_rate(bumped_stale, 5)
        assert stale_bump not in node.getrawmempool()
        self.log.info("  after abandontransaction a new default send signs the SLH-DSA leaf")
        erin.abandontransaction(stale_abandon)
        resent = erin.sendtoaddress(address=bob.getnewaddress(), amount=Decimal("0.1"), fee_rate=FEE_RATE)
        self.assert_in_mempool(erin, resent, "default sendtoaddress after abandoning an ML-DSA send")
        assert_equal(self.leaf_algos(erin.gettransaction(resent)["hex"]), ["slh_dsa_128s"])
        self.check_rate(resent, FEE_RATE)

        self.log.info("A default sendtoaddress signs the SLH-DSA leaf and pays its fee rate")
        txid = alice.sendtoaddress(address=bob.getnewaddress(), amount=Decimal("0.1"), fee_rate=FEE_RATE, replaceable=True)
        self.assert_in_mempool(alice, txid, "default sendtoaddress inside the window")
        assert_equal(set(self.leaf_algos(alice.gettransaction(txid)["hex"])), {"slh_dsa_128s"})
        self.check_rate(txid, FEE_RATE)

        self.log.info("bumpfee re-signs the SLH-DSA leaf")
        # The fee check sizes the replacement before it is built. Sized for the
        # ML-DSA leaf (about 3,900 vB), 5 sat/vB is below the original fee
        # (3 sat/vB on 10,000 vB) plus 1 sat/vB incremental relay fee.
        bumped = alice.bumpfee(txid, fee_rate=5)["txid"]
        self.assert_in_mempool(alice, bumped, "bumpfee inside the window")
        assert_equal(set(self.leaf_algos(alice.gettransaction(bumped)["hex"])), {"slh_dsa_128s"})
        self.check_rate(bumped, 5)

        self.log.info("signrawtransactionwithwallet signs the SLH-DSA leaf of the same raw transaction")
        alice.lockunspent(True, [outpoint])
        signed = alice.signrawtransactionwithwallet(raw)
        assert_equal(signed["complete"], True)
        assert_equal(self.leaf_algos(signed["hex"]), ["slh_dsa_128s"])
        self.assert_allowed(signed["hex"])
        raw_txid = node.sendrawtransaction(signed["hex"])

        self.log.info("An explicit ml_dsa_44 preference is kept, and the mempool refuses it")
        refused = carol.sweeptoself({"preferred_pq_algo": "ml_dsa_44", "fee_rate": FEE_RATE})["txid"]
        assert refused not in node.getrawmempool()
        refused_hex = carol.gettransaction(refused)["hex"]
        assert_equal(self.leaf_algos(refused_hex), ["ml_dsa_44", "ml_dsa_44"])
        self.assert_refused(refused_hex)
        carol.abandontransaction(refused)
        self.log.info("Without a preference the same sweep signs the SLH-DSA leaf")
        sweep = carol.sweeptoself({"fee_rate": FEE_RATE})["txid"]
        self.assert_in_mempool(carol, sweep, "default sweeptoself inside the window")
        assert_equal(self.leaf_algos(carol.gettransaction(sweep)["hex"]), ["slh_dsa_128s", "slh_dsa_128s"])
        self.check_rate(sweep, FEE_RATE)

        self.log.info("A coin with only an ML-DSA leaf cannot be spent any more")
        multi = ml_multi.sendall(recipients=[bob.getnewaddress()], options={"add_to_wallet": False, "fee_rate": 5})
        assert_equal(multi["complete"], True)
        self.assert_refused(multi["hex"])

        self.log.info("A default send signs the SLH-DSA leaf and pays its fee rate")
        send_txid = alice.send(outputs=[{bob.getnewaddress(): Decimal("0.1")}], options={"fee_rate": FEE_RATE})["txid"]
        self.assert_in_mempool(alice, send_txid, "default send inside the window")
        assert_equal(set(self.leaf_algos(alice.gettransaction(send_txid)["hex"])), {"slh_dsa_128s"})
        self.check_rate(send_txid, FEE_RATE)

        self.log.info("A default sendall signs the SLH-DSA leaf and pays its fee rate")
        sendall_txid = frank.sendall(recipients=[bob.getnewaddress()], options={"fee_rate": FEE_RATE})["txid"]
        self.assert_in_mempool(frank, sendall_txid, "default sendall inside the window")
        assert_equal(self.leaf_algos(frank.gettransaction(sendall_txid)["hex"]), ["slh_dsa_128s"])
        self.check_rate(sendall_txid, FEE_RATE)

        self.log.info("walletprocesspsbt signs the SLH-DSA leaf of a createpsbt transaction")
        coin = grace.listunspent()[0]
        psbt = grace.createpsbt([{"txid": coin["txid"], "vout": coin["vout"]}], [{bob.getnewaddress(): coin["amount"] - Decimal("0.002")}])
        processed = grace.walletprocesspsbt(psbt)
        assert_equal(processed["complete"], True)
        assert_equal(self.leaf_algos(processed["hex"]), ["slh_dsa_128s"])
        self.assert_allowed(processed["hex"])

        self.mine()
        for wallet, spend in ((alice, bumped), (alice, send_txid), (alice, raw_txid), (carol, sweep), (dave, bumped_stale), (erin, resent), (frank, sendall_txid)):
            assert_equal(wallet.gettransaction(spend)["confirmations"], 1)
        # The replaced ML-DSA send no longer holds its input.
        assert_equal(dave.gettransaction(stale_bump)["confirmations"], -1)

        self.log.info(f"After the disable height {MLDSA_DISABLE_HEIGHT}: default sendtoaddress still spends via SLH-DSA")
        self.mine_to(MLDSA_DISABLE_HEIGHT)
        self.assert_refused(multi_hex)
        txid = alice.sendtoaddress(address=bob.getnewaddress(), amount=Decimal("0.1"), fee_rate=FEE_RATE)
        self.assert_in_mempool(alice, txid, "default sendtoaddress after the disable height")
        assert_equal(set(self.leaf_algos(alice.gettransaction(txid)["hex"])), {"slh_dsa_128s"})
        self.check_rate(txid, FEE_RATE)
        self.mine()
        assert_equal(alice.gettransaction(txid)["confirmations"], 1)
        assert_greater_than_or_equal(node.getblockcount(), MLDSA_DISABLE_HEIGHT + 1)


if __name__ == "__main__":
    WalletMLDSADisableWindowTest(__file__).main()
