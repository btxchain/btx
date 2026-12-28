#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Test that wallet fee sizing covers the sigop-adjusted vsize of P2MR spends.

Relay policy charges a transaction max(weight, sigop cost * -bytespersigop).
One SLH-DSA checksig is 500 sigops (10,000 vbytes at the default 20) and a
2-of-3 ML-DSA multisig leaf is 1,050 sigops (21,000 vbytes), both more than
the input's weight. A watch-only coordinator sizes such an input from the
committed leaves and must count their sigops too. The node runs with
-corepolicy=0 so that the release relay floor of 1 sat/vB applies, as on
mainnet.
"""
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than_or_equal, assert_raises_rpc_error

# bumpfee raises the fee rate by at least the wallet's WALLET_INCREMENTAL_RELAY_FEE.
WALLET_INCREMENTAL_RELAY_FEE = Decimal(5)


class WalletPQSigopFeeTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        # -fallbackfee=0.00001 is the release default (1 sat/vB). Keep coinbase
        # outputs transparent and regtest mining cheap.
        self.extra_args = [[
            "-corepolicy=0", "-fallbackfee=0.00001", "-autoshieldcoinbase=0",
            "-modelnet=0", "-modelbind=off",
            "-regtestmatmulbindingheight=2147483647", "-regtestmatmulproductdigestheight=2147483647",
            "-regtestmatmulv4height=2147483647", "-regtestmatmulrequireproductpayload=0",
        ]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def check_rate(self, txid, rate):
        """The tx is in the mempool and pays the requested rate on the mempool's vsize."""
        entry = self.nodes[0].getmempoolentry(txid)
        paid = Decimal(entry["fees"]["base"]) * 100_000_000 / entry["vsize"]
        self.log.info(f"  vsize {entry['vsize']}, paid {paid:.3f} sat/vB, asked {rate}")
        assert_greater_than_or_equal(paid, Decimal(rate))
        assert paid < Decimal(rate) * Decimal("1.02"), f"overpaid: {paid}"

    def check_bump(self, wallet, txid):
        """bumpfee with no fee_rate pays the original's rate plus the incremental relay fee, on the mempool's vsize."""
        node = self.nodes[0]
        orig = node.getmempoolentry(txid)
        orig_rate = Decimal(orig["fees"]["base"]) * 100_000_000 / orig["vsize"]
        node_incremental = Decimal(node.getmempoolinfo()["incrementalrelayfee"]) * 100_000
        rate = orig_rate + max(node_incremental, WALLET_INCREMENTAL_RELAY_FEE)
        bumped = node.getmempoolentry(wallet.bumpfee(txid)["txid"])
        paid = Decimal(bumped["fees"]["base"]) * 100_000_000 / bumped["vsize"]
        self.log.info(f"  vsize {orig['vsize']}, original {orig_rate:.3f} sat/vB, bumped {paid:.3f} sat/vB, expected {rate:.3f}")
        assert_greater_than_or_equal(paid, rate)
        assert paid < rate * Decimal("1.02"), f"overpaid: {paid}"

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

    def mine(self):
        self.generatetoaddress(self.nodes[0], 1, self.funder.getnewaddress(), sync_fun=self.no_op)

    def fund(self, wallet, count):
        self.funder.send(outputs=[{wallet.getnewaddress(): 1} for _ in range(count)], options={"fee_rate": 5})
        self.mine()

    def check_weight_input(self, wallet, address, weight):
        """An input given with its weight still pays for its sigops."""
        self.log.info("- an input given with its weight pays for its sigops")
        utxo = next(u for u in wallet.listunspent() if u["amount"] == 1)
        result = wallet.send(
            outputs=[{address: Decimal("0.3")}],
            options={"inputs": [{"txid": utxo["txid"], "vout": utxo["vout"], "weight": weight}], "add_inputs": False, "fee_rate": 1})
        assert result["complete"], result
        assert result["txid"] in self.nodes[0].getrawmempool(), "send returned a txid the mempool refuses"
        self.check_rate(result["txid"], 1)

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="funder")
        node.createwallet(wallet_name="receiver")
        self.funder = node.get_wallet_rpc("funder")
        receiver = node.get_wallet_rpc("receiver")
        self.generatetoaddress(node, 120, self.funder.getnewaddress(), sync_fun=self.no_op)

        desc = [d for d in self.funder.listdescriptors(True)["descriptors"] if d["active"] and not d["internal"]][0]["desc"]
        assert desc.startswith("mr(pqhd(")
        seed = desc[len("mr(pqhd("):].split("/")[0]

        self.log.info("Control: a default ML-DSA spend is sized by weight")
        txid = self.funder.send(outputs=[{receiver.getnewaddress(): 1}], options={"fee_rate": 5})["txid"]
        self.check_rate(txid, 5)
        self.mine()

        self.log.info("SLH-DSA single-key wallet: 500 sigops per input")
        slh = self.import_wallet("slh", f"mr(pk_slh(pqhd({seed}/1h/0h/0/*)))", f"mr(pk_slh(pqhd({seed}/1h/0h/1/*)))")
        self.fund(slh, 4)
        self.log.info("- send at the 1 sat/vB relay floor relays")
        txid = slh.send(outputs=[{receiver.getnewaddress(): Decimal("0.3")}], options={"fee_rate": 1})["txid"]
        self.check_rate(txid, 1)
        self.mine()
        self.log.info("- sendtoaddress with the default fallback fee relays")
        txid = slh.sendtoaddress(receiver.getnewaddress(), Decimal("0.25"))
        self.check_rate(txid, 1)
        self.check_weight_input(slh, receiver.getnewaddress(), 8000)
        self.mine()
        self.log.info("- sendall pays the requested rate")
        txid = slh.sendall(recipients=[receiver.getnewaddress()], options={"fee_rate": 5})["txid"]
        self.check_rate(txid, 5)
        self.mine()

        self.log.info("2-of-3 ML-DSA multisig wallet: 1,050 sigops per input")
        ml_multi = self.import_wallet(
            "ml_2of3",
            f"mr(multi_pq(2,pqhd({seed}/1h/1h/0/*),pqhd({seed}/1h/2h/0/*),pqhd({seed}/1h/3h/0/*)))",
            f"mr(multi_pq(2,pqhd({seed}/1h/1h/1/*),pqhd({seed}/1h/2h/1/*),pqhd({seed}/1h/3h/1/*)))")
        self.fund(ml_multi, 3)
        txid = ml_multi.sendtoaddress(receiver.getnewaddress(), Decimal("0.25"))
        self.check_rate(txid, 1)
        self.check_weight_input(ml_multi, receiver.getnewaddress(), 9000)
        self.mine()
        txid = ml_multi.sendall(recipients=[receiver.getnewaddress()], options={"fee_rate": 5})["txid"]
        self.check_rate(txid, 5)
        self.mine()

        self.log.info("bumpfee without fee_rate reads the original's rate off its sigop-adjusted vsize")
        for wallet in (slh, ml_multi):
            self.log.info(f"- {wallet.getwalletinfo()['walletname']}")
            self.fund(wallet, 1)
            txid = wallet.send(outputs=[{receiver.getnewaddress(): Decimal("0.3")}], options={"fee_rate": 10})["txid"]
            self.check_rate(txid, 10)
            self.check_bump(wallet, txid)
            self.mine()

        self.log.info("2-of-2 SLH-DSA multisig wallet: 5,500 sigops per input")
        slh_multi = self.import_wallet(
            "slh_2of2",
            f"mr(multi_pq(2,pk_slh(pqhd({seed}/1h/4h/0/*)),pk_slh(pqhd({seed}/1h/5h/0/*))))",
            f"mr(multi_pq(2,pk_slh(pqhd({seed}/1h/4h/1/*)),pk_slh(pqhd({seed}/1h/5h/1/*))))")
        self.fund(slh_multi, 3)
        txid = slh_multi.sendall(recipients=[receiver.getnewaddress()], options={"fee_rate": 5})["txid"]
        self.check_rate(txid, 5)
        self.mine()

        self.log.info("Watch-only coordinator of a 2-of-3 ML-DSA multisig: the funded PSBT relays at 1 sat/vB")
        cosigners = []
        keys = []
        for i in range(3):
            node.createwallet(wallet_name=f"cosigner_{i}")
            cosigners.append(node.get_wallet_rpc(f"cosigner_{i}"))
            keys.append(cosigners[i].exportpqkey(cosigners[i].getnewaddress())["key"])
        node.createwallet(wallet_name="coordinator", disable_private_keys=True, blank=True)
        coordinator = node.get_wallet_rpc("coordinator")
        address = coordinator.addpqmultisigaddress(2, keys, "", True)["address"]
        self.funder.sendtoaddress(address, 1)
        self.mine()
        utxo = coordinator.listunspent()[0]
        # An explicit 1 sat/vB, then the default fallback fee (also 1 sat/vB).
        for options in ({"fee_rate": 1}, {}):
            funded = coordinator.walletcreatefundedpsbt(
                inputs=[{"txid": utxo["txid"], "vout": utxo["vout"]}],
                outputs=[{receiver.getnewaddress(): Decimal("0.5")}],
                options={"add_inputs": False, "changeAddress": address, **options})
            psbt = coordinator.walletprocesspsbt(funded["psbt"], sign=False, bip32derivs=True, finalize=False)["psbt"]
            signed = [cosigner.walletprocesspsbt(psbt)["psbt"] for cosigner in cosigners[:2]]
            final = node.finalizepsbt(node.combinepsbt(signed))
            assert final["complete"]
            result = node.testmempoolaccept([final["hex"]])[0]
            assert result["allowed"], result.get("reject-reason")
            paid = Decimal(result["fees"]["base"]) * 100_000_000 / result["vsize"]
            self.log.info(f"  {options or 'fallback fee'}: vsize {result['vsize']}, paid {paid:.3f} sat/vB")
            assert_greater_than_or_equal(paid, 1)
            assert paid < Decimal("1.02"), f"overpaid: {paid}"

        self.log.info("An external P2MR input is sized from the descriptor in solving_data")
        self.funder.sendtoaddress(address, 1)
        self.mine()
        multisig = coordinator.listdescriptors()["descriptors"][0]["desc"]
        slh_address = receiver.getnewaddress()
        slh_key = receiver.exportpqkey(slh_address, "slh-dsa-shake-128s")["key"]
        slh_descriptor = node.getdescriptorinfo(f"mr({slh_key})")["descriptor"]
        assert receiver.importdescriptors([{"desc": slh_descriptor, "timestamp": "now"}])[0]["success"]
        self.funder.sendtoaddress(node.deriveaddresses(slh_descriptor)[0], 1)
        self.mine()
        for descriptor, owner, signers in ((multisig, coordinator, cosigners[:2]), (slh_descriptor, receiver, [receiver])):
            external = next(u for u in owner.listunspent() if u["address"] == node.deriveaddresses(descriptor)[0])
            inputs = [{"txid": external["txid"], "vout": external["vout"]}]
            outputs = [{receiver.getnewaddress(): Decimal("1.5")}]
            solving = {"add_inputs": True, "fee_rate": 1, "solving_data": {"descriptors": [descriptor]}}
            raw = self.funder.fundrawtransaction(node.createrawtransaction(inputs, outputs), solving)
            for psbt in (self.funder.walletcreatefundedpsbt(inputs, outputs, 0, solving)["psbt"],
                         self.funder.send(outputs=outputs, options={"inputs": inputs, "psbt": True, "add_to_wallet": False, **solving})["psbt"],
                         node.converttopsbt(raw["hex"])):
                psbt = owner.walletprocesspsbt(psbt, sign=False, bip32derivs=True, finalize=False)["psbt"]
                psbt = self.funder.walletprocesspsbt(psbt, sign=False, bip32derivs=True, finalize=False)["psbt"]
                parts = [signer.walletprocesspsbt(psbt, finalize=False)["psbt"] for signer in [*signers, self.funder]]
                final = node.finalizepsbt(node.combinepsbt(parts))
                assert final["complete"], final
                result = node.testmempoolaccept([final["hex"]])[0]
                assert result["allowed"], result.get("reject-reason")
                paid = Decimal(result["fees"]["base"]) * 100_000_000 / result["vsize"]
                self.log.info(f"  vsize {result['vsize']}, paid {paid:.3f} sat/vB")
                assert_greater_than_or_equal(paid, 1)
                assert paid < Decimal("1.02"), f"overpaid: {paid}"

        self.log.info("psbtbumpfee with an external 2-of-3 ML-DSA P2MR input counts its witness sigops")
        # External 2-of-3 ML-DSA input (coordinator/cosigners: 1,050 sigops = 21,000 vB vs ~8,900 weight)
        # + 1 funder input (~3,916 vB) paying funder change at 10 sat/vB (~210,000 sats).
        self.funder.sendtoaddress(address, 1)
        self.mine()
        ext_utxo = next(u for u in coordinator.listunspent() if u["amount"] == Decimal("1.00000000"))
        funder_utxo = next(u for u in self.funder.listunspent() if u["amount"] >= Decimal("0.01"))
        change_addr = self.funder.getrawchangeaddress()
        total_in = ext_utxo["amount"] + funder_utxo["amount"]
        orig_fee = Decimal("0.00210000")  # 10 sat/vB on 21,000 sigop-vbytes
        raw = node.createrawtransaction(
            [{"txid": ext_utxo["txid"], "vout": ext_utxo["vout"], "sequence": 0xfffffffd},
             {"txid": funder_utxo["txid"], "vout": funder_utxo["vout"], "sequence": 0xfffffffd}],
            {change_addr: total_in - orig_fee})
        psbt_base = coordinator.walletprocesspsbt(node.converttopsbt(raw), sign=False, bip32derivs=True, finalize=False)["psbt"]
        psbt_base = self.funder.walletprocesspsbt(psbt_base, sign=False, bip32derivs=True, finalize=False)["psbt"]
        signed_parts = [c.walletprocesspsbt(psbt_base, finalize=False)["psbt"] for c in cosigners[:2]]
        signed_parts.append(self.funder.walletprocesspsbt(psbt_base, finalize=False)["psbt"])
        orig_final = node.finalizepsbt(node.combinepsbt(signed_parts))
        assert orig_final["complete"], orig_final
        orig_txid = node.sendrawtransaction(orig_final["hex"])
        orig_entry = node.getmempoolentry(orig_txid)
        assert_greater_than_or_equal(orig_entry["vsize"], 21000)

        # Case 1: psbtbumpfee without fee_rate must raise total fee (> origfee) and pass testmempoolaccept.
        bump_auto = self.funder.psbtbumpfee(orig_txid)
        assert bump_auto["fee"] > bump_auto["origfee"], f"bumpfee cut fee instead of raising it: {bump_auto}"
        bump_base = coordinator.walletprocesspsbt(bump_auto["psbt"], sign=False, bip32derivs=True, finalize=False)["psbt"]
        bumped_parts = [c.walletprocesspsbt(bump_base, finalize=False)["psbt"] for c in cosigners[:2]]
        bumped_parts.append(self.funder.walletprocesspsbt(bump_base, finalize=False)["psbt"])
        bumped_final = node.finalizepsbt(node.combinepsbt(bumped_parts))
        assert bumped_final["complete"], bumped_final
        accept = node.testmempoolaccept([bumped_final["hex"]])[0]
        assert accept["allowed"], accept.get("reject-reason")

        # Case 2: psbtbumpfee at explicit 12 sat/vB (> 10 sat/vB original) must succeed and pay >= 12 sat/vB on sigop-vsize.
        bump_explicit = self.funder.psbtbumpfee(orig_txid, {"fee_rate": 12})
        bump_e_base = coordinator.walletprocesspsbt(bump_explicit["psbt"], sign=False, bip32derivs=True, finalize=False)["psbt"]
        bumped_e_parts = [c.walletprocesspsbt(bump_e_base, finalize=False)["psbt"] for c in cosigners[:2]]
        bumped_e_parts.append(self.funder.walletprocesspsbt(bump_e_base, finalize=False)["psbt"])
        bumped_e_final = node.finalizepsbt(node.combinepsbt(bumped_e_parts))
        assert bumped_e_final["complete"], bumped_e_final
        accept_e = node.testmempoolaccept([bumped_e_final["hex"]])[0]
        assert accept_e["allowed"], accept_e.get("reject-reason")
        paid_e = Decimal(accept_e["fees"]["base"]) * 100_000_000 / orig_entry["vsize"]
        assert_greater_than_or_equal(paid_e, Decimal(12))

        self.log.info("psbtbumpfee works in a wallet that holds one key of a 2-of-3 P2MR multisig")
        cosigner = cosigners[0]
        multisig = coordinator.listdescriptors()["descriptors"][0]["desc"]
        assert cosigner.importdescriptors([{"desc": multisig, "timestamp": "now"}])[0]["success"]
        self.funder.sendtoaddress(address, 1)
        self.mine()
        utxo = next(u for u in cosigner.listunspent() if u["address"] == address and u["amount"] == 1)
        payee = self.funder.getnewaddress()
        orig = cosigner.walletcreatefundedpsbt(
            [{"txid": utxo["txid"], "vout": utxo["vout"]}], [{payee: Decimal("0.4")}], 0,
            {"changeAddress": address, "add_inputs": False, "fee_rate": 5, "includeWatching": True})

        def cosign_and_send(psbt):
            parts = [c.walletprocesspsbt(psbt)["psbt"] for c in cosigners[1:3]]
            final = node.finalizepsbt(node.combinepsbt(parts))
            assert final["complete"], final
            return node.sendrawtransaction(final["hex"])

        txid = cosign_and_send(orig["psbt"])
        for options, rate in (({}, 10), ({"fee_rate": 30}, 30)):
            bump = cosigner.psbtbumpfee(txid, {"original_change_index": orig["changepos"], **options})
            assert_equal(node.decodepsbt(bump["psbt"])["tx"]["vin"][0]["txid"], utxo["txid"])
            txid = cosign_and_send(bump["psbt"])
            entry = node.getmempoolentry(txid)
            paid = entry["fees"]["base"] * 100_000_000 / entry["vsize"]
            self.log.info(f"  {options or 'default rate'}: vsize {entry['vsize']}, paid {paid:.3f} sat/vB")
            assert_greater_than_or_equal(paid, rate)
            assert paid < rate + 1, f"overpaid: {paid}"
            decoded = node.decodepsbt(bump["psbt"])["tx"]
            orig["changepos"] = next(o["n"] for o in decoded["vout"] if o["scriptPubKey"]["address"] == address)
        # The wallet cannot sign alone, so bumpfee still refuses.
        assert_raises_rpc_error(-4, "Can't sign transaction", cosigner.bumpfee, txid,
                                {"original_change_index": orig["changepos"], "fee_rate": 40})


if __name__ == "__main__":
    WalletPQSigopFeeTest(__file__).main()
