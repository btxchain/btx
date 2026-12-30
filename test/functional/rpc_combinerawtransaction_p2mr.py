#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""combinerawtransaction keeps the witness of a signed P2MR input.

combinerawtransaction keeps an input's witness only if it verifies. A P2MR
signature is checked against the spent outputs, and from the C-002 height an
SLH-DSA signature verifies only as FIPS-205. The test combines:

- a signed ML-DSA input with itself and with the unsigned transaction;
- two inputs, each signed by a different wallet;
- an SLH-DSA input signed as FIPS-205 after the C-002 height.

Each result must keep the signed witnesses and pass testmempoolaccept.
"""

from decimal import Decimal
import os

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

C002_HEIGHT = 120
SLH_SIGNATURE_SIZES = {7856, 7857}


class CombineRawTransactionP2MRTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[f"-regtestshieldedc002activationheight={C002_HEIGHT}"]]
        self.rpc_timeout = 240

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def assert_allowed(self, tx_hex):
        result = self.nodes[0].testmempoolaccept([tx_hex])[0]
        assert result["allowed"], result

    def witnesses(self, tx_hex):
        return [vin.get("txinwitness", []) for vin in self.nodes[0].decoderawtransaction(tx_hex)["vin"]]

    def import_slh_only_address(self, wallet):
        """Import an mr() descriptor whose ML-DSA leaf has no key in the wallet,
        so the wallet can only sign through its SLH-DSA leaf."""
        node = self.nodes[0]
        descs = wallet.listdescriptors(True)["descriptors"]
        ext = next(d for d in descs if not d.get("internal", False))["desc"]
        assert ext.startswith("mr(")
        key_expr = ext.split("#", 1)[0][len("mr("):-1].split(",pk_slh(", 1)[0]
        no_checksum = f"mr({os.urandom(1312).hex()},pk_slh({key_expr}))"
        desc = f"{no_checksum}#{node.getdescriptorinfo(no_checksum)['checksum']}"
        result = wallet.importdescriptors([{"desc": desc, "active": False, "timestamp": "now", "range": [0, 0]}])[0]
        assert_equal(result["success"], True)
        return node.deriveaddresses(desc, [0, 0])[0]

    def run_test(self):
        node = self.nodes[0]
        names = ("miner", "signer_a", "signer_b", "slh")
        for name in names:
            node.createwallet(wallet_name=name, descriptors=True)
        miner, signer_a, signer_b, slh = (node.get_wallet_rpc(name) for name in names)

        mine_addr = miner.getnewaddress()
        self.generatetoaddress(node, 110, mine_addr, sync_fun=self.no_op)
        slh_addr = self.import_slh_only_address(slh)
        utxo_a, utxo_b, slh_utxo = self.create_outpoints(miner, outputs=[
            {signer_a.getnewaddress(): 2},
            {signer_b.getnewaddress(): 2},
            {slh_addr: 2},
        ])
        self.generatetoaddress(node, 1, mine_addr, sync_fun=self.no_op)
        dest = miner.getnewaddress()

        self.log.info("A signed P2MR input keeps its witness")
        raw = node.createrawtransaction([utxo_a], [{dest: Decimal("1.999")}])
        signed = signer_a.signrawtransactionwithwallet(raw)
        assert_equal(signed["complete"], True)
        assert_equal(node.combinerawtransaction([signed["hex"], signed["hex"]]), signed["hex"])
        assert_equal(node.combinerawtransaction([raw, signed["hex"]]), signed["hex"])
        assert_equal(node.combinerawtransaction([signed["hex"], raw]), signed["hex"])
        self.assert_allowed(signed["hex"])

        self.log.info("Two wallets sign one input each; the combined transaction keeps both witnesses")
        raw = node.createrawtransaction([utxo_a, utxo_b], [{dest: Decimal("3.998")}])
        part_a = signer_a.signrawtransactionwithwallet(raw)
        part_b = signer_b.signrawtransactionwithwallet(raw)
        assert_equal(part_a["complete"], False)
        assert_equal(part_b["complete"], False)
        witness_a = self.witnesses(part_a["hex"])[0]
        witness_b = self.witnesses(part_b["hex"])[1]
        assert witness_a and witness_b
        combined = node.combinerawtransaction([part_a["hex"], part_b["hex"]])
        assert_equal(self.witnesses(combined), [witness_a, witness_b])
        self.assert_allowed(combined)
        txid = node.sendrawtransaction(combined)
        self.generatetoaddress(node, 1, mine_addr, sync_fun=self.no_op)
        assert_equal(miner.gettransaction(txid)["confirmations"], 1)

        self.log.info("An SLH-DSA input signed as FIPS-205 after the C-002 height keeps its witness")
        self.generatetoaddress(node, C002_HEIGHT - 1 - node.getblockcount(), mine_addr, sync_fun=self.no_op)
        assert_equal(node.getblockchaininfo()["pq_signing"]["slhdsa_fips205_required"], True)
        raw = node.createrawtransaction([slh_utxo], [{dest: Decimal("1.999")}])
        signed = slh.signrawtransactionwithwallet(raw)
        assert_equal(signed["complete"], True)
        assert len(bytes.fromhex(self.witnesses(signed["hex"])[0][0])) in SLH_SIGNATURE_SIZES
        assert_equal(node.combinerawtransaction([raw, signed["hex"]]), signed["hex"])
        self.assert_allowed(signed["hex"])


if __name__ == "__main__":
    CombineRawTransactionP2MRTest(__file__).main()
