#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Test the documented fields of buildmodelhtlcclaim and buildmodelhtlcrefund.

btx-modeld decodes the `destination` address itself. It did not select chain
parameters, so the first address ended the helper. A `fee_atoms` string was
read as a fee of 0.
"""

import hashlib

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

PREIMAGE = "11" * 32
AMOUNT = 2000000
FEE = 5000


class ModelnetHtlcDestinationTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-modelhost=0", "-modellandiscovery=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        self.wait_until(lambda: node.getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)
        address = node.getnewaddress()
        script = node.getaddressinfo(address)["scriptPubKey"]
        key_hash = hashlib.sha256(bytes.fromhex(PREIMAGE)).hexdigest()
        terms = {
            "descriptor": f"mr(htlc_sha256({key_hash},{'aa' * 1312}),refund(150,{'bb' * 1312}))",
            "preimage": PREIMAGE,
            "prevout": {"txid": "cc" * 32, "vout": 0},
            "amount_atoms": AMOUNT,
            "fee_atoms": FEE,
        }

        for build in (node.buildmodelhtlcclaim, node.buildmodelhtlcrefund):
            expected = build({**terms, "destination_script": script})["hex"]
            out = node.decoderawtransaction(expected)["vout"][0]
            assert_equal(int(out["value"] * 100000000), AMOUNT - FEE)

            self.log.info("An address gives the same transaction as its script")
            assert_equal(build({**terms, "destination": address})["hex"], expected)

            self.log.info("An address of another chain is refused, and the helper keeps running")
            assert_raises_rpc_error(-8, None, build, {**terms, "destination": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"})
            assert_equal(build({**terms, "destination": address})["hex"], expected)

            self.log.info("Amounts are taken as canonical decimal strings too")
            assert_equal(build({**terms, "amount_atoms": str(AMOUNT), "fee_atoms": str(FEE), "destination": address})["hex"], expected)
            for field in ("amount_atoms", "fee_atoms"):
                for bad in ("0.05", "05000", "", True):
                    assert_raises_rpc_error(-8, f"{field} must be a canonical decimal string or an integer",
                                            build, {**terms, field: bad, "destination": address})


if __name__ == '__main__':
    ModelnetHtlcDestinationTest(__file__).main()
