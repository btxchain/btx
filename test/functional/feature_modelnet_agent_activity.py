#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""getagentactivity lists what was reserved under each agent mandate.

The owner reads there which amounts an agent reserved. The list has to agree
with the used amount of the mandate, also after a restart and when two
mandates use the same idempotency key.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class ModelNetAgentActivityTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-modellandiscovery=0", "-disablewallet=1"]]

    def setup_network(self):
        self.setup_nodes()
        self.wait_for_helper()

    def wait_for_helper(self):
        self.wait_until(lambda: self.nodes[0].getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)

    def mandate(self, total, per_action):
        return self.nodes[0].createagentmandate({
            "owner_approval_ref": "owner",
            "mandate": {"total_atoms": str(total), "per_action_atoms": str(per_action)},
        })["mandate_id"]

    def reserve(self, mandate, key, amount):
        self.nodes[0].reservemandate({"mandate_id": mandate, "idempotency_key": key, "amount_atoms": str(amount), "refund_key": "cc" * 32})

    def activity(self, *args):
        """The listed reservations as (mandate, key, amount)."""
        answer = self.nodes[0].getagentactivity(*args)
        assert_equal(answer["telemetry"], False)
        for row in answer["activity"]:
            assert_equal(sorted(row), ["amount_atoms", "key", "mandate_id"])
        return sorted((row["mandate_id"], row["key"], int(row["amount_atoms"])) for row in answer["activity"])

    def check(self, first, second, expected_first, expected_second):
        assert_equal(self.activity({"mandate_id": first}), sorted(expected_first))
        assert_equal(self.activity(second), sorted(expected_second))
        assert_equal(self.activity(), sorted(expected_first + expected_second))
        for mandate, expected in ((first, expected_first), (second, expected_second)):
            used = int(self.nodes[0].getagentmandate(mandate)["used_atoms"])
            assert_equal(used, sum(amount for _, _, amount in expected))

    def run_test(self):
        node = self.nodes[0]
        first, second = self.mandate(1000, 400), self.mandate(5000, 3000)
        self.check(first, second, [], [])

        self.log.info("Both mandates use the key pay-1")
        self.reserve(first, "pay-1", 300)
        self.reserve(second, "pay-1", 2000)
        self.reserve(second, "pay-2", 100)
        expected_first = [(first, "pay-1", 300)]
        expected_second = [(second, "pay-1", 2000), (second, "pay-2", 100)]
        self.check(first, second, expected_first, expected_second)

        self.log.info("A repeated and a refused reservation add nothing")
        self.reserve(first, "pay-1", 300)
        assert_raises_rpc_error(-8, "budget exhausted", self.reserve, first, "pay-3", 401)
        self.check(first, second, expected_first, expected_second)

        self.log.info("The list is the same after a restart and once a mandate is revoked")
        self.restart_node(0)
        self.wait_for_helper()
        self.check(first, second, expected_first, expected_second)
        node.revokeagentmandate({"mandate_id": first})
        self.check(first, second, expected_first, expected_second)

        assert_raises_rpc_error(-8, "NOT_FOUND: mandate", node.getagentactivity, {"mandate_id": "ab" * 16})


if __name__ == "__main__":
    ModelNetAgentActivityTest(__file__).main()
