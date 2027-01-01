#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A compute receipt counts also when it reaches the provider after the job expired.

A third party may schedule jobs of an agreement and sign their receipts. The
provider needs the job before it can import the receipt, and it refused a job
that had expired. A provider that was away for the lifetime of a job could
never credit the work, while the worker and the scheduler counted it.
"""

import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

CREDIT = 1_000_000
HOUR = 60 * 60 * 1000
RESOURCE = "urn:btx:pwc:late-receipt"


class LateComputeReceiptTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.extra_args = [["-modelbind=0", "-modellandiscovery=0", "-disablewallet=1", "-enablecomputetestprofiles=1"]] * 3

    def setup_network(self):
        self.setup_nodes()
        for node in self.nodes:
            self.wait_until(lambda: node.getmodelnetworkinfo().get("helper_ready"), timeout=60)

    def make_agreement(self, start):
        """The provider lets the scheduler assign jobs and sign receipts."""
        provider, scheduler, worker = self.nodes
        listed = [node.getcomputesigningidentity()["public_key_hex"] for node in (provider, scheduler)]
        offer = provider.createcomputeoffer({"offer": {
            "record_type": "compute_offer_v1",
            "schema_version": 1,
            "created_at_ms": start,
            "expires_at_ms": start + 100 * HOUR,
            "nonce": "aa",
            "resource_ref": RESOURCE,
            "access": {"access_kind": "MODEL_ACCESS", "period_ms": 100 * HOUR, "rights": ["USE"]},
            "settlement": {
                "profile_id": provider.getcomputeworkprofile("btx-rc-p1e-toy-v1")["profile_id"],
                "required_p1e_microunits": 2 * CREDIT,
                "schedule": "PREPAID",
                "allowed_settlement_modes": ["USEFUL_JOB_RECEIPTS"],
                "qualification_required": False,
                "authorized_job_scheduler_pubkeys": listed,
                "authorized_receipt_issuer_pubkeys": listed,
            },
            "policy": {
                "transferable": False,
                "cash_redeemable": False,
                "cross_agreement_credit": False,
                "carryover": False,
            },
        }})
        agreement = provider.issuecomputeagreement({
            "offer_id": offer["offer_id"],
            "subject_pubkey": worker.getcomputesigningidentity()["public_key_hex"],
            "period_start_ms": start,
            "period_end_ms": start + 100 * HOUR,
        })
        for node in (scheduler, worker):
            node.importcomputeagreement(agreement)
        return agreement["agreement_id"]

    def settle(self, agreement_id, name, now):
        """The scheduler and the worker settle a job of one hour without the provider."""
        _, scheduler, worker = self.nodes
        job = scheduler.createcomputejob({
            "agreement_id": agreement_id,
            "subject_pubkey": worker.getcomputesigningidentity()["public_key_hex"],
            "job_class": "REGTEST_DETERMINISTIC",
            "credit_p1e_microunits": CREDIT,
            "input_commitment": name,
            "executor_spec_commitment": "22",
            "expires_at_ms": now + HOUR,
            "now_ms": now,
        })
        worker.importcomputejob({"envelope": job, "now_ms": now + 1})
        result = worker.submitcomputejobresult({"job_id": job["job_id"], "output_commitment": "33", "now_ms": now + 2})
        scheduler.importcomputejobresult({"envelope": result, "now_ms": now + 3})
        receipt = scheduler.acceptcomputejobresult({"result_id": result["result_id"], "now_ms": now + 4})
        worker.importcomputereceipt({"envelope": receipt, "now_ms": now + 5})
        return job, result, receipt

    def run_test(self):
        provider, scheduler, worker = self.nodes
        start = int(time.time() * 1000)
        agreement_id = self.make_agreement(start)
        balance = lambda node, now: node.getcomputebalance({"agreement_id": agreement_id, "now_ms": now})

        self.log.info("A receipt reaches the provider before the job expires")
        job, _, receipt = self.settle(agreement_id, "first", start)
        provider.importcomputejob({"envelope": job, "now_ms": start + 10})
        provider.importcomputereceipt({"envelope": receipt, "now_ms": start + 10})
        assert_equal(balance(provider, start + 10)["credited_p1e_microunits"], CREDIT)

        self.log.info("Another one reaches it after the job expired")
        job, result, receipt = self.settle(agreement_id, "second", start + 20)
        later = start + 5 * HOUR
        provider.importcomputejob({"envelope": job, "now_ms": later})
        assert_equal(balance(provider, later)["outstanding_reserved_p1e_microunits"], 0)

        self.log.info("The provider cannot settle the expired job itself")
        assert_raises_rpc_error(None, "COMPUTE_JOB_EXPIRED", provider.importcomputejobresult, {"envelope": result, "now_ms": later})

        self.log.info("All three count the same work, and access can be granted")
        provider.importcomputereceipt({"envelope": receipt, "now_ms": later})
        for node in self.nodes:
            assert_equal(balance(node, later)["credited_p1e_microunits"], 2 * CREDIT)
            assert_equal(balance(node, later)["status"], "SATISFIED")
        assert "grant_id" in provider.issuecomputeaccessgrant({"agreement_id": agreement_id, "now_ms": later})


if __name__ == "__main__":
    LateComputeReceiptTest(__file__).main()
