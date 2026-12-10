import concurrent.futures
import unittest

from btx_cryptocore.identity import IdentityError
from btx_cryptocore.policy import PolicyEngine, PolicyError, RoutePolicy, atoms
from policy_fixtures import Fixture


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()
        self.addCleanup(self.f.close)

    def test_canonical_integer_atoms(self):
        self.assertEqual(atoms("0"), 0)
        for value in [1, 1.0, "01", "+1", "1.0", "-1", "2100000000000001", True]:
            with self.subTest(value=value), self.assertRaises(PolicyError):
                atoms(value)

    def test_strict_routes_reject_classical_and_unknown(self):
        policy = RoutePolicy("BTX-PQ1-FIPS-V1", frozenset({"BTX_NATIVE", "BITCOIN", "BANK_RAIL"}))
        self.assertTrue(policy.classify("BTX_NATIVE")["pq_authorization"])
        for route in ["BITCOIN", "BANK_RAIL", "UNKNOWN"]:
            with self.subTest(route=route), self.assertRaises(PolicyError):
                policy.classify(route)

    def test_idempotency_exact_repeat_and_conflict(self):
        first = self.f.policy.reserve(self.f.request(), actor_id="agent1")
        self.assertEqual(first, self.f.policy.reserve(self.f.request(), actor_id="agent1"))
        with self.assertRaisesRegex(PolicyError, "IDEMPOTENCY"):
            self.f.policy.reserve(self.f.request(principal_atoms="99"), actor_id="agent1")

    def test_request_cannot_escape_actor_network_destination_or_terms(self):
        for changed in ({"actor_id": "other"}, {"network_id": "wrong"}, {"destinations": ["stolen"]},
                        {"terms_id": "other"}, {"action": "ANY"}, {"principal_atoms": "101"}, {"signing_key_ids": ["other-vault"]}):
            with self.subTest(changed=changed), self.assertRaises(PolicyError):
                self.f.policy.reserve(self.f.request(**changed), actor_id="agent1")

    def test_atomic_budget_under_concurrent_writers(self):
        def attempt(i):
            peer = PolicyEngine(self.f.path / "policy.sqlite", self.f.trust, RoutePolicy("BTX-PQ1-FIPS-V1"), clock=lambda: self.f.now)
            try:
                peer.reserve(self.f.request(operation_id=f"operation{i}", idempotency_key=f"id{i}"), actor_id="agent1")
                return True
            except PolicyError:
                return False
            finally:
                peer.close()
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(attempt, range(8)))
        self.assertEqual(sum(outcomes), 2)

    def test_cancellation_only_before_signing(self):
        self.f.policy.reserve(self.f.request(), actor_id="agent1")
        self.f.approve_all()
        self.f.policy.begin_sign("operation1", actor_id="agent1")
        with self.assertRaisesRegex(PolicyError, "CANNOT_RELEASE"):
            self.f.policy.cancel("operation1", actor_id="agent1")

    def test_two_distinct_approvals_required(self):
        self.f.policy.reserve(self.f.request(), actor_id="agent1")
        for _ in range(2):
            self.f.policy.approve(self.f.approval(), actor_id="agent1")
        with self.assertRaisesRegex(PolicyError, "NOT_APPROVED"):
            self.f.policy.begin_sign("operation1", actor_id="agent1")
        self.f.policy.approve(self.f.approval("approval2"), actor_id="agent1")
        _, run = self.f.policy.begin_sign("operation1", actor_id="agent1")
        self.assertTrue(run)

    def test_revoked_approver_blocks_new_signature(self):
        self.f.policy.reserve(self.f.request(), actor_id="agent1")
        self.f.approve_all()
        self.f.revocations([{"key_id": "approval2", "minimum_epoch": 1}], serial=2)
        with self.assertRaisesRegex(PolicyError, "NO_LONGER_VALID"):
            self.f.policy.begin_sign("operation1", actor_id="agent1")

    def test_revoked_treasury_key_blocks_new_signature(self):
        self.f.policy.reserve(self.f.request(), actor_id="agent1")
        self.f.approve_all()
        self.f.revocations([{"key_id": "treasury", "minimum_epoch": 1}], serial=2)
        with self.assertRaisesRegex(IdentityError, "REVOKED"):
            self.f.policy.begin_sign("operation1", actor_id="agent1")

    def test_uncertain_result_is_not_retried_or_refunded(self):
        self.f.policy.reserve(self.f.request(), actor_id="agent1")
        self.f.approve_all()
        self.f.policy.begin_sign("operation1", actor_id="agent1")
        self.f.policy.mark_unknown("operation1", actor_id="agent1")
        with self.assertRaises(PolicyError):
            self.f.policy.begin_sign("operation1", actor_id="agent1")
        with self.assertRaises(PolicyError):
            self.f.policy.cancel("operation1", actor_id="agent1")

    def test_completed_result_replay_has_no_new_financial_effect(self):
        self.f.policy.reserve(self.f.request(), actor_id="agent1")
        self.f.approve_all()
        self.f.policy.begin_sign("operation1", actor_id="agent1")
        self.f.policy.complete_sign("operation1", actor_id="agent1", result={"txid": "c" * 64})
        result, run = self.f.policy.begin_sign("operation1", actor_id="agent1")
        self.assertFalse(run)
        self.assertEqual(result["result"]["txid"], "c" * 64)

    def test_revoked_authorization_preserves_existing_status(self):
        self.f.policy.reserve(self.f.request(), actor_id="agent1")
        self.f.policy.revoke_authorization("grant1")
        self.assertEqual(self.f.policy.status("operation1", actor_id="agent1")["state"], "RESERVED")
        with self.assertRaisesRegex(PolicyError, "UNAVAILABLE"):
            self.f.policy.reserve(self.f.request(operation_id="operation2", idempotency_key="id2"), actor_id="agent1")
