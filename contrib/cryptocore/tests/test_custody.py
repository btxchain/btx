import copy
from decimal import Decimal
import unittest
import itertools

from btx_cryptocore.custody import CustodyError, CustodyService, SigningKey, digest_message_bytes, rpc_atoms
from policy_fixtures import Fixture, GENESIS

INPUT_SCRIPT = "5220" + "1" * 64
OUTPUT_SCRIPT = "5220" + "2" * 64
CHANGE_SCRIPT = "5220" + "3" * 64


class TestNode:
    instances = itertools.count(1)
    def __init__(self, f):
        self.f = f
        self.genesis = GENESIS
        self.prevout_amount = Decimal("0.00000200")
        self.mempool_allowed = True
        self.capability = False
        self.calls = []
        instance = next(self.instances)
        self.wallet = "watchonly" + str(instance)
        self.endpoint_identity = ("127.0.0.1", 10000 + instance)
        self.identity = {"version": 1, "node_id": f"{instance:064x}",
                         "process_instance_id": f"{instance + 1000:064x}", "network": "main"}
        self.private_keys_enabled = False
        self.package = {"format": "BTXPSBT", "version": 1, "profile": "BTX_EXCHANGE_PROFILE_V1", "chain": "BTX",
                        "network": "main", "sighash": "DEFAULT", "unsigned_tx": "0102", "change": [], "signatures": [],
                        "inputs": [{"txid": "1" * 64, "vout": 0, "amount_atoms": 200, "scriptPubKey": INPUT_SCRIPT,
                                    "pubkey": f.keys["treasury"].hex(), "algo": "ml_dsa_44", "digest": bytes(range(32)).hex(),
                                    "p2mr": {"leaf_script": "01", "control_block": "02", "leaf_version": 194}}]}

    def custody_identity(self):
        return copy.deepcopy(self.identity)

    def call(self, method, *params):
        self.calls.append(method)
        if method == "getblockhash":
            return self.genesis
        if method == "getwalletinfo":
            return {"walletname": self.wallet, "private_keys_enabled": self.private_keys_enabled}
        if method == "getsigningdigests":
            return {"package": copy.deepcopy(params[0])}
        if method == "decoderawtransaction":
            return {"vin": [{"txid": "1" * 64, "vout": 0}],
                    "vout": [{"n": 0, "value": Decimal("0.00000100"), "scriptPubKey": {"hex": OUTPUT_SCRIPT, "address": "destination1"}},
                             {"n": 1, "value": Decimal("0.00000095"), "scriptPubKey": {"hex": CHANGE_SCRIPT, "address": "owned-change"}}]}
        if method == "gettxout":
            return {"value": self.prevout_amount, "scriptPubKey": {"hex": INPUT_SCRIPT}}
        if method == "finalizeexternalsign":
            return {"complete": True, "broadcast": False, "hex": "feed", "txid": "c" * 64}
        if method == "testmempoolaccept":
            return [{"allowed": self.mempool_allowed, "txid": "c" * 64}]
        if method == "getexchangereadiness":
            return {"cryptocore_bcp1_slh_fips205": self.capability}
        raise AssertionError("unexpected node method " + method)


class CustodyTests(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()
        self.addCleanup(self.f.close)
        self.node = TestNode(self.f)
        self.f.backend.keys["test-treasury-ref"] = self.f.keys["treasury"]
        self.service = CustodyService(self.f.policy, self.node,
                                     [SigningKey("treasury", "test-treasury-ref", "ML-DSA-44", self.f.keys["treasury"])],
                                     network="main", genesis_hash=GENESIS, change_scripts=frozenset({CHANGE_SCRIPT}), require_approved=False)

    def prepare(self):
        return self.service.prepare({"operation_id": "operation1", "idempotency_key": "request1", "authorization_id": "grant1",
                                     "action": "SIGN_NATIVE", "terms_id": "terms1", "package": self.node.package}, actor_id="agent1")

    def test_actual_bcp1_digest_byte_order(self):
        display = bytes(range(32)).hex()
        self.assertEqual(digest_message_bytes(display), bytes(reversed(range(32))))

    def test_money_read_without_floats(self):
        self.assertEqual(rpc_atoms(Decimal("1.23456789")), 123456789)
        for bad in [1.234, Decimal("0.000000001"), Decimal("NaN"), "1.0"]:
            with self.subTest(bad=bad), self.assertRaises((CustodyError, ValueError)):
                rpc_atoms(bad)

    def test_independent_raw_outputs_and_prevouts_determine_summary(self):
        result = self.prepare()
        self.assertEqual(result["review"]["principal_atoms"], "100")
        self.assertEqual(result["review"]["fee_atoms"], "5")
        self.assertEqual(result["review"]["destinations"], ["destination1"])

    def test_wrong_network_refused(self):
        self.node.genesis = "f" * 64
        with self.assertRaisesRegex(CustodyError, "GENESIS"):
            self.prepare()

    def test_forged_prevout_amount_refused(self):
        self.node.prevout_amount = Decimal("0.00000201")
        with self.assertRaisesRegex(CustodyError, "PREVOUT_VALUE"):
            self.prepare()

    def test_unauthorized_treasury_key_refused(self):
        self.node.package["inputs"][0]["pubkey"] = "ff" * 20
        with self.assertRaisesRegex(CustodyError, "UNENROLLED"):
            self.prepare()

    def test_approved_mode_cannot_use_test_backend(self):
        self.service.require_approved = True
        self.service.independent_node = TestNode(self.f)
        with self.assertRaisesRegex(CustodyError, "APPROVED_SIGNER_UNAVAILABLE"):
            self.prepare()

    def test_approved_mode_requires_independent_verifier(self):
        self.service.require_approved = True
        with self.assertRaisesRegex(CustodyError, "INDEPENDENT_VERIFIER_REQUIRED"):
            self.prepare()

    def test_independent_verifier_rejects_disagreeing_prevouts(self):
        independent = TestNode(self.f)
        independent.prevout_amount = Decimal("0.00000201")
        self.service.independent_node = independent
        with self.assertRaisesRegex(CustodyError, "INDEPENDENT_PREVOUT_MISMATCH"):
            self.prepare()

    def test_two_independent_verifiers_agree_before_signing(self):
        independent = TestNode(self.f)
        self.service.independent_node = independent
        self.prepare()
        self.f.approve_all()
        result = self.service.sign("operation1", actor_id="agent1")
        self.assertEqual(result["state"], "SIGNED")
        self.assertIn("finalizeexternalsign", independent.calls)
        self.assertIn("testmempoolaccept", independent.calls)

    def test_independence_compares_actual_endpoint_node_and_process(self):
        for field in ("endpoint", "node_id", "process_instance_id"):
            with self.subTest(field=field):
                other = TestNode(self.f)
                if field == "endpoint":
                    other.endpoint_identity = self.node.endpoint_identity
                else:
                    other.identity[field] = self.node.identity[field]
                self.service.independent_node = other
                with self.assertRaisesRegex(CustodyError, "MUST_BE_DISTINCT"):
                    self.prepare()

    def test_builder_and_verifier_must_be_private_keys_disabled(self):
        for builder in (True, False):
            with self.subTest(builder=builder):
                self.node.private_keys_enabled = builder
                self.service.independent_node = TestNode(self.f)
                self.service.independent_node.private_keys_enabled = not builder
                with self.assertRaisesRegex(CustodyError, "DISABLE_PRIVATE_KEYS"):
                    self.prepare()

    def test_watchonly_property_rechecked_before_signing(self):
        self.prepare()
        self.f.approve_all()
        self.node.private_keys_enabled = True
        with self.assertRaisesRegex(CustodyError, "DISABLE_PRIVATE_KEYS"):
            self.service.sign("operation1", actor_id="agent1")
        self.assertEqual(self.f.backend.sign_count, 0)

    def test_sign_round_trip_replay_and_no_broadcast(self):
        self.prepare()
        self.f.approve_all()
        result = self.service.sign("operation1", actor_id="agent1")
        self.assertEqual(result["state"], "SIGNED")
        self.assertFalse(result["result"]["broadcast"])
        self.assertEqual(self.f.backend.sign_count, 1)
        self.assertEqual(self.service.sign("operation1", actor_id="agent1"), result)
        self.assertEqual(self.f.backend.sign_count, 1)
        self.assertNotIn("sendrawtransaction", self.node.calls)

    def test_signer_failure_preserves_unknown_reservation(self):
        self.prepare()
        self.f.approve_all()
        self.f.backend.fail_sign = True
        with self.assertRaises(RuntimeError):
            self.service.sign("operation1", actor_id="agent1")
        self.assertEqual(self.f.policy.status("operation1", actor_id="agent1")["state"], "UNKNOWN")

    def test_mempool_failure_never_returns_signed_ready_transaction(self):
        self.prepare()
        self.f.approve_all()
        self.node.mempool_allowed = False
        with self.assertRaisesRegex(CustodyError, "MEMPOOL_REJECTED"):
            self.service.sign("operation1", actor_id="agent1")
        self.assertEqual(self.f.policy.status("operation1", actor_id="agent1")["state"], "UNKNOWN")

    def test_historical_slh_cannot_be_substituted_implicitly(self):
        key = SigningKey("treasury", "test-treasury-ref", "SLH-DSA-SHAKE-128s", self.f.keys["treasury"])
        self.service.keys = {key.public_key.hex(): key}
        self.node.package["inputs"][0]["algo"] = "slh_dsa_128s"
        with self.assertRaisesRegex(CustodyError, "SLH_FIPS205"):
            self.prepare()
        self.service.allow_slh = True
        with self.assertRaisesRegex(CustodyError, "SLH_FIPS205"):
            self.prepare()
        self.node.capability = True
        self.assertEqual(self.prepare()["state"], "RESERVED")
