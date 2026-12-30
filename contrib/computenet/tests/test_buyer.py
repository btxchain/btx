# Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
"""Buyer orchestration against a fake RPC transport.

No btxd process is started. A live daemon run was not done.
"""

import copy
import dataclasses
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk"))
from buyer import (
    PINNED_ISOLATION,
    PUBLIC_PROFILE,
    ZERO_ID,
    Buyer,
    BuyerError,
    Journal,
    MandateRequired,
    NotObserved,
    OutcomeUnknown,
    PurchaseTerms,
    TermsRejected,
    cpu_input_digest,
)
from computenet import ComputeNetClient, Method, PageRequest, TransportError


def hid(value: int) -> str:
    return f"{value:02x}" * 32


GENESIS = hid(0x10)
PROVIDER = hid(0x11)
REQUESTER = hid(0x12)
OWNER = hid(0x13)
OFFER = hid(0x14)
ARTIFACT = hid(0x15)
POLICY = hid(0x16)
QUOTE_ID = hid(0x21)
MANDATE_ID = hid(0x22)
READY_ID = hid(0x23)
RESULT_ID = hid(0x24)
USAGE_ID = hid(0x25)
METER = hid(0x26)
EVIDENCE = hid(0x27)
ACK_ID = hid(0x28)
OFFER_HEX = hid(0x31)
QUOTE_HEX = hid(0x32)
MANDATE_HEX = hid(0x33)
READY_HEX = hid(0x34)
RESULT_HEX = hid(0x35)
USAGE_HEX = hid(0x36)
ACK_HEX = hid(0x37)
BAD_HEX = hid(0x38)
NOW = 1_700_000_000_000
EXPIRES = NOW + 3_600_000
DEADLINE = NOW + 3_600_000
LEASE = f"{1:064x}"
ATTEMPT = f"{2:064x}"
JOB = f"{3:064x}"
OUTPUT = bytes.fromhex("11" * 32)
OUTPUT_DIGEST = hashlib.sha256(OUTPUT).hexdigest()
NATIVE_METHODS = {
    "getcomputenetstatus", "getcomputenetcapabilities", "listcomputenetoffers", "getcomputenetoffer",
    "quotecomputenetlease", "setcomputenetpolicy", "getcomputenetpolicy", "reservecomputenetlease",
    "getcomputenetlease", "startcomputenetjob", "cancelcomputenetjob", "getcomputenetjob",
    "listcomputenetreceipts", "verifycomputenetreceipt", "getcomputenetsettlementstatus",
    "importcomputenetrecord", "publishcomputenetoffer", "sendcomputenetrecord", "listcomputenetmessages",
    "pausecomputenetlease", "resumecomputenetlease", "checkpointcomputenetledger", "paycomputenetobligation",
}


class Ids:
    def __init__(self):
        self.n = 0

    def __call__(self) -> str:
        self.n += 1
        return f"{self.n:064x}"


class FakeSigner:
    def __init__(self):
        self.calls = []

    def sign(self, request):
        if request["kind"] in {"mandate", "revoke", "offer", "quote", "usage", "result", "ready"}:
            raise AssertionError(request["kind"])
        self.calls.append(json.loads(json.dumps(request)))
        record_id = hashlib.sha256(json.dumps(request, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        return {
            "record_id": record_id, "envelope_hex": record_id, "kind": request["kind"], "signer_role": "requester",
            "genesis": request["genesis"], "sender": REQUESTER, "recipient": request["recipient"],
            "sequence": request["sequence"], "created_ms": request["created_ms"], "expires_ms": request["expires_ms"],
            "fields": dict(request["fields"]),
        }


def envelope(kind, role, sender, recipient, record_id, envelope_hex, fields):
    return {
        "kind": kind, "signer_role": role, "sender": sender, "recipient": recipient, "genesis": GENESIS,
        "record_id": record_id, "envelope_hex": envelope_hex, "created_ms": NOW, "expires_ms": EXPIRES,
        "fields": fields,
    }


class Node:
    """In-process stand-in for the native RPC transport."""

    def __init__(self, journal: Path, route: str = "local"):
        self.journal = journal
        self.route = route
        self.peer = 7
        self.calls = []
        self.bodies = []
        self.fail_once = set()
        self.complete = False
        self.worker = ARTIFACT
        self.offers = []
        self.receipts = []
        self.inbox = []
        self.quote_fields = {}
        self.offer_fields = {}
        self.attempt_at_quote = None
        self.job_submitted = False
        self.active_ms = 0
        self.reply = True
        self.usage_gap = False
        self.usage_charge = "1000"
        input_digest = cpu_input_digest(42, 64, 600)
        self.input_digest = input_digest
        self.offer_view = envelope("offer", "provider", PROVIDER, ZERO_ID, OFFER, OFFER_HEX, {
            "asset": "BTX", "capacity_slots": "1", "egress_policy": "DENY", "isolation_profile": PINNED_ISOLATION,
            "max_active_ms": "3600000", "policy_digest": POLICY, "price_atoms_per_hour": "3600000",
            "profile_id": PUBLIC_PROFILE, "region": "LOCAL", "runtime_profile": PUBLIC_PROFILE,
        })
        self.quote_view = envelope("quote", "provider", PROVIDER, REQUESTER, QUOTE_ID, QUOTE_HEX, {
            "artifact_digest": ARTIFACT, "asset": "BTX", "fee_cap_atoms": "0", "input_digest": input_digest,
            "max_active_ms": "1000", "max_atoms": "1000", "offer_id": OFFER, "policy_digest": POLICY,
            "price_atoms_per_hour": "3600000", "profile_id": PUBLIC_PROFILE, "ready_deadline_ms": str(DEADLINE),
            "request_id": ZERO_ID, "requester_identity": REQUESTER, "runtime_profile": PUBLIC_PROFILE, "slots": "1",
        })
        self.mandate_view = envelope("mandate", "owner", OWNER, PROVIDER, MANDATE_ID, MANDATE_HEX, {
            "asset": "BTX", "max_active_ms": "1000", "max_atoms": "1000", "provider_identity": PROVIDER,
            "quote_id": QUOTE_ID, "requester_identity": REQUESTER, "revocation_epoch": "0", "slots": "1",
        })
        self.ready_view = envelope("ready", "provider", PROVIDER, REQUESTER, READY_ID, READY_HEX, {
            "artifact_digest": ARTIFACT, "attempt_id": ATTEMPT, "job_id": JOB, "lease_id": LEASE,
            "meter_epoch": METER, "policy_digest": POLICY, "profile_id": PUBLIC_PROFILE, "quote_id": QUOTE_ID,
            "sandbox_profile": PINNED_ISOLATION,
        })
        self.ack_view = envelope("lease_ack", "provider", PROVIDER, REQUESTER, ACK_ID, ACK_HEX, {
            "attempt_id": ATTEMPT, "lease_id": LEASE, "max_active_ms": "1000", "profile_id": PUBLIC_PROFILE,
            "quote_id": QUOTE_ID,
        })
        self.result_view = envelope("result", "provider", PROVIDER, REQUESTER, RESULT_ID, RESULT_HEX, {
            "attempt_id": ATTEMPT, "evidence_digest": EVIDENCE, "job_id": JOB, "lease_id": LEASE,
            "output_digest": OUTPUT_DIGEST, "output_hex": OUTPUT.hex(), "output_size_bytes": "32",
            "result_class": "BATCH_CPU",
        })
        self.usage_view = envelope("usage", "provider", PROVIDER, REQUESTER, USAGE_ID, USAGE_HEX, {
            "attempt_id": ATTEMPT, "cumulative_active_ms": "1000", "cumulative_charge_atoms": "1000",
            "evidence_digest": EVIDENCE, "job_id": JOB, "lease_id": LEASE, "meter_epoch": METER,
            "prev_receipt_id": ZERO_ID, "profile_id": PUBLIC_PROFILE, "quote_id": QUOTE_ID,
            "receipt_sequence": "1", "window_end_ns": "1000", "window_start_ns": "0",
        })
        self.known = {
            OFFER_HEX: self.offer_view, QUOTE_HEX: self.quote_view, MANDATE_HEX: self.mandate_view,
            READY_HEX: self.ready_view, RESULT_HEX: self.result_view, USAGE_HEX: self.usage_view, ACK_HEX: self.ack_view,
        }
        self.offers = [self.offer_view]
        self.status_view = {
            "automatic_spend_atoms": "0", "wallet_authority_present": False, "settlement_qualified": False,
            "network_genesis": GENESIS, "provider_identity": PROVIDER if route == "local" else REQUESTER,
            "owner_identity": OWNER, "owner_epoch": 0, "next_local_sequence": "1",
        }

    def request(self, method, body):
        method = Method(method)
        self.calls.append(method)
        self.bodies.append((method, json.loads(json.dumps(dict(body)))))
        if method == Method.QUOTE and self.journal.exists():
            self.attempt_at_quote = json.loads(self.journal.read_text()).get("quote_attempt")
        if method in self.fail_once:
            self.fail_once.remove(method)
            raise TransportError("lost response")
        handler = {
            Method.STATUS: self.status, Method.CAPABILITIES: self.capabilities, Method.LIST_OFFERS: self.list_offers,
            Method.GET_OFFER: self.get_offer, Method.QUOTE: self.quote, Method.RESERVE: self.reserve,
            Method.GET_LEASE: self.get_lease, Method.START_JOB: self.start_job, Method.CANCEL_JOB: self.cancel_job,
            Method.LIST_RECEIPTS: self.list_receipts, Method.VERIFY_RECEIPT: self.verify,
            Method.SETTLEMENT: self.settlement, Method.IMPORT_RECORD: self.import_record,
            Method.SEND_RECORD: self.send_record, Method.LIST_MESSAGES: self.list_messages,
        }.get(method)
        if handler is None:
            raise AssertionError(method.value)
        result = handler(body)
        result.setdefault("protocol_version", 1)
        return result

    def saved(self):
        return json.loads(self.journal.read_text())

    def status(self, _request):
        return dict(self.status_view)

    def capabilities(self, _request):
        return {"worker_sha256": self.worker, "profiles": [PUBLIC_PROFILE]}

    def list_offers(self, _request):
        return {"records": [copy.deepcopy(record) for record in self.offers], "next_cursor": "", "complete": self.complete}

    def get_offer(self, request):
        if request["offer_id"] != OFFER:
            raise AssertionError("offer lookup switched records")
        return copy.deepcopy(self.offer_view)

    def quote(self, _request):
        view = copy.deepcopy(self.quote_view)
        view["fields"].update(self.quote_fields)
        return view

    def verify(self, request):
        hex_value = request["envelope_hex"]
        if hex_value not in self.known:
            return {"signature_valid": False, "payment_confirmed": False, "currently_expired": False,
                    "envelope_hex": hex_value, "record_id": OFFER, "kind": "offer", "signer_role": "provider",
                    "fields": {}}
        view = copy.deepcopy(self.known[hex_value])
        if hex_value == OFFER_HEX and self.offer_fields:
            view["fields"].update(self.offer_fields)
        if hex_value == QUOTE_HEX and self.quote_fields:
            view["fields"].update(self.quote_fields)
        if self.route == "remote" and view["kind"] == "quote" and self.journal.exists():
            request_id = self.saved().get("records", {}).get("quote_request", {}).get("record_id")
            if request_id:
                view["fields"]["request_id"] = request_id
        view["signature_valid"] = True
        view["payment_confirmed"] = False
        view.setdefault("currently_expired", False)
        if view["kind"] == "result":
            view["output_digest_valid"] = True
        return view

    def reserve(self, request):
        journal = self.saved()
        if request["reservation_hex"] != journal["records"]["reservation"]["envelope_hex"]:
            raise AssertionError("reservation was submitted before its bytes were journaled")
        if request["mandate_hex"] != journal["records"]["mandate"]["envelope_hex"]:
            raise AssertionError("mandate was submitted before its bytes were journaled")
        result = self.lease("ACKNOWLEDGED")
        result["duplicate"] = False
        return result

    def get_lease(self, _request):
        return self.lease("READY" if self.job_submitted else "ACKNOWLEDGED", self.active_ms)

    def lease(self, state, active=0):
        identifiers = self.saved()["operation_ids"]
        return {
            "lease_id": identifiers["lease_id"], "quote_id": QUOTE_ID, "mandate_id": MANDATE_ID,
            "job_id": ZERO_ID if state in ("HELD", "ACKNOWLEDGED") else identifiers["job_id"],
            "attempt_id": identifiers["attempt_id"], "state": state, "provider_identity": PROVIDER,
            "requester_identity": REQUESTER, "active_ms": active, "charged_atoms": "0",
        }

    def start_job(self, request):
        journal = self.saved()
        hex_value = request["envelope_hex"]
        if journal["records"].get("start", {}).get("envelope_hex") == hex_value:
            name = "start"
            if self.reply:
                self.receipts.extend((self.usage_view, self.result_view))
        elif journal["records"].get("job", {}).get("envelope_hex") == hex_value:
            name = "job"
            self.job_submitted = True
            if self.reply:
                self.receipts.append(self.ready_view)
        else:
            raise AssertionError("job submission bytes are not the journaled original")
        return {"record_id": journal["records"][name]["record_id"], "duplicate": False}

    def cancel_job(self, request):
        record = self.saved()["records"]["cancel"]
        if request["envelope_hex"] != record["envelope_hex"]:
            raise AssertionError("cancel bytes differ from the journal")
        return {"record_id": record["record_id"], "duplicate": False}

    def list_receipts(self, _request):
        records = list(self.receipts)
        if self.usage_gap:
            gap = copy.deepcopy(self.usage_view)
            gap["record_id"] = hid(0x41)
            gap["envelope_hex"] = hid(0x42)
            gap["fields"] = dict(gap["fields"])
            gap["fields"]["receipt_sequence"] = "3"
            gap["fields"]["prev_receipt_id"] = USAGE_ID
            self.known[gap["envelope_hex"]] = gap
            records.append(gap)
        return {"records": records, "next_cursor": "", "complete": False}

    def settlement(self, _request):
        return {"status": "PAYMENT_UNQUALIFIED", "payment_confirmed": False, "withdrawable": False,
                "automatic_spend_atoms": "0", "obligations": [{"amount_atoms": "1000", "status": "ACCRUED_UNSETTLED"}]}

    def import_record(self, request):
        record = self.saved()["records"]["acceptance"]
        if request["envelope_hex"] != record["envelope_hex"]:
            raise AssertionError("acceptance bytes differ from the journal")
        return {"record_id": record["record_id"], "duplicate": False}

    def send_record(self, request):
        journal = self.saved()
        found = None
        for record in journal["records"].values():
            if isinstance(record, dict) and record.get("envelope_hex") == request["envelope_hex"]:
                found = record
                break
        if found is None:
            raise AssertionError("remote send happened before the signed bytes were journaled")
        if request["peer_id"] != self.peer:
            # The native node stores the record but has no such connection.
            return {"record_id": found["record_id"], "duplicate": False, "queued": False, "delivery_confirmed": False}
        kind = found.get("signing_request", {}).get("kind")
        if self.reply and kind == "quote_request":
            self.inbox.append(self.quote_view)
        if self.reply and kind == "reservation":
            self.inbox.append(self.ack_view)
        if self.reply and kind == "job":
            self.inbox.append(self.ready_view)
        if self.reply and kind == "start":
            self.inbox.append(self.usage_view)
            self.inbox.append(self.result_view)
        return {"record_id": found["record_id"], "duplicate": False, "queued": True, "delivery_confirmed": False}

    def list_messages(self, request):
        if request["direction"] != "inbox":
            raise AssertionError(request["direction"])
        return {"records": [copy.deepcopy(record) for record in self.inbox], "next_cursor": "", "complete": False,
                "evidence_only": True, "payment_confirmed": False}


class World:
    def __init__(self, route="local"):
        self.directory = tempfile.TemporaryDirectory()
        self.journal_path = Path(self.directory.name) / "purchase.json"
        self.node = Node(self.journal_path, route)
        self.signer = FakeSigner()
        self.buyer = Buyer(ComputeNetClient(self.node), Journal(self.journal_path), self.signer, now_ms=lambda: NOW, ids=Ids())
        self.terms = PurchaseTerms(
            route, GENESIS, PROVIDER, REQUESTER, OFFER, ARTIFACT, self.node.input_digest,
            42, 64, 600, 1000, 1000, None if route == "local" else 7, True,
        )

    def close(self):
        self.directory.cleanup()


class BuyerFlowTests(unittest.TestCase):
    def setUp(self):
        self.world = World()
        self.addCleanup(self.world.close)

    def test_method_list_stays_the_native_registry(self):
        self.assertEqual({item.value for item in Method}, NATIVE_METHODS)
        sdk = Path(__file__).resolve().parents[1] / "sdk"
        self.assertNotIn("sendtoaddress", (sdk / "computenet.py").read_text())
        self.assertNotIn("sendtoaddress", (sdk / "buyer.py").read_text())
        self.assertNotIn("seicurity", (sdk / "buyer.py").read_text())
        self.assertFalse(hasattr(Buyer, "renew"))

    def test_cpu_input_digest_matches_the_published_layout(self):
        domain = b"BTX/ComputeNet/CPUInput/v1"
        engine = b"btx-cpu-matmul-v1"
        self.assertEqual((len(domain), len(engine)), (26, 17))
        raw = b"".join((
            len(domain).to_bytes(4, "big"), domain,
            len(engine).to_bytes(4, "big"), engine,
            (42).to_bytes(8, "big"), (64).to_bytes(4, "big"), (600).to_bytes(8, "big"),
        ))
        self.assertEqual(cpu_input_digest(42, 64, 600), hashlib.sha256(raw).hexdigest())
        for value in (True, 15, 65, 0):
            with self.subTest(value=value), self.assertRaises(ValueError):
                cpu_input_digest(1, value if value != 0 else 16, value if value == 0 else 1)

    def test_remote_purchase_reads_past_the_records_of_earlier_purchases(self):
        world = World("remote")
        self.addCleanup(world.close)
        earlier = []
        for number in range(1200):
            view = copy.deepcopy(world.node.usage_view)
            view["record_id"] = f"{number + 1:064x}"
            view["envelope_hex"] = f"{number + 1:064x}"
            view["fields"]["lease_id"] = hid(0x51)
            earlier.append(view)
        listed = world.node.list_messages
        world.node.verified = 0
        verify = world.node.verify

        def paged(request):
            records = earlier + listed(request)["records"]
            start = int(request.get("cursor") or "0", 16)
            page = records[start:start + request["limit"]]
            following = start + len(page)
            return {"records": page, "next_cursor": f"{following:064x}" if following < len(records) else "",
                    "complete": False, "evidence_only": True, "payment_confirmed": False}

        def counted(request):
            world.node.verified += 1
            return verify(request)

        world.node.list_messages, world.node.verify = paged, counted
        world.buyer.request_quote(world.terms)
        world.buyer.reserve(MANDATE_HEX)
        world.buyer.submit_job()
        world.buyer.observe_ready()
        world.buyer.sign_start()
        world.buyer.read_result()
        world.buyer.accept(OUTPUT)
        self.assertLess(world.node.verified, 100)

    def test_discover_does_not_spend_or_create_a_journal(self):
        page = self.world.buyer.discover(PageRequest(16))
        self.assertFalse(page["complete"])
        self.assertEqual(page["automatic_spend_atoms"], "0")
        self.assertFalse(page["payment_confirmed"])
        self.assertEqual(page["rejected"], 0)
        self.assertEqual(page["records"][0]["record_id"], OFFER)
        self.assertEqual(self.world.node.calls, [Method.STATUS, Method.LIST_OFFERS, Method.VERIFY_RECEIPT])
        self.assertFalse(self.world.journal_path.exists())
        self.assertEqual(self.world.signer.calls, [])

    def test_discover_rejects_spend_authority_and_a_complete_page(self):
        self.world.node.status_view["automatic_spend_atoms"] = "1"
        with self.assertRaises(Exception):
            self.world.buyer.discover()
        self.assertEqual(self.world.node.calls, [Method.STATUS])
        self.world.node.status_view["automatic_spend_atoms"] = "0"
        self.world.node.calls.clear()
        self.world.node.complete = True
        with self.assertRaises(Exception):
            self.world.buyer.discover()
        self.assertNotIn(Method.QUOTE, self.world.node.calls)

    def test_local_purchase_accepts_one_exact_receipt(self):
        quoted = self.world.buyer.request_quote(self.world.terms)
        self.assertEqual(quoted["request_id"], ZERO_ID)
        self.assertFalse(quoted["payment_confirmed"])
        template = self.world.buyer.mandate_template()
        self.assertFalse(template["buyer_signs_mandate"])
        self.assertEqual(template["fields"]["quote_id"], QUOTE_ID)
        self.assertNotIn("revocation_epoch", template["fields"])
        reserved = self.world.buyer.reserve(MANDATE_HEX)
        self.assertEqual(reserved["lease_id"], LEASE)
        self.assertFalse(reserved["payment_confirmed"])
        submitted = self.world.buyer.submit_job()
        self.assertFalse(submitted["ready_observed"])
        with self.assertRaises(NotObserved):
            self.world.buyer.sign_start()
        ready = self.world.buyer.observe_ready()
        self.assertEqual(ready["state"], "READY")
        self.assertEqual(ready["active_ms"], 0)
        self.world.buyer.sign_start()
        reading = self.world.buyer.read_result()
        self.assertEqual(reading["output_hex"], OUTPUT.hex())
        self.assertFalse(reading["accepted"])
        self.assertEqual(reading["evaluation"], "native_digest_correspondence")
        accepted = self.world.buyer.accept(OUTPUT)
        self.assertFalse(accepted["payment_confirmed"])
        self.assertTrue(accepted["obligation_observed"])
        self.assertEqual(accepted["accepted_charge_atoms"], "1000")
        self.assertEqual(accepted["receipt_id"], USAGE_ID)
        self.world.buyer.accept(OUTPUT)
        self.assertEqual(sum(1 for request in self.world.signer.calls if request["kind"] == "acceptance"), 1)
        kinds = [request["kind"] for request in self.world.signer.calls]
        self.assertNotIn("mandate", kinds)
        job = next(request for request in self.world.signer.calls if request["kind"] == "job")
        self.assertEqual(job["fields"]["runtime_profile"], PUBLIC_PROFILE)
        self.assertEqual(job["fields"]["data_class"], "PUBLIC")
        self.assertEqual(job["fields"]["max_output_bytes"], "32")
        self.assertNotIn(Method.SEND_RECORD, self.world.node.calls)
        self.assertNotIn(Method.SET_POLICY, self.world.node.calls)

    def test_original_reservation_is_retried_after_a_lost_response(self):
        self.world.buyer.request_quote(self.world.terms)
        self.world.node.fail_once.add(Method.RESERVE)
        with self.assertRaises(TransportError):
            self.world.buyer.reserve(MANDATE_HEX)
        journal = json.loads(self.world.journal_path.read_text())
        original = journal["records"]["reservation"]["envelope_hex"]
        self.assertEqual(journal["operation_ids"]["idempotency_key"], journal["operation_ids"]["lease_id"])
        self.assertTrue(original)
        self.world.buyer.reserve(MANDATE_HEX)
        bodies = [body for method, body in self.world.node.bodies if method == Method.RESERVE]
        self.assertEqual(bodies[0], bodies[1])
        self.assertEqual(bodies[0]["reservation_hex"], original)
        self.assertEqual(sum(1 for request in self.world.signer.calls if request["kind"] == "reservation"), 1)

    def test_lost_local_quote_is_not_requested_again(self):
        self.world.node.fail_once.add(Method.QUOTE)
        with self.assertRaises(TransportError):
            self.world.buyer.request_quote(self.world.terms)
        self.assertEqual(self.world.node.attempt_at_quote, "unknown")
        with self.assertRaises(OutcomeUnknown):
            self.world.buyer.request_quote(self.world.terms)
        self.assertEqual(self.world.node.calls.count(Method.QUOTE), 1)

    def test_offer_checks_stop_before_a_quote(self):
        cases = {
            "profile": {"profile_id": "gpu-v1"},
            "runtime": {"runtime_profile": "other"},
            "isolation": {"isolation_profile": "open"},
            "duration": {"max_active_ms": "999"},
            "egress": {"egress_policy": "ALLOW"},
        }
        for name, fields in cases.items():
            with self.subTest(name=name):
                world = World()
                self.addCleanup(world.close)
                world.node.offer_fields = fields
                with self.assertRaises(TermsRejected):
                    world.buyer.request_quote(world.terms)
                self.assertNotIn(Method.QUOTE, world.node.calls)
                self.assertEqual(world.signer.calls, [])

    def test_quote_bindings_are_refused(self):
        cases = {
            "network": ("status", "network_genesis", hid(0x99)),
            "provider": ("status", "provider_identity", hid(0x98)),
            "artifact": ("quote", "artifact_digest", hid(0x97)),
            "input": ("quote", "input_digest", hid(0x96)),
            "requester": ("quote", "requester_identity", hid(0x95)),
            "request": ("quote", "request_id", hid(0x94)),
            "cap": ("quote", "max_atoms", "1001"),
            "short": ("quote", "max_atoms", "999"),
            "fee": ("quote", "fee_cap_atoms", "1"),
            "profile": ("quote", "profile_id", "other"),
            "expiry": ("offer-expiry", "expires_ms", NOW),
        }
        for name, (kind, key, value) in cases.items():
            with self.subTest(name=name):
                world = World()
                self.addCleanup(world.close)
                if kind == "status":
                    world.node.status_view[key] = value
                elif kind == "quote":
                    world.node.quote_fields[key] = value
                else:
                    world.node.offer_view["expires_ms"] = value
                    world.node.known[OFFER_HEX]["expires_ms"] = value
                with self.assertRaises((TermsRejected, OutcomeUnknown)):
                    world.buyer.request_quote(world.terms)
                if kind == "quote":
                    self.assertEqual(world.node.calls.count(Method.QUOTE), 1)
                    with self.assertRaises(TermsRejected):
                        world.buyer.request_quote(world.terms)
                    self.assertEqual(world.node.calls.count(Method.QUOTE), 1)

    def test_mandate_is_required_and_not_signed_by_the_buyer(self):
        self.world.buyer.request_quote(self.world.terms)
        with self.assertRaises(MandateRequired):
            self.world.buyer.reserve("zz")
        self.assertEqual(self.world.signer.calls, [])
        self.world.node.mandate_view["signer_role"] = "requester"
        self.world.node.known[MANDATE_HEX] = self.world.node.mandate_view
        with self.assertRaises(MandateRequired):
            self.world.buyer.reserve(MANDATE_HEX)
        self.assertNotIn(Method.RESERVE, self.world.node.calls)
        self.world.node.mandate_view["signer_role"] = "owner"
        self.world.node.mandate_view["fields"]["revocation_epoch"] = "9"
        with self.assertRaises(TermsRejected):
            self.world.buyer.reserve(MANDATE_HEX)
        self.assertNotIn(Method.RESERVE, self.world.node.calls)

    def test_terms_cannot_switch_provider_or_grow(self):
        self.world.buyer.request_quote(self.world.terms)
        switched = PurchaseTerms(
            "local", GENESIS, hid(0x44), REQUESTER, OFFER, ARTIFACT, self.world.node.input_digest,
            42, 64, 600, 1000, 1000, None, True,
        )
        longer = PurchaseTerms(
            "local", GENESIS, PROVIDER, REQUESTER, OFFER, ARTIFACT, self.world.node.input_digest,
            42, 64, 600, 1001, 1000, None, True,
        )
        with self.assertRaises(TermsRejected):
            self.world.buyer.request_quote(switched)
        with self.assertRaises(TermsRejected):
            self.world.buyer.request_quote(longer)
        self.assertEqual(self.world.node.calls.count(Method.QUOTE), 1)

    def test_ready_must_be_unbilled_before_start(self):
        self.world.buyer.request_quote(self.world.terms)
        self.world.buyer.reserve(MANDATE_HEX)
        self.world.buyer.submit_job()
        self.world.node.active_ms = 5
        with self.assertRaises(TermsRejected):
            self.world.buyer.observe_ready()
        self.assertFalse(any(request["kind"] == "start" for request in self.world.signer.calls))

    def test_accept_refuses_a_different_output_or_a_usage_gap(self):
        self._purchase_until_result()
        with self.assertRaises(TermsRejected):
            self.world.buyer.accept(b"\x22" * 32)
        self.assertNotIn(Method.IMPORT_RECORD, self.world.node.calls)
        self.world.node.usage_gap = True
        with self.assertRaises(TermsRejected):
            self.world.buyer.read_result()

    def test_sequence_passes_the_records_of_another_purchase(self):
        world = World("remote")
        self.addCleanup(world.close)
        world.buyer.request_quote(world.terms)
        world.node.status_view["next_local_sequence"] = "40"
        world.buyer.reserve(MANDATE_HEX)
        world.buyer.submit_job()
        world.node.status_view["next_local_sequence"] = "60"
        world.buyer.observe_ready()
        world.buyer.sign_start()
        self.assertEqual([call["sequence"] for call in world.signer.calls], [1, 40, 41, 60])

    def test_cancel_uses_the_original_operation(self):
        self.world.buyer.request_quote(self.world.terms)
        self.world.buyer.reserve(MANDATE_HEX)
        canceled = self.world.buyer.cancel("OWNER_CANCEL")
        self.assertFalse(canceled["payment_confirmed"])
        request = next(item for item in self.world.signer.calls if item["kind"] == "cancel")
        self.assertEqual(request["fields"]["lease_id"], LEASE)
        self.assertEqual(request["fields"]["attempt_id"], ATTEMPT)
        self.assertEqual(request["fields"]["reason"], "OWNER_CANCEL")
        with self.assertRaises(TermsRejected):
            self.world.buyer.cancel("OTHER")
        self.assertEqual(sum(1 for item in self.world.signer.calls if item["kind"] == "cancel"), 1)

    def test_cancel_and_acceptance_can_be_sent_again_after_the_quote_expires(self):
        quote_ttl = 300_000
        for kind, method in (("cancel", Method.CANCEL_JOB), ("acceptance", Method.IMPORT_RECORD)):
            with self.subTest(kind=kind):
                world = World()
                self.addCleanup(world.close)
                now = [NOW]
                world.buyer._clock = lambda now=now: now[0]
                world.node.quote_view["expires_ms"] = NOW + quote_ttl
                world.buyer.request_quote(world.terms)
                world.buyer.reserve(MANDATE_HEX)
                if kind == "cancel":
                    send = lambda: world.buyer.cancel("OWNER_CANCEL")
                else:
                    world.buyer.submit_job()
                    world.buyer.observe_ready()
                    world.buyer.sign_start()
                    world.buyer.read_result()
                    send = lambda: world.buyer.accept(OUTPUT)
                now[0] = NOW + quote_ttl - 2000
                world.node.fail_once.add(method)
                with self.assertRaises(TransportError):
                    send()
                now[0] += 30_000
                send()
                signed = [item for item in world.signer.calls if item["kind"] == kind]
                self.assertEqual(len(signed), 1)
                self.assertEqual(signed[0]["expires_ms"], signed[0]["created_ms"] + world.terms.validity_ms)
                reservation = next(item for item in world.signer.calls if item["kind"] == "reservation")
                self.assertEqual(reservation["expires_ms"], NOW + quote_ttl)

    def test_remote_mailbox_flow_does_not_claim_delivery_or_payment(self):
        world = World("remote")
        self.addCleanup(world.close)
        quoted = world.buyer.request_quote(world.terms)
        self.assertNotEqual(quoted["request_id"], ZERO_ID)
        self.assertFalse(quoted["payment_confirmed"])
        world.buyer.reserve(MANDATE_HEX)
        world.buyer.submit_job()
        world.buyer.observe_ready()
        world.buyer.sign_start()
        world.buyer.read_result()
        accepted = world.buyer.accept(OUTPUT)
        self.assertFalse(accepted["payment_confirmed"])
        self.assertFalse(accepted["obligation_observed"])
        self.assertFalse(accepted["delivery_confirmed"])
        self.assertNotIn(Method.QUOTE, world.node.calls)
        self.assertNotIn(Method.RESERVE, world.node.calls)
        self.assertNotIn(Method.START_JOB, world.node.calls)
        self.assertNotIn(Method.IMPORT_RECORD, world.node.calls)
        self.assertNotIn(Method.SETTLEMENT, world.node.calls)
        self.assertIn(Method.SEND_RECORD, world.node.calls)

    def test_remote_purchase_continues_with_the_peer_id_of_a_new_connection(self):
        world = World("remote")
        self.addCleanup(world.close)
        world.buyer.request_quote(world.terms)
        world.buyer.reserve(MANDATE_HEX)
        world.buyer.submit_job()
        world.buyer.observe_ready()
        world.node.peer = 8
        with self.assertRaisesRegex(BuyerError, "run reconnect"):
            world.buyer.sign_start()
        signed = world.node.saved()["records"]["start"]["envelope_hex"]
        for peer in (-1, True, None, 1 << 63):
            with self.subTest(peer=peer), self.assertRaises(ValueError):
                world.buyer.reconnect(peer)
        self.assertEqual(world.node.saved()["terms"]["peer_id"], 7)
        self.assertEqual(world.buyer.reconnect(8)["peer_id"], 8)
        world.buyer.sign_start()
        self.assertEqual(world.node.saved()["records"]["start"]["envelope_hex"], signed)
        self.assertEqual(sum(1 for item in world.signer.calls if item["kind"] == "start"), 1)
        world.buyer.read_result()
        world.buyer.accept(OUTPUT)

    def test_quote_accepts_a_new_peer_id_but_no_other_term(self):
        world = World("remote")
        self.addCleanup(world.close)
        world.buyer.request_quote(world.terms)
        world.buyer.request_quote(dataclasses.replace(world.terms, peer_id=8))
        self.assertEqual(world.node.saved()["terms"]["peer_id"], 8)
        with self.assertRaisesRegex(TermsRejected, "different purchase"):
            world.buyer.request_quote(dataclasses.replace(world.terms, peer_id=9, max_atoms=1001))
        self.assertEqual(world.node.saved()["terms"]["peer_id"], 8)

    def test_local_route_has_no_connection_to_replace(self):
        self.world.buyer.request_quote(self.world.terms)
        with self.assertRaises(TermsRejected):
            self.world.buyer.reconnect(8)

    def test_journal_refuses_a_symlink_and_a_public_file(self):
        directory = Path(self.world.directory.name)
        target = directory / "real.json"
        target.write_text("{}")
        target.chmod(0o600)
        link = directory / "linked.json"
        link.symlink_to(target)
        with self.assertRaises(Exception):
            Journal(link)
        public = directory / "public.json"
        public.write_text('{"version": 1, "records": {}}')
        public.chmod(0o644)
        with self.assertRaises(Exception):
            Journal(public)

    def test_cli_digest_does_not_use_a_daemon(self):
        module = _load_example()
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = module.main(["input-digest", "--seed", "42", "--dimension", "64", "--iterations", "600"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout.getvalue())["input_digest"], cpu_input_digest(42, 64, 600))
        with self.assertRaises(SystemExit) as caught:
            module.main(["--help"])
        self.assertEqual(caught.exception.code, 0)

    def test_usage_accepts_monotonic_timestamps_beyond_24_days_uptime(self):
        # 30 days uptime in nanoseconds exceeds MAX_ATOMS (2.1e15 ns ~= 24.3 days)
        self.world.node.usage_view["fields"]["window_start_ns"] = "2592000000000000"
        self.world.node.usage_view["fields"]["window_end_ns"] = "2592001000000000"
        summary = self._purchase_until_result()
        self.assertEqual(summary["cumulative_active_ms"], "1000")

    def test_usage_chain_rejects_rollback_overlap_and_foreign_intermediate_receipt(self):
        u1_id = hid(0x91)
        u1_hex = "91" * 16
        cases = [
            (
                "foreign_intermediate_signer",
                envelope("usage", "provider", hid(0x99), REQUESTER, u1_id, u1_hex, {
                    "attempt_id": ATTEMPT, "cumulative_active_ms": "500", "cumulative_charge_atoms": "500",
                    "evidence_digest": EVIDENCE, "job_id": JOB, "lease_id": LEASE, "meter_epoch": METER,
                    "prev_receipt_id": ZERO_ID, "profile_id": PUBLIC_PROFILE, "quote_id": QUOTE_ID,
                    "receipt_sequence": "1", "window_end_ns": "500", "window_start_ns": "0",
                }),
                {"receipt_sequence": "2", "prev_receipt_id": u1_id, "cumulative_active_ms": "1000",
                 "cumulative_charge_atoms": "1000", "window_start_ns": "500", "window_end_ns": "1000"},
            ),
            (
                "active_ms_rollback",
                envelope("usage", "provider", PROVIDER, REQUESTER, u1_id, u1_hex, {
                    "attempt_id": ATTEMPT, "cumulative_active_ms": "800", "cumulative_charge_atoms": "800",
                    "evidence_digest": EVIDENCE, "job_id": JOB, "lease_id": LEASE, "meter_epoch": METER,
                    "prev_receipt_id": ZERO_ID, "profile_id": PUBLIC_PROFILE, "quote_id": QUOTE_ID,
                    "receipt_sequence": "1", "window_end_ns": "500", "window_start_ns": "0",
                }),
                {"receipt_sequence": "2", "prev_receipt_id": u1_id, "cumulative_active_ms": "400",
                 "cumulative_charge_atoms": "400", "window_start_ns": "500", "window_end_ns": "1000"},
            ),
            (
                "overlapping_window",
                envelope("usage", "provider", PROVIDER, REQUESTER, u1_id, u1_hex, {
                    "attempt_id": ATTEMPT, "cumulative_active_ms": "500", "cumulative_charge_atoms": "500",
                    "evidence_digest": EVIDENCE, "job_id": JOB, "lease_id": LEASE, "meter_epoch": METER,
                    "prev_receipt_id": ZERO_ID, "profile_id": PUBLIC_PROFILE, "quote_id": QUOTE_ID,
                    "receipt_sequence": "1", "window_end_ns": "600", "window_start_ns": "0",
                }),
                {"receipt_sequence": "2", "prev_receipt_id": u1_id, "cumulative_active_ms": "1000",
                 "cumulative_charge_atoms": "1000", "window_start_ns": "500", "window_end_ns": "1000"},
            ),
        ]
        for label, u1_view, u2_updates in cases:
            with self.subTest(case=label):
                world = World("local")
                self.addCleanup(world.close)
                world.node.known[u1_hex] = u1_view
                world.node.usage_view["fields"].update(u2_updates)
                orig_list = world.node.list_receipts
                def list_with_u1(req, _orig=orig_list, _u1=u1_view):
                    res = _orig(req)
                    res["records"].insert(0, copy.deepcopy(_u1))
                    return res
                world.node.list_receipts = list_with_u1
                world.buyer.request_quote(world.terms)
                world.buyer.reserve(MANDATE_HEX)
                world.buyer.submit_job()
                world.buyer.observe_ready()
                world.buyer.sign_start()
                with self.assertRaises(TermsRejected):
                    world.buyer.read_result()

    def test_zero_atom_local_acceptance_succeeds_without_obligation(self):
        world = World("local")
        self.addCleanup(world.close)
        world.node.offer_view["fields"]["price_atoms_per_hour"] = "0"
        world.node.quote_view["fields"]["price_atoms_per_hour"] = "0"
        world.node.quote_view["fields"]["max_atoms"] = "0"
        world.node.mandate_view["fields"]["max_atoms"] = "0"
        world.node.usage_view["fields"]["cumulative_charge_atoms"] = "0"
        world.terms = PurchaseTerms(
            "local", GENESIS, PROVIDER, REQUESTER, OFFER, ARTIFACT, world.node.input_digest,
            42, 64, 600, 1000, 0, None, True,
        )
        orig_settlement = world.node.settlement
        def zero_settlement(req):
            res = orig_settlement(req)
            res["obligations"] = []
            return res
        world.node.settlement = zero_settlement
        world.buyer.request_quote(world.terms)
        world.buyer.reserve(MANDATE_HEX)
        world.buyer.submit_job()
        world.buyer.observe_ready()
        world.buyer.sign_start()
        world.buyer.read_result()
        accepted = world.buyer.accept(OUTPUT)
        self.assertEqual(accepted["accepted_charge_atoms"], "0")
        self.assertEqual(accepted["accepted_active_ms"], "1000")
        self.assertFalse(accepted["payment_confirmed"])

    def _purchase_until_result(self):
        self.world.buyer.request_quote(self.world.terms)
        self.world.buyer.reserve(MANDATE_HEX)
        self.world.buyer.submit_job()
        self.world.buyer.observe_ready()
        self.world.buyer.sign_start()
        return self.world.buyer.read_result()


def _load_example():
    path = Path(__file__).resolve().parents[1] / "examples" / "buyer.py"
    spec = importlib.util.spec_from_file_location("computenet_buyer_cli", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


if __name__ == "__main__":
    unittest.main()
