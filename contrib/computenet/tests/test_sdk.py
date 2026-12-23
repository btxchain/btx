# Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
"""Client boundary tests. The HTTP fixtures are not native execution evidence."""

import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
import urllib.error

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk"))
from computenet import (ComputeNetClient, LocalHTTPTransport, MAX_RESPONSE_BYTES,
                        Method, PageRequest, ProtocolError, ProviderPolicy, QuoteRequest, RPCError,
                        SignedEnvelope, TransportError, cumulative_atoms,
                        read_cookie)


class ReplyOpener:
    def __init__(self, reply=None, failure=None):
        self.reply = reply
        self.failure = failure
        self.calls = []

    def open(self, request, timeout):
        body = json.loads(request.data)
        self.calls.append((request, body, timeout))
        if self.failure is not None:
            raise self.failure
        data = self.reply(body) if self.reply is not None else {
            "jsonrpc": "2.0", "id": body["id"], "result": {"protocol_version": 1}}
        return io.BytesIO(data if isinstance(data, bytes) else json.dumps(data).encode())


class SDKBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.cookie = Path(self.directory.name) / ".cookie"
        self.cookie.write_text("__cookie__:fixture-secret")
        self.cookie.chmod(0o600)
        self.transport = LocalHTTPTransport("http://127.0.0.1:18443", self.cookie)
        self.opener = ReplyOpener()
        self.transport._opener = self.opener
        self.client = ComputeNetClient(self.transport)

    def test_explicit_method_and_one_object(self):
        self.assertEqual(self.client.status()["protocol_version"], 1)
        request, body, timeout = self.opener.calls[0]
        self.assertEqual(body["method"], "getcomputenetstatus")
        self.assertEqual(body["params"], [{}])
        self.assertEqual(timeout, 10)
        self.assertNotIn("fixture-secret", request.full_url)
        self.assertNotIn("fixture-secret", request.data.decode())

    def test_request_ids_are_unique(self):
        self.client.status()
        self.client.status()
        self.assertNotEqual(self.opener.calls[0][1]["id"], self.opener.calls[1][1]["id"])

    def test_wallet_method_cannot_be_submitted(self):
        with self.assertRaises(ValueError):
            self.transport.request("sendtoaddress", {})
        self.assertEqual(self.opener.calls, [])

    def test_nonnumeric_nonloopback_and_wallet_endpoints_rejected(self):
        for endpoint in ["http://localhost:18443", "http://example.com:18443", "http://10.0.0.2:18443",
                         "file:///tmp/rpc", "http://127.0.0.1:18443/wallet/a", "http://owner:secret@127.0.0.1:18443",
                         "http://127.0.0.1:18443?password=a", "http://127.0.0.1:18443#ignored", "http://127.0.0.1"]:
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                LocalHTTPTransport(endpoint, self.cookie)

    def test_ipv6_numeric_loopback_is_supported(self):
        LocalHTTPTransport("http://[::1]:18443/", self.cookie)

    def test_wrong_response_id_rejected(self):
        self.opener.reply = lambda _: {"id": "wrong", "result": {"protocol_version": 1}}
        with self.assertRaises(ProtocolError):
            self.client.status()

    def test_duplicate_response_key_rejected(self):
        self.opener.reply = lambda body: ('{"id":' + json.dumps(body["id"]) + ',"result":{"protocol_version":1,"protocol_version":1}}').encode()
        with self.assertRaises(ProtocolError):
            self.client.status()

    def test_unknown_native_protocol_and_boolean_version_rejected(self):
        for version in [None, 2, True, "1"]:
            self.opener.reply = lambda body, version=version: {"id": body["id"], "result": {"protocol_version": version}}
            with self.subTest(version=version), self.assertRaises(ProtocolError):
                self.client.status()

    def test_malformed_fractional_and_nonfinite_responses_rejected(self):
        for value in [b"not-json", b"\xff", b"[]", b'{"id": NaN}', b'{"id": 0.25}']:
            self.opener.reply = lambda _, value=value: value
            with self.subTest(value=value), self.assertRaises(ProtocolError):
                self.client.status()

    def test_overlarge_response_rejected(self):
        self.opener.reply = lambda _: b" " * (MAX_RESPONSE_BYTES + 1)
        with self.assertRaises(ProtocolError):
            self.client.status()

    def test_maximum_envelope_page_fits_response_budget(self):
        records = [{"envelope_hex": "00" * (32 * 1024)} for _ in range(64)]
        self.opener.reply = lambda body: {
            "id": body["id"], "result": {"protocol_version": 1, "records": records}}
        self.assertEqual(len(self.client.list_offers(PageRequest(limit=64))["records"]), 64)

    def test_overdeep_response_rejected(self):
        value = {"protocol_version": 1}
        cursor = value
        for _ in range(20):
            cursor["nested"] = {}
            cursor = cursor["nested"]
        self.opener.reply = lambda body: {"id": body["id"], "result": value}
        with self.assertRaises(ProtocolError):
            self.client.status()

    def test_remote_error_message_not_automatically_rendered(self):
        self.opener.reply = lambda body: {"id": body["id"], "error": {"code": -32600, "message": "fixture-secret", "data": {"token": "fixture-secret"}}}
        with self.assertRaises(RPCError) as caught:
            self.client.reserve(SignedEnvelope("00"), SignedEnvelope("01"))
        self.assertNotIn("fixture-secret", str(caught.exception))
        self.assertEqual(caught.exception.code, -32600)
        self.assertEqual(len(self.opener.calls), 1)

    def test_ambiguous_mutation_is_never_automatically_retried(self):
        self.opener.failure = urllib.error.URLError("connection lost")
        with self.assertRaises(TransportError):
            self.client.reserve(SignedEnvelope("00"), SignedEnvelope("01"))
        self.assertEqual(len(self.opener.calls), 1)

    def test_nonobject_request_and_float_amounts_rejected_before_dispatch(self):
        for request in [[], {"rate": 3.14}, {"atoms": 1 << 80}]:
            with self.subTest(request=request), self.assertRaises(ValueError):
                self.transport.request(Method.QUOTE, request)
        self.assertEqual(self.opener.calls, [])

    def test_cookie_must_remain_private(self):
        self.cookie.chmod(0o644)
        with self.assertRaises(TransportError):
            self.client.status()
        self.assertEqual(self.opener.calls, [])

    def test_cookie_symlink_refused(self):
        link = Path(self.directory.name) / "cookie-link"
        link.symlink_to(self.cookie)
        with self.assertRaises(TransportError):
            read_cookie(link)

    def test_cookie_directory_refused(self):
        with self.assertRaises(TransportError):
            read_cookie(Path(self.directory.name))

    def test_cookie_fifo_refused_without_blocking(self):
        fifo = Path(self.directory.name) / "credential-fifo"
        os.mkfifo(fifo, 0o600)
        with self.assertRaises(TransportError):
            read_cookie(fifo)

    def test_cookie_oversize_refused(self):
        self.cookie.write_bytes(b"a:" + b"x" * 4096)
        with self.assertRaises(TransportError):
            read_cookie(self.cookie)

    def test_import_requires_opaque_bounded_envelope(self):
        self.client.import_record(SignedEnvelope("00010203"))
        self.assertEqual(self.opener.calls[0][1]["params"], [{"envelope_hex": "00010203"}])
        for value in ["", "AABB", "0", "xyz", "00" * (32 * 1024 + 1)]:
            with self.subTest(value=value[:12]), self.assertRaises(ValueError):
                SignedEnvelope(value)

    def test_page_limits_and_decimal_math(self):
        self.client.list_offers(PageRequest(1, ""))
        self.assertEqual(self.opener.calls[0][1]["params"], [{"limit": 1}])
        for limit in [True, 0, -1, 65, 2.0]:
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                PageRequest(limit)
        for cursor in [None, False, 0, "../cursor", "0" * 64]:
            with self.subTest(cursor=cursor), self.assertRaises(ValueError):
                PageRequest(cursor=cursor)
        self.assertEqual(cumulative_atoms(250_000, 600_000), 41_667)
        self.assertEqual(cumulative_atoms(250_000, 3_600_000), 250_000)
        with self.assertRaises(ValueError):
            cumulative_atoms(True, 100)
        for rate, duration in [(2_100_000_000_000_001, 1), (1, 604_800_001), (2_100_000_000_000_000, 604_800_000)]:
            with self.subTest(rate=rate, duration=duration), self.assertRaises(ValueError):
                cumulative_atoms(rate, duration)

    def test_exact_quote_and_policy_request_shapes(self):
        request = QuoteRequest("a" * 64, "b" * 64, "c" * 64, "d" * 64, 1000, 42)
        self.client.quote(request)
        self.assertEqual(self.opener.calls[0][1]["params"][0]["max_atoms"], "42")
        self.assertEqual(self.opener.calls[0][1]["params"][0]["slots"], 1)
        self.assertNotIn("requester_identity", request.as_signed_fields())
        self.assertEqual(request.as_signed_fields()["max_active_ms"], "1000")
        self.client.set_policy(ProviderPolicy())
        self.assertFalse(self.opener.calls[1][1]["params"][0]["hosting_enabled"])
        self.assertEqual(self.opener.calls[1][1]["params"][0]["capacity_slots"], 0)
        with self.assertRaises(ValueError):
            ProviderPolicy(hosting_enabled=True).as_object()
        with self.assertRaises(ValueError):
            QuoteRequest("a" * 64, "b" * 64, "c" * 64, "d" * 64, 1000, 1.5).as_object()

    def test_scoped_lookup_and_pagination_shapes(self):
        self.client.get_lease("b" * 64)
        self.assertEqual(self.opener.calls[0][1]["params"], [{"lease_id": "b" * 64}])
        self.client.list_receipts("b" * 64, PageRequest(16, "c" * 64))
        self.assertEqual(self.opener.calls[1][1]["params"], [{"lease_id": "b" * 64, "limit": 16, "cursor": "c" * 64}])
        with self.assertRaises(ValueError):
            self.client.get_job("../wallet")

    def test_private_delivery_uses_explicit_peer_and_separate_evidence_mailbox(self):
        self.client.send_record(SignedEnvelope("00"), 7)
        self.assertEqual(self.opener.calls[0][1]["params"], [{"envelope_hex": "00", "peer_id": 7}])
        self.client.list_messages("outbox", PageRequest(4))
        self.assertEqual(self.opener.calls[1][1]["params"], [{"direction": "outbox", "limit": 4}])
        for peer in [-1, True, 1 << 63, "7"]:
            with self.subTest(peer=peer), self.assertRaises(ValueError):
                self.client.send_record(SignedEnvelope("00"), peer)
        with self.assertRaises(ValueError):
            self.client.list_messages("wallet")

    def test_result_bytes_require_native_signature_and_digest_verification(self):
        body = {"protocol_version": 1, "kind": "result", "signature_valid": True, "output_digest_valid": True,
                "fields": {"output_hex": "ab" * 32, "output_size_bytes": "32", "result_class": "BATCH_CPU"}}
        self.opener.reply = lambda request: {"id": request["id"], "result": body}
        self.assertEqual(self.client.verified_result_bytes(SignedEnvelope("00")), b"\xab" * 32)
        for invalid in [False, "true", None]:
            body["output_digest_valid"] = invalid
            with self.subTest(invalid=invalid), self.assertRaises(ProtocolError):
                self.client.verified_result_bytes(SignedEnvelope("00"))


if __name__ == "__main__":
    unittest.main()
