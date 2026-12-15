import os
import socket
import struct
import threading
import unittest
import json
import sys
from unittest.mock import patch

from btx_cryptocore.client import Client, RemoteClient
from btx_cryptocore.backend import NativeBackend
from btx_cryptocore.ipc import (Dispatcher, IPCError, MAX_FRAME, MAX_TRANSPORT_EVIDENCE, PeerBinding, UnixServer, receive, send)
from policy_fixtures import Fixture
from btx_cryptocore.identity import encode64


class Service:
    def __init__(self, fixture):
        self.backend, self.policy = fixture.backend, fixture.policy


class IPCTests(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()
        self.addCleanup(self.f.close)
        self.dispatch = Dispatcher(Service(self.f), {os.geteuid(): PeerBinding("agent1", frozenset({"health", "status"}))})

    def test_unknown_uid_and_rpc_passthrough_rejected(self):
        request = {"version": 1, "request_id": "req1", "method": "health", "params": {}}
        with self.assertRaises(IPCError):
            self.dispatch.handle(request, os.geteuid() + 1000)
        request["method"] = "sendrawtransaction"
        with self.assertRaises(IPCError):
            self.dispatch.handle(request, os.geteuid())

    def test_actor_cannot_be_overridden_in_request(self):
        request = {"version": 1, "request_id": "req1", "method": "health", "params": {"actor_id": "someone"}}
        with self.assertRaises(ValueError):
            self.dispatch.handle(request, os.geteuid())

    def test_local_client_cannot_inject_transport_assertion(self):
        request = {"version": 1, "request_id": "req1", "method": "health", "params": {}, "transport": {}}
        with self.assertRaises(ValueError):
            self.dispatch.handle(request, os.geteuid())

    def test_gateway_uid_must_forward_pinned_native_identity(self):
        expected = {"organization": "organization", "node": "node1", "service": "SESSION", "application": "custody"}
        self.f.trust.transport_snapshot("organization")
        dispatcher = Dispatcher(Service(self.f), {os.geteuid(): PeerBinding("agent1", frozenset({"health"}), gateway=True,
                                                                           expected_transport=expected)})
        transport = {"source": "NATIVE_PQ_TLS", "profile_id": "BTX-PQ1-FIPS-V1", **expected,
                     "endpoint": "node.example:443", "spki_sha384": "a" * 96, "credential_version": 1,
                     "revocation_epoch": 1, "exporter_b64": encode64(b"x" * 48), "provider_approved": True,
                     "tls_qualification_id": "qualification-1"}
        request = {"version": 1, "request_id": "req1", "method": "health", "params": {}, "transport": transport}
        self.assertTrue(dispatcher.handle(request, os.geteuid())["ok"])
        for change in ({"organization": "unapproved"}, {"provider_approved": False}, {"profile_id": "PUBLIC"}):
            with self.subTest(change=change), self.assertRaises(IPCError):
                dispatcher.handle({**request, "transport": {**transport, **change}}, os.geteuid())
        self.f.revocations([{"key_id": "network", "minimum_epoch": 1}], serial=2)
        # Revocation blocks commitment even before the gateway refreshes its
        # enrollment file or drops a previously established TLS connection.
        with self.assertRaisesRegex(ValueError, "TRANSPORT_CREDENTIAL_NOT_CURRENT"):
            dispatcher.handle(request, os.geteuid())

    def test_length_prefix_bounds_before_allocation(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.sendall(struct.pack("!I", MAX_FRAME + 1))
        with self.assertRaisesRegex(IPCError, "FRAME_LIMIT"):
            receive(b)

    def test_truncated_frame_refused(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.sendall(struct.pack("!I", 20) + b"{}")
        a.shutdown(socket.SHUT_WR)
        with self.assertRaisesRegex(IPCError, "TRUNCATED"):
            receive(b)

    def test_maximum_payload_and_gateway_evidence_have_separate_bounds(self):
        payload = {"data": "x" * (MAX_FRAME - len(b'{"data":""}'))}
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        writer = threading.Thread(target=send, args=(a, payload))
        writer.start()
        self.assertEqual(receive(b), payload)
        writer.join(5)
        self.assertFalse(writer.is_alive())
        a.sendall(struct.pack("!I", MAX_FRAME + MAX_TRANSPORT_EVIDENCE + 1))
        with self.assertRaisesRegex(IPCError, "FRAME_LIMIT"):
            receive(b, maximum=MAX_FRAME + MAX_TRANSPORT_EVIDENCE)

    def test_gateway_overhead_cannot_be_allocated_for_ordinary_caller(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.sendall(struct.pack("!I", MAX_FRAME + 1))
        with self.assertRaisesRegex(IPCError, "FRAME_LIMIT"):
            receive(b)

    def test_real_unix_socket_peer_credentials_and_client_server_parity(self):
        path = str(self.f.path / "service.sock")
        try:
            server = UnixServer(path, self.dispatch, workers=2)
        except PermissionError as exc:
            self.skipTest("Execution host forbids AF_UNIX socket creation: " + str(exc))
        thread = threading.Thread(target=server.serve)
        thread.start()
        try:
            client = Client(path, server_uid=os.geteuid())
            result = client.health()
            self.assertEqual(result["profile_id"], "BTX-PQ1-FIPS-V1")
            self.assertFalse(result["broadcast_enabled"])
            with self.assertRaises(IPCError):
                client.sign("unapproved")
        finally:
            server.stop()
            thread.join(5)
            self.assertFalse(thread.is_alive())
        self.assertFalse(os.path.exists(path))

    def test_symlink_socket_path_rejected(self):
        path = self.f.path / "service.sock"
        path.symlink_to("missing")
        with self.assertRaisesRegex(IPCError, "ALREADY_EXISTS"):
            UnixServer(str(path), self.dispatch)

    def test_remote_sdk_bound_protocol_uses_native_gateway_command(self):
        executable = self.f.path / "gateway-protocol-fixture"
        executable.write_text("#!" + sys.executable + "\nimport json,sys\nassert sys.argv[1:3] == ['client','--manifest']\nr=json.load(sys.stdin)\njson.dump({'version':1,'request_id':r['request_id'],'ok':True,'result':{'observed_method':r['method']}},sys.stdout)\n")
        executable.chmod(0o700)
        manifest = self.f.path / "gateway.json"
        manifest.write_text(json.dumps({"mode": "APPROVED", "gateway": {"profile": "BTX-PQ1-FIPS-V1"}}))
        # Fixture process tests bounded pipe/protocol plumbing only; never TLS.
        with patch.object(NativeBackend, "_trusted_file", side_effect=lambda value, **kwargs: value):
            client = RemoteClient(str(executable), str(manifest))
        self.assertEqual(client.health()["observed_method"], "health")
        manifest.write_text(json.dumps({"mode": "PUBLIC_TEST", "gateway": {"profile": "PUBLIC_TEST"}}))
        with patch.object(NativeBackend, "_trusted_file", side_effect=lambda value, **kwargs: value):
            with self.assertRaisesRegex(IPCError, "APPROVED_PROFILE_REQUIRED"):
                RemoteClient(str(executable), str(manifest))
