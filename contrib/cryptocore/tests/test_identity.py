import copy
import unittest

from btx_cryptocore.identity import IdentityError, SESSION_DOMAIN, bind_session
from btx_cryptocore.client import PrivateSession
from btx_cryptocore.ipc import IPCError
from btx_cryptocore import canonical
from policy_fixtures import Fixture, envelope, NOW


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()
        self.addCleanup(self.f.close)

    def test_unknown_identity_rejected(self):
        with self.assertRaisesRegex(IdentityError, "UNKNOWN_CREDENTIAL"):
            self.f.trust.resolve("stranger", purpose="NETWORK")

    def test_key_purpose_isolation(self):
        with self.assertRaisesRegex(IdentityError, "KEY_PURPOSE"):
            self.f.trust.resolve("treasury", purpose="NETWORK")

    def test_key_material_cannot_cross_purposes_or_approver_subjects(self):
        self.f.keys["duplicate"] = self.f.keys["treasury"]
        with self.assertRaisesRegex(IdentityError, "ALREADY_ENROLLED"):
            self.f.enroll("duplicate", "NETWORK", "SESSION", "node2")
        self.f.keys["duplicate"] = self.f.root
        with self.assertRaisesRegex(IdentityError, "ROOT_KEY"):
            self.f.enroll("duplicate", "APPROVAL", "APPROVE", "person3")

    def test_noncanonical_public_key_encoding_rejected(self):
        self.f.keys["wrapped-key"] = b"DER-prefix" + self.f.keys["approval1"]
        with self.assertRaisesRegex(IdentityError, "BASE64_LENGTH"):
            self.f.enroll("wrapped-key", "APPROVAL", "APPROVE", "person3")

    def test_revoked_key_material_cannot_be_revived_with_new_epoch(self):
        self.f.revocations([{"key_id": "network", "minimum_epoch": 1}], serial=2)
        with self.assertRaisesRegex(IdentityError, "REVOKED_KEY_MATERIAL"):
            self.f.enroll("network", "NETWORK", "SESSION", "node1", epoch=2)

    def test_unexpected_rotation_rejected(self):
        signed = self.f.enroll("network", "NETWORK", "SESSION", "node1")
        signed["body"]["tls_spki_sha384"] = "c" * 96
        with self.assertRaisesRegex(IdentityError, "INVALID_ROOT_SIGNATURE"):
            self.f.trust.enroll(signed)

    def test_epoch_rollback_rejected(self):
        old = self.f.enroll("network", "NETWORK", "SESSION", "node1")
        self.f.enroll("network", "NETWORK", "SESSION", "node1", epoch=2)
        with self.assertRaisesRegex(IdentityError, "ROLLBACK"):
            self.f.trust.enroll(old)

    def test_revoked_identity_rejected(self):
        self.f.revocations([{"key_id": "treasury", "minimum_epoch": 1}], serial=2)
        with self.assertRaisesRegex(IdentityError, "REVOKED"):
            self.f.trust.resolve("treasury", purpose="TREASURY")

    def test_revocation_cannot_be_rolled_back_or_omitted(self):
        old = self.f.revocations([], serial=1)
        self.f.revocations([{"key_id": "treasury", "minimum_epoch": 1}], serial=2)
        self.f.revocations([], serial=3)
        with self.assertRaisesRegex(IdentityError, "REVOKED"):
            self.f.trust.resolve("treasury", purpose="TREASURY")
        with self.assertRaisesRegex(IdentityError, "ROLLBACK"):
            self.f.trust.update_revocations(old)

    def test_stale_revocation_state_rejected(self):
        self.f.trust.db.execute("UPDATE revocations SET expires_at_ms=?", (NOW - 1,))
        with self.assertRaisesRegex(IdentityError, "UNAVAILABLE"):
            self.f.trust.resolve("treasury", purpose="TREASURY")

    def test_database_expiry_edit_cannot_extend_signed_revocation(self):
        self.f.trust.db.execute("UPDATE revocations SET expires_at_ms=?", (NOW + 99999999,))
        with self.assertRaisesRegex(IdentityError, "UNAVAILABLE"):
            self.f.trust.resolve("treasury", purpose="TREASURY")

    def test_database_key_alias_cannot_rebind_a_signed_credential(self):
        self.f.trust.db.execute("UPDATE credentials SET key_id='alias' WHERE key_id='treasury'")
        with self.assertRaisesRegex(IdentityError, "PERSISTED_CREDENTIAL_BINDING"):
            self.f.trust.resolve("alias", purpose="TREASURY")

    def _session(self):
        exporter = bytes(range(48))
        body = {"version": 1, "organization_id": "organization", "node_id": "node1", "key_id": "network",
                "credential_epoch": 1, "application": "custody", "endpoint": "node.example:443", "role": "SESSION",
                "profile_id": "BTX-PQ1-FIPS-V1", "exporter_sha384": self.f.backend.digest(exporter).hex(),
                "expires_at_ms": NOW + 5000}
        signed = envelope(body, "network", self.f.keys["network"], SESSION_DOMAIN)
        kwargs = dict(exporter=exporter, peer_spki_sha384="a" * 96, organization_id="organization",
                      endpoint="node.example:443", application="custody", role="SESSION", profile_id="BTX-PQ1-FIPS-V1")
        return signed, kwargs

    def test_session_binds_exporter_endpoint_identity_and_certificate(self):
        signed, kwargs = self._session()
        result = bind_session(self.f.trust, signed, **kwargs)
        self.assertEqual(result.node_id, "node1")
        for changed in ({"exporter": b"x" * 48}, {"peer_spki_sha384": "b" * 96},
                        {"organization_id": "another-org"}, {"endpoint": "rogue:443"}, {"application": "other"}):
            with self.subTest(changed=changed), self.assertRaises(IdentityError):
                bind_session(self.f.trust, signed, **{**kwargs, **changed})

    def test_session_expiry_rejects_replay(self):
        signed, kwargs = self._session()
        self.f.now += 5001
        with self.assertRaisesRegex(IdentityError, "EXPIRED"):
            bind_session(self.f.trust, signed, **kwargs)

    def test_high_profile_rejects_ml44_identity(self):
        signed, kwargs = self._session()
        signed["body"]["profile_id"] = "BTX-PQ1-HIGH-V1"
        signed = envelope(signed["body"], "network", self.f.keys["network"], SESSION_DOMAIN)
        kwargs["profile_id"] = "BTX-PQ1-HIGH-V1"
        with self.assertRaisesRegex(IdentityError, "STRENGTH"):
            bind_session(self.f.trust, signed, **kwargs)

    def test_private_session_never_releases_application_data_before_admission(self):
        signed, kwargs = self._session()
        f = self.f
        class Channel:
            def __init__(self):
                self.frames, self.closed, self.group = [], False, "MLKEM768"
            def negotiated(self):
                return {"tls_version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "group": self.group,
                        "signature": "ML-DSA-44", "resumed": False, "early_data": False,
                        "tickets_enabled": False, "profile_id": "BTX-PQ1-FIPS-V1", "approved": True}
            def exporter(self, *args):
                return kwargs["exporter"]
            def peer_spki_sha384(self):
                return kwargs["peer_spki_sha384"]
            def write_frame(self, data):
                self.frames.append(data)
            def read_frame(self, maximum):
                return canonical.dumps(signed)
            def close(self):
                self.closed = True
        arguments = dict(profile_id="BTX-PQ1-FIPS-V1", expected_organization="organization",
                         expected_endpoint="node.example:443", application="custody", remote_role="SESSION",
                         local_key_id="network", local_key_ref="network-test", local_endpoint="node.example:443", local_role="SESSION")
        self.f.backend.keys["network-test"] = self.f.keys["network"]
        wrong = Channel()
        wrong.group = "X25519"
        with self.assertRaisesRegex(IPCError, "NEGOTIATED"):
            PrivateSession(wrong, self.f.trust, **arguments)
        self.assertTrue(wrong.closed)
        self.assertFalse(wrong.frames)
        good = Channel()
        session = PrivateSession(good, self.f.trust, **arguments)
        self.assertEqual(len(good.frames), 1)  # Only signed admission proof.
        session.send(b"secret payload")
        self.assertEqual(good.frames[-1], b"secret payload")
        self.f.revocations([{"key_id": "network", "minimum_epoch": 1}], serial=2)
        with self.assertRaises(IdentityError):
            session.send(b"must not send")
        self.assertEqual(len(good.frames), 2)
