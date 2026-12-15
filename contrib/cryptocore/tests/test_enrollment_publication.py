import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from btx_cryptocore import canonical
from btx_cryptocore.identity import CREDENTIAL_DOMAIN, IdentityError
from policy_fixtures import Fixture, envelope


class EnrollmentPublicationTests(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()
        self.addCleanup(self.f.close)
        self.tmp = tempfile.TemporaryDirectory(prefix="btx-enrollment-", dir=Path.home())
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.snapshot = self.root / "enrollment.json"
        self.guard = self.root / "checkpoint"

    def publish(self):
        return self.f.trust.publish_transport("organization", snapshot_file=str(self.snapshot),
                                               checkpoint_file=str(self.guard), group=os.getegid())

    def test_publication_reuses_current_signed_credentials_and_revocations(self):
        first = self.publish()
        snapshot = canonical.loads(self.snapshot.read_bytes())
        self.assertEqual(first["epoch"], 1)
        self.assertEqual(len(snapshot["entries"]), 1)
        self.assertEqual(snapshot["entries"][0]["node"], "node1")
        self.assertEqual(snapshot["entries"][0]["service"], "SESSION")
        self.assertFalse(snapshot["entries"][0]["revoked"])
        self.assertEqual(self.publish(), first)
        self.f.revocations([{"key_id": "network", "minimum_epoch": 1}], serial=2)
        second = self.publish()
        self.assertGreater(second["epoch"], first["epoch"])
        self.assertTrue(canonical.loads(self.snapshot.read_bytes())["entries"][0]["revoked"])
        self.assertEqual(self.guard.read_text(), f"BTXCE1\norganization\n{second['epoch']}\n{second['snapshot_sha384']}\n")

    def test_credential_rotation_without_revocation_update_advances_snapshot_epoch(self):
        first = self.publish()
        self.f.enroll("network", "NETWORK", "SESSION", "node1", epoch=2)
        second = self.publish()
        self.assertEqual(second["epoch"], first["epoch"] + 1)
        self.assertEqual(canonical.loads(self.snapshot.read_bytes())["entries"][0]["credential_version"], 2)

    def test_old_database_cannot_overwrite_new_authority_checkpoint(self):
        self.publish()
        old = list(self.f.trust.db.execute("SELECT * FROM transport_exports"))[0]
        self.f.revocations([{"key_id": "network", "minimum_epoch": 1}], serial=2)
        self.publish()
        self.f.trust.db.execute("UPDATE transport_exports SET epoch=?,document=?", (old["epoch"], old["document"]))
        self.f.trust.db.execute("DELETE FROM transport_export_history WHERE epoch>?", (old["epoch"],))
        with self.assertRaisesRegex(IdentityError, "ROLLBACK"):
            self.publish()

    def test_interrupted_publication_recovers_known_newer_database(self):
        self.publish()
        self.f.revocations([{"key_id": "network", "minimum_epoch": 1}], serial=2)
        # A crash between committing the authority DB and writing the guard.
        self.f.trust.transport_snapshot("organization")
        self.assertEqual(self.publish()["epoch"], 2)

    def test_symlink_or_world_writable_publications_rejected(self):
        self.publish()
        self.guard.chmod(0o666)
        with self.assertRaisesRegex(IdentityError, "UNSAFE_PUBLICATION_FILE"):
            self.publish()
        self.guard.chmod(0o640)
        self.snapshot.unlink()
        self.snapshot.symlink_to(self.guard)
        with self.assertRaises(OSError):
            self.publish()

    def test_root_signature_rechecked_before_publication(self):
        row = self.f.trust.db.execute("SELECT document FROM credentials WHERE key_id='network'").fetchone()
        value = canonical.loads(row["document"])
        value["body"]["tls_spki_sha384"] = "f" * 96
        self.f.trust.db.execute("UPDATE credentials SET document=? WHERE key_id='network'", (canonical.dumps(value),))
        with self.assertRaisesRegex(IdentityError, "ROOT_SIGNATURE"):
            self.publish()

    def test_scope_expansion_limit_cannot_replace_previous_publication(self):
        self.publish()
        previous = self.snapshot.read_bytes(), self.guard.read_bytes()
        signed = self.f.enroll("network", "NETWORK", "SESSION", "node1", epoch=2)
        body = signed["body"]
        body.update(credential_epoch=3, roles=[f"role-{n}" for n in range(64)],
                    endpoints=[f"node-{n}.example:443" for n in range(64)], applications=["a", "b"])
        self.f.trust.enroll(envelope(body, "root", self.f.root, CREDENTIAL_DOMAIN))
        with self.assertRaisesRegex(IdentityError, "TRANSPORT_ENROLLMENT_LIMIT"):
            self.publish()
        self.assertEqual((self.snapshot.read_bytes(), self.guard.read_bytes()), previous)
        self.assertEqual(self.f.trust.db.execute("SELECT epoch FROM transport_exports").fetchone()[0], 1)

    def test_native_byte_limit_does_not_advance_checkpoint(self):
        self.publish()
        previous = self.snapshot.read_bytes(), self.guard.read_bytes()
        signed = self.f.enroll("network", "NETWORK", "SESSION", "node1", epoch=2)
        body = signed["body"]
        body.update(credential_epoch=3, roles=[f"role-{n}" for n in range(64)])
        self.f.trust.enroll(envelope(body, "root", self.f.root, CREDENTIAL_DOMAIN))
        # Lower the shared publication bound to exercise the exact refusal
        # without building megabytes of credential fixtures.
        with patch("btx_cryptocore.identity.MAX_DOCUMENT", 4096):
            with self.assertRaisesRegex(IdentityError, "TRANSPORT_ENROLLMENT_BYTE_LIMIT"):
                self.publish()
        self.assertEqual((self.snapshot.read_bytes(), self.guard.read_bytes()), previous)
        self.assertEqual(self.f.trust.db.execute("SELECT epoch FROM transport_exports").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
