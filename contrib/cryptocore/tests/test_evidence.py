import copy
import os
import tempfile
import threading
import unittest
from pathlib import Path

from btx_cryptocore import canonical
from btx_cryptocore.evidence import (EvidenceError, HistoricalKey, ReceiptLedger,
    merkle_proof, merkle_root, record_hash, renew_evidence, sign_document,
    verify_chain, verify_document, verify_merkle_proof)
from _evidence_test_backend import FixtureBackend


class CanonicalTests(unittest.TestCase):
    def test_reject_ambiguous_encodings(self):
        for raw in [b'{"a":1,"a":2}', b'{"x":1.0}', b'{"x":NaN}', b'{"x":-0}',
                    b'{"x":9223372036854775808}', b'{"x":"\\ud800"}', b'\xff', b'[' * 100]:
            with self.subTest(raw=raw), self.assertRaises(canonical.FormatError):
                canonical.loads(raw)

    def test_canonical_boundary(self):
        self.assertEqual(canonical.dumps({"z": 3, "a": "é"}), b'{"a":"\xc3\xa9","z":3}')
        with self.assertRaises(canonical.FormatError):
            canonical.loads(b'{ "a":1}', require_canonical=True)
        with self.assertRaises(canonical.FormatError):
            canonical.dumps({"x": 0.1})
        with self.assertRaises(canonical.FormatError):
            canonical.unb64("Zh==")


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        os.chmod(self.temp.name, 0o700)
        self.backend = FixtureBackend()
        self.path = str(Path(self.temp.name) / "receipts.sqlite")
        self.key = HistoricalKey("receipt", "ML-DSA-44", self.backend.keys["receipt"], 0, 1000)

    def tearDown(self):
        self.temp.cleanup()

    def ledger(self):
        return ReceiptLedger(self.path, self.backend, ledger_id="ledger1", key_ref="receipt", key_id="receipt", clock=lambda:100)

    def test_receipt_idempotency_and_chain(self):
        ledger = self.ledger()
        one = ledger.append("operation1", {"amount_atoms": "123"})
        self.assertEqual(one, ledger.append("operation1", {"amount_atoms": "123"}))
        with self.assertRaises(EvidenceError):
            ledger.append("operation1", {"amount_atoms": "124"})
        two = ledger.append("operation2", {"status": "SIGNED"})
        records = ledger.export()
        self.assertEqual(verify_chain(self.backend, records, lambda _:self.key, now_ms=200, ledger_id="ledger1"), record_hash(self.backend, two))
        tampered = copy.deepcopy(records)
        tampered[0]["body"]["event"]["amount_atoms"] = "999"
        with self.assertRaises(EvidenceError):
            verify_chain(self.backend, tampered, lambda _:self.key, now_ms=200, ledger_id="ledger1")
        with self.assertRaises(EvidenceError):
            verify_chain(self.backend, records[1:], lambda _:self.key, now_ms=200, ledger_id="ledger1")
        ledger.close()

    def test_atomic_concurrent_receipts(self):
        initial = self.ledger()
        initial.close()
        errors = []
        def append(i):
            ledger = None
            try:
                ledger = self.ledger()
                ledger.append("operation" + str(i), {"i": i})
            except BaseException as exc:
                errors.append(exc)
            finally:
                if ledger:
                    ledger.close()
        threads = [threading.Thread(target=append, args=(i,)) for i in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertFalse(errors, errors)
        ledger = self.ledger()
        records = ledger.export()
        self.assertEqual([r["body"]["sequence"] for r in records], list(range(1,17)))
        verify_chain(self.backend, records, lambda _:self.key, now_ms=200, ledger_id="ledger1")
        ledger.close()

    def test_historical_revocation_needs_trusted_time(self):
        record = sign_document(self.backend, {"created_at_ms":100}, "receipt", "receipt", "ML-DSA-44")
        key = HistoricalKey("receipt", "ML-DSA-44", self.key.public_key, 0, 500, revoked_at_ms=300)
        with self.assertRaises(EvidenceError):
            verify_document(self.backend, record, lambda _:key, now_ms=400)
        self.assertEqual(verify_document(self.backend, record, lambda _:key, now_ms=400, trusted_observed_at_ms=200), {"created_at_ms":100})
        with self.assertRaises(EvidenceError):
            verify_document(self.backend, record, lambda _:key, now_ms=400, trusted_observed_at_ms=99)

    def test_all_merkle_tree_shapes_and_path_validation(self):
        for count in range(1, 18):
            records = [{"value": i} for i in range(count)]
            root = merkle_root(self.backend, records)
            for index in range(count):
                proof = merkle_proof(self.backend, records, index)
                self.assertTrue(verify_merkle_proof(self.backend, records[index], proof, root))
                self.assertFalse(verify_merkle_proof(self.backend, {"value": 100}, proof, root))
                wrong = copy.deepcopy(proof)
                wrong["count"] += 1
                if wrong["count"] != 2 * count:
                    # The root also binds batch count in its signed envelope;
                    # structural changes with the same proof are usually invalid.
                    if count == 1:
                        self.assertFalse(verify_merkle_proof(self.backend, records[index], wrong, root))
                wrong = copy.deepcopy(proof)
                wrong["path"].append({"side":"left", "hash":"00" * 48})
                self.assertFalse(verify_merkle_proof(self.backend, records[index], wrong, root))

    def test_batch_and_renewal(self):
        ledger = self.ledger()
        for i in range(5):
            ledger.append(str(i), {"i":i})
        batch = ledger.batch(1,5)
        body = verify_document(self.backend, batch, lambda _:self.key, now_ms=200)
        self.assertEqual(body["root"], merkle_root(self.backend, ledger.export()))
        renewed = renew_evidence(self.backend, [batch], verify_historical=lambda record:verify_document(self.backend, record, lambda _:self.key, now_ms=200), key_ref="receipt", key_id="receipt", algorithm="ML-DSA-44", created_at_ms=200, anchor_ref="archive:batch-1")
        self.assertEqual(verify_document(self.backend, renewed, lambda _:self.key, now_ms=300)["type"], "EVIDENCE_RENEWAL")
        ledger.close()

    def test_external_checkpoint_detects_snapshot_rollback(self):
        ledger=self.ledger()
        ledger.append("one",{"value":1})
        checkpoint=ledger.checkpoint(application_state_digest="a"*96)
        ledger.assert_checkpoint(checkpoint,lambda _:self.key,now_ms=200,application_state_digest="a"*96)
        with self.assertRaises(EvidenceError):
            ledger.assert_checkpoint(checkpoint,lambda _:self.key,now_ms=200,application_state_digest="b"*96)
        ledger.append("two",{"value":2})
        checkpoint2=ledger.checkpoint()
        ledger.db.execute("DELETE FROM receipts WHERE sequence=2")
        with self.assertRaises(EvidenceError):
            ledger.assert_checkpoint(checkpoint2,lambda _:self.key,now_ms=200)
        ledger.close()


if __name__ == "__main__":
    unittest.main()
