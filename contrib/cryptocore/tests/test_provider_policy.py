"""Provider-policy projection vectors shared with the actual native C++ bridge.

Fixture SHA-384 expectations and PUBLIC_TEST bridge calls are interoperability
checks. They do not assert an approved deployment or create acceptance records.
"""
from __future__ import annotations
import copy
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from _evidence_test_backend import FixtureBackend
from btx_cryptocore import canonical
from btx_cryptocore.backend import NativeBackend
from btx_cryptocore.provider_policy import policy_digest

VECTOR_FILE = Path(__file__).resolve().parents[3] / "src/cryptocore/tests/data/provider-policy-v1-vectors.json"


class ProviderPolicyTests(unittest.TestCase):
    def setUp(self):
        self.backend = FixtureBackend()
        self.vectors = json.loads(VECTOR_FILE.read_text())

    def test_versioned_canonical_vectors(self):
        for row in self.vectors:
            with self.subTest(name=row["name"]):
                self.assertEqual(policy_digest(self.backend, row["manifest"]), row["sha384"])

    def test_only_top_level_claim_hash_is_excluded(self):
        original = self.vectors[0]["manifest"]
        expected = policy_digest(self.backend, original)
        changed = copy.deepcopy(original); changed["qualification_claim_sha384"] = "f" * 96
        self.assertEqual(policy_digest(self.backend, changed), expected)
        for key, value in [("qualification_claim_file", "/etc/btx-cryptocore/other.json"),
                           ("module_sha256", "f" * 64),
                           ("approved_imports", {"origin": "changed"}),
                           ("nested", {"qualification_claim_sha384": "must-remain-bound"})]:
            changed = copy.deepcopy(original); changed[key] = value
            self.assertNotEqual(policy_digest(self.backend, changed), expected)

    def test_missing_or_unqualified_candidate_refused(self):
        for key, value in [("mode", "PUBLIC_TEST"), ("deployment_qualified", False),
                           ("version", True), ("qualification_claim_sha384", "invalid"),
                           ("qualification_claim_file", "relative.json")]:
            changed = copy.deepcopy(self.vectors[0]["manifest"]); changed[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                policy_digest(self.backend, changed)
        changed = copy.deepcopy(self.vectors[0]["manifest"]); del changed["qualification_claim_sha384"]
        with self.assertRaises(ValueError): policy_digest(self.backend, changed)

    @unittest.skipUnless(os.environ.get("BTX_CRYPTOCORE_TOOL"), "compiled native tool not selected")
    def test_cpp_and_python_projections_match_actual_bridge(self):
        with tempfile.TemporaryDirectory(prefix="btx-policy-vectors-", dir=Path.home()) as temporary:
            root = Path(temporary); root.chmod(0o700)
            executable = root / "btx-cryptocore-tool"
            shutil.copyfile(os.environ["BTX_CRYPTOCORE_TOOL"], executable); executable.chmod(0o500)
            config = root / "public-test.json"
            config.write_bytes(canonical.dumps({"version": 1, "mode": "PUBLIC_TEST"})); config.chmod(0o600)
            native = NativeBackend(str(executable), str(config), require_approved=False)
            for row in self.vectors:
                with self.subTest(name=row["name"]):
                    observed = native._call("provider_policy_digest", manifest=row["manifest"])
                    self.assertEqual(observed["sha384"], row["sha384"])
                    self.assertEqual(observed["sha384"], policy_digest(native, row["manifest"]))


if __name__ == "__main__": unittest.main()
