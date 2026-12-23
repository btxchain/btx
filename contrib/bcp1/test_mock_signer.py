# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Unit tests for contrib/bcp1/mock_signer.py P2MR pubkey expression indexing."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


def load_mock_signer():
    path = Path(__file__).resolve().with_name("mock_signer.py")
    spec = importlib.util.spec_from_file_location("bcp1_mock_signer", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class MockSignerP2MRPubkeysTest(unittest.TestCase):
    def setUp(self):
        self.module = load_mock_signer()

    def test_getp2mrpubkeys_matches_getdescriptors_expr_index_and_algo(self):
        # Deterministic stub for export_pubkey so this runs without OpenSSL 3.5.
        def fake_export(_keystore, algo, path):
            if algo == "ml_dsa_44":
                return (b"\x11" * 1312)
            if algo == "slh_dsa_128s":
                return (b"\x22" * 32)
            raise AssertionError(f"unexpected algo {algo!r} for {path!r}")

        with patch.object(self.module, "export_pubkey", side_effect=fake_export):
            descs = self.module._provider_dispatch("getdescriptors", {})
            self.assertEqual(
                descs["receive"],
                [f"mr(pqhd({self.module.FINGERPRINT}/1h/0h/0/*),pk_slh(pqhd({self.module.FINGERPRINT}/1h/0h/0/*)))"],
            )
            # In descriptor.cpp, mr(pqhd(...), pk_slh(pqhd(...))) assigns
            # expr_index 0 to ML-DSA-44 (primary) and expr_index 1 to SLH-DSA-128s.
            receive_res = self.module._provider_dispatch(
                "getp2mrpubkeys",
                {"desc": descs["receive"][0], "index": 0},
            )
            self.assertNotIn("error", receive_res)
            self.assertEqual(receive_res["path"], "m/87h/1h/0h/0/0")
            self.assertEqual(
                [(e["expr_index"], e["algo"], len(bytes.fromhex(e["pubkey"]))) for e in receive_res["entries"]],
                [
                    (0, "ml_dsa_44", 1312),
                    (1, "slh_dsa_128s", 32),
                ],
            )

            # Single-leaf SLH-only descriptor must return expr_index 0 = slh_dsa_128s only.
            slh_only = self.module._provider_dispatch(
                "getp2mrpubkeys",
                {"desc": f"mr(pk_slh(pqhd({self.module.FINGERPRINT}/1h/0h/1/*)))", "index": 3},
            )
            self.assertNotIn("error", slh_only)
            self.assertEqual(slh_only["path"], "m/87h/1h/0h/1/3")
            self.assertEqual(
                [(e["expr_index"], e["algo"], len(bytes.fromhex(e["pubkey"]))) for e in slh_only["entries"]],
                [(0, "slh_dsa_128s", 32)],
            )

            # Single-leaf ML-DSA-only descriptor must return expr_index 0 = ml_dsa_44 only.
            ml_only = self.module._provider_dispatch(
                "getp2mrpubkeys",
                {"desc": f"mr(pqhd({self.module.FINGERPRINT}/1h/0h/0/*))", "index": 5},
            )
            self.assertNotIn("error", ml_only)
            self.assertEqual(ml_only["path"], "m/87h/1h/0h/0/5")
            self.assertEqual(
                [(e["expr_index"], e["algo"], len(bytes.fromhex(e["pubkey"]))) for e in ml_only["entries"]],
                [(0, "ml_dsa_44", 1312)],
            )


if __name__ == "__main__":
    unittest.main()
