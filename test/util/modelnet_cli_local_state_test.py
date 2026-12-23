#!/usr/bin/env python3
"""Check exit codes for local ModelNet setup and preservation inventory."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch


CLI = Path(__file__).resolve().parents[2] / "contrib/modelnet/btx-model"


class ModelNetLocalStateTest(unittest.TestCase):
    def invoke(self, args, replies):
        main = runpy.run_path(str(CLI))["main"]
        expected = iter(replies)
        output = StringIO()

        def reply(_socket, method, params, **kwargs):
            want, result, error = next(expected)
            self.assertEqual((method, params), (want, []))
            return result, error

        with redirect_stdout(output), patch.dict(main.__globals__, {"_try_rpc": reply}):
            code = 0
            try:
                main(["--json", "--socket", "scratch.sock", *args])
            except SystemExit as exc:
                code = exc.code
        self.assertIsNone(next(expected, None))
        return code, json.loads(output.getvalue())

    def test_init_unavailable_legacy_method(self):
        state = {"identity_ready": False}
        code, result = self.invoke(["init"], [
            ("checkmodelsetup", state, None),
            ("createmodelidentity", None, {"code": "METHOD_NOT_FOUND"}),
            ("checkmodelsetup", state, None),
        ])
        self.assertEqual(code, 1)
        self.assertFalse(result["initialized"])
        self.assertIn("fix checkmodelsetup before hosting", result["next_actions"])

    def test_init_reply_without_readiness(self):
        code, result = self.invoke(["init"], [
            ("checkmodelsetup", None, None),
        ])
        self.assertEqual(code, 1)
        self.assertFalse(result["initialized"])

    def test_init_existing_identity(self):
        code, result = self.invoke(["init"], [
            ("checkmodelsetup", {"identity_ready": True}, None),
        ])
        self.assertEqual(code, 0)
        self.assertTrue(result["initialized"])
        self.assertFalse(result["identity_created"])

    def test_init_after_creating_identity(self):
        code, result = self.invoke(["init"], [
            ("checkmodelsetup", {"identity_ready": False}, None),
            ("createmodelidentity", {"created": True}, None),
            ("checkmodelsetup", {"identity_ready": True}, None),
        ])
        self.assertEqual(code, 0)
        self.assertTrue(result["initialized"])
        self.assertTrue(result["identity_created"])

    def test_pins_reports_helper_error(self):
        code, result = self.invoke(["pins"], [
            ("listmodels", None, {"code": "HELPER_BUSY", "message": "try again"}),
        ])
        self.assertEqual(code, 1)
        self.assertIn("HELPER_BUSY: try again", result["error"])
        self.assertNotIn("count", result)

    def test_pins_requires_models_array(self):
        for malformed in (None, {}, {"models": {"0": {"pinned": True}}}, {"models": [None]}):
            with self.subTest(malformed=malformed):
                code, result = self.invoke(["pins"], [("listmodels", malformed, None)])
                self.assertEqual(code, 1)
                self.assertIn("models array", result["error"])

    def test_pins_accepts_authoritative_empty_inventory(self):
        code, result = self.invoke(["pins"], [("listmodels", {"models": []}, None)])
        self.assertEqual(code, 0)
        self.assertEqual(result["count"], 0)
        self.assertEqual(result["models"], [])

    def test_pins_preserves_filters(self):
        pinned = {"model_id": "pinned", "pinned": True}
        seeded = {"model_id": "seeded", "seeded": True}
        other = {"model_id": "other"}
        for filter_args, expected in (
            ([], [pinned]),
            (["--type", "seeded"], [seeded]),
            (["--type=both"], [pinned, seeded]),
        ):
            with self.subTest(filter_args=filter_args):
                code, result = self.invoke(["pins", *filter_args], [
                    ("listmodels", {"models": [pinned, seeded, other]}, None),
                ])
                self.assertEqual(code, 0)
                self.assertEqual(result["models"], expected)
                self.assertEqual(result["count"], len(expected))


if __name__ == "__main__":
    unittest.main()
