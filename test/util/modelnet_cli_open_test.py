#!/usr/bin/env python3
"""Exercise the ModelNet CLI share preview with a simulated helper."""

import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

CLI = Path(__file__).resolve().parents[2] / "contrib/modelnet/btx-model"
# The decoder's documented example from test/functional/rpc_modelnet_resource.py.
URI = "btx://pqwy06q0q7wwzy70aeq45sxnlvq3mr067yt4jzphzvnfn2c4zc24zxz665zdprf0nwgskvqq9cq365u9n8l25"
COPY_TEXT = f"copy_text: {URI}"
HELPER_URI = "btx://pqyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyeawukv"


class ModelCliOpenTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        previous = Path.cwd()
        os.chdir(work.name)
        self.addCleanup(os.chdir, previous)
        self.main = runpy.run_path(str(CLI))["main"]

    def invoke(self, source, stdin="", *, legacy_helper=False):
        calls = []

        def helper(_socket, method, params, **_kwargs):
            calls.append((method, params))
            if method == "openmodelshare":
                if legacy_helper:
                    return None, {"code": "METHOD_NOT_FOUND"}
                if params == ["cards/fixture.btx"]:
                    # A same-named card is valid in the helper's own directory.
                    return {"uri": HELPER_URI, "network": False}, None
                if params == [URI]:
                    return {"uri": URI, "network": False}, None
                return None, {"code": "INVALID_PARAMETER"}
            if method == "openbtxuri" and legacy_helper and params == [URI]:
                return {"uri": URI, "network": False}, None
            if method == "getmodelsharecard":
                return {"uri": URI}, None
            self.fail(f"Unexpected RPC: {method}")

        output = io.StringIO()
        with (
            contextlib.redirect_stdout(output),
            patch("sys.stdin", io.StringIO(stdin)),
            patch.dict(self.main.__globals__, {"_try_rpc": helper}),
        ):
            try:
                self.main(["--json", "--socket", "scratch.sock", "open", source])
            except SystemExit as exc:
                return exc.code, json.loads(output.getvalue()), calls
        return 0, json.loads(output.getvalue()), calls

    def assert_preview(self, source, stdin=""):
        code, result, calls = self.invoke(source, stdin)
        expected_calls = [("openmodelshare", [URI]), ("getmodelsharecard", [URI])]
        self.assertEqual(code, 0, result)
        self.assertEqual(result["uri"], URI)
        self.assertEqual(calls, expected_calls)
        self.assertTrue(result["preview_only"])
        self.assertFalse(result["weights_hashed"])
        self.assertFalse(result["hosted"])

    def test_pasted_uri_previews(self):
        self.assert_preview(URI)

    def test_pasted_copy_text_previews(self):
        self.assert_preview(COPY_TEXT)

    def test_file_previews(self):
        card = Path("cards/fixture.btx")
        card.parent.mkdir()
        card.write_text(json.dumps({"uri": URI}), encoding="utf-8")
        self.assert_preview(str(card))

    def test_stdin_previews(self):
        self.assert_preview("-", stdin=COPY_TEXT + "\n")

    def test_legacy_helper_previews_the_same_token(self):
        code, result, calls = self.invoke(COPY_TEXT, legacy_helper=True)
        self.assertEqual(code, 0)
        self.assertEqual(result["uri"], URI)
        self.assertTrue(result["preview_only"])
        self.assertIn("used openbtxuri", result["degraded"])
        self.assertEqual(
            calls,
            [("openmodelshare", [URI]), ("openbtxuri", [URI]), ("getmodelsharecard", [URI])],
        )

    def test_missing_card_reports_missing_file(self):
        missing = "cards/missing.btx"
        code, result, calls = self.invoke(missing)
        self.assertEqual((code, calls), (2, []))
        self.assertEqual(result["error"], f"open: no such share card: {missing}")

    def test_tokenless_file_reports_missing_token(self):
        card = Path("empty.txt")
        card.write_text("no share here\n", encoding="utf-8")
        code, result, calls = self.invoke(str(card))
        self.assertEqual((code, calls), (2, []))
        self.assertIn("open: no btx:// token", result["error"])


if __name__ == "__main__":
    unittest.main()
