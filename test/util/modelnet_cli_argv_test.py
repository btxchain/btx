#!/usr/bin/env python3
"""Exercise literal help operands and real help with the standalone CLI."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

CLI = Path(__file__).resolve().parents[2] / "contrib/modelnet/btx-model"


class ModelCliArgvTest(unittest.TestCase):
    def invoke(self, *args):
        cli = runpy.run_path(str(CLI))
        calls = []

        def helper(sock, method, params, **kwargs):
            calls.append((sock, method, params))
            return {"model_id": "fixture", "results": []}, None

        with contextlib.redirect_stdout(io.StringIO()) as output:
            with patch.dict(cli["main"].__globals__, {"_try_rpc": helper}):
                cli["main"](list(args))
        return output.getvalue(), calls

    def test_help_is_a_literal_search_term_in_json_mode(self):
        text, calls = self.invoke("--json", "--socket", "./test.sock", "search", "help")
        self.assertEqual(calls, [("./test.sock", "searchmodels", [{"scope": "LOCAL", "text": "help"}])])
        self.assertEqual(json.loads(text)["results"], [])

    def test_help_is_a_literal_alias_with_a_positional_socket(self):
        text, calls = self.invoke("./test.sock", "alias", "fixture", "help", "--json")
        self.assertEqual(calls, [("./test.sock", "setmodelalias", ["fixture", "help"])])
        self.assertEqual(json.loads(text)["model_id"], "fixture")

    def test_help_can_be_used_as_a_model_reference(self):
        text, calls = self.invoke("--socket=./test.sock", "show", "help", "--json")
        self.assertEqual(calls, [("./test.sock", "showmodel", ["help"])])
        self.assertEqual(json.loads(text)["model_id"], "fixture")

    def test_explicit_help_uses_no_socket(self):
        for args in (
            ("help",),
            ("./missing.sock", "help"),
            ("--socket", "./missing.sock", "help"),
            ("--socket", "./missing.sock", "search", "--help"),
            ("-h",),
        ):
            with self.subTest(args=args):
                text, calls = self.invoke(*args)
                self.assertTrue(text.startswith("usage: btx-model"))
                self.assertEqual(calls, [])

    def test_normal_search_is_unchanged(self):
        text, calls = self.invoke("search", "ordinary", "--json", "--socket", "./test.sock")
        self.assertEqual(calls, [("./test.sock", "searchmodels", [{"scope": "LOCAL", "text": "ordinary"}])])
        self.assertEqual(json.loads(text)["results"], [])


if __name__ == "__main__":
    unittest.main()
