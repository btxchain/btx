#!/usr/bin/env python3
"""Verify that the CLI forwards paths relative to the caller, not to btx-modeld."""
import contextlib
import io
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

CLI = Path(__file__).resolve().parents[2] / "contrib/modelnet/btx-model"


class ModelCliPathsTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        previous = Path.cwd()
        os.chdir(work.name)
        self.addCleanup(os.chdir, previous)
        self.cwd = os.getcwd()
        self.cli = runpy.run_path(str(CLI))
        self.calls = []

    def run_cli(self, *args):
        def helper(_socket, method, params, **kwargs):
            self.calls.append((method, params))
            return {}, None

        with patch.dict(self.cli["main"].__globals__, {"_try_rpc": helper}), contextlib.redirect_stdout(io.StringIO()):
            self.cli["main"](["--json", "--socket", "scratch.sock", *args])

    def test_preview_and_host_use_the_callers_directory(self):
        self.run_cli("preview", "./model inputs")
        self.run_cli("host", "./model inputs", '{"publish":false,"pin":false}')
        self.assertEqual(self.calls, [
            ("previewmodelimport", [os.path.join(self.cwd, "./model inputs")]),
            ("hostmodel", [os.path.join(self.cwd, "./model inputs"), {"publish": False, "pin": False}]),
        ])

    def test_relative_card_uses_its_local_path_and_free_only(self):
        Path("local.btx").write_text(self.cli["MODEL_URI_EXAMPLE"] + "\n", encoding="utf-8")
        self.run_cli("host", "local.btx")
        self.assertEqual(self.calls, [("getmodel", [os.path.join(self.cwd, "local.btx"), "FREE_ONLY"])])

    def test_absolute_and_literal_uri_are_unchanged(self):
        absolute = os.path.join(self.cwd, "model.safetensors")
        token = self.cli["MODEL_URI_EXAMPLE"]
        self.run_cli("preview", absolute)
        self.run_cli("host", token)
        self.assertEqual(self.calls, [("previewmodelimport", [absolute]), ("getmodel", [token, "FREE_ONLY"])])

    def test_path_spelling_and_empty_input_are_preserved_for_the_helper(self):
        self.run_cli("preview", "linked/../model.safetensors")
        self.run_cli("host", "")
        self.run_cli("preview", "~/literal")
        self.assertEqual(self.calls[0], ("previewmodelimport", [os.path.join(self.cwd, "linked/../model.safetensors")]))
        self.assertEqual(self.calls[1][1][0], "")
        self.assertEqual(self.calls[2], ("previewmodelimport", [os.path.join(self.cwd, "~/literal")]))

    def test_rejected_suffix_stops_before_rpc(self):
        with self.assertRaises(SystemExit):
            self.run_cli("host", "model.pt")
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
