#!/usr/bin/env python3
"""Check the reply deadline selected by the standalone ModelNet CLI."""

import contextlib
import io
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch


CLI = Path(__file__).resolve().parents[2] / "contrib/modelnet/btx-model"
MODEL_ID = "12" * 48
LONG_REPLY_S = 24 * 60 * 60


class ModelCliLongArtifactOpsTest(unittest.TestCase):
    def run_cli(self, *args, error=None):
        cli = runpy.run_path(str(CLI))
        self.calls = []

        def helper(_sock, method, params, *, timeout=60.0):
            self.calls.append((method, params, timeout))
            if error:
                return None, error
            return {"model_id": MODEL_ID, "automatic_spend_atoms": 0}, None

        with patch.dict(cli["main"].__globals__, {"_try_rpc": helper}), contextlib.redirect_stdout(io.StringIO()):
            cli["main"](["--json", "--socket", "scratch.sock", *args])

    def test_artifact_operations_use_long_reply_deadlines(self):
        for args, method in (
            (("host", "/tmp/model.safetensors"), "hostmodel"),
            (("path", MODEL_ID), "exportmodelpath"),
            (("watch-scan",), "scanmodelwatch"),
        ):
            with self.subTest(method=method):
                self.run_cli(*args)
                self.assertEqual([(call[0], call[2]) for call in self.calls], [(method, LONG_REPLY_S)])

    def test_default_read_and_card_route_keep_their_deadlines(self):
        self.run_cli("transfers")
        self.assertEqual(self.calls, [("getmodeltransfers", [], 60.0)])
        uri = runpy.run_path(str(CLI))["MODEL_URI_EXAMPLE"]
        self.run_cli("host", uri)
        self.assertEqual(self.calls, [("getmodel", [uri, "FREE_ONLY"], LONG_REPLY_S)])

    def test_host_still_returns_a_helper_error(self):
        with self.assertRaises(SystemExit) as exit:
            self.run_cli("host", "/tmp/model.safetensors", error={"code": "IO", "message": "fixture refusal"})
        self.assertEqual(exit.exception.code, 1)
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0][0], "hostmodel")


if __name__ == "__main__":
    unittest.main()
