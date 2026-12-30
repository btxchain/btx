#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see COPYING.

import contextlib
import io
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock, patch


CLI = Path(__file__).resolve().parents[2] / "contrib/modelnet/btx-model"
OPTIONS = [
    "--endpoint", "https://modelnet-fixture.invalid",
    "--bucket", "fixture",
    "--credential-ref", "env:BTX_FIXTURE_CREDENTIAL",
    "--transport", "fake",
]


class CloudAddTest(unittest.TestCase):
    def setUp(self):
        self.cli = runpy.run_path(str(CLI))
        self.rpc = Mock(return_value={"applied": True, "automatic_spend_atoms": 0})
        patcher = patch.dict(self.cli["main"].__globals__, {"_rpc_dev": self.rpc})
        patcher.start()
        self.addCleanup(patcher.stop)

    def add(self, *options):
        self.rpc.reset_mock()
        output = io.StringIO()
        code = 0
        with contextlib.redirect_stdout(output):
            try:
                self.cli["main"](["--json", "cloud", "add", *OPTIONS, *options])
            except SystemExit as exc:
                code = exc.code
        return code, json.loads(output.getvalue())

    def payload(self):
        self.rpc.assert_called_once()
        _, method, [[config]] = self.rpc.call_args.args
        self.assertEqual(method, "setcloudstorage")
        return config

    def test_documented_command_generates_a_new_key_for_each_invocation(self):
        with patch.object(self.cli["secrets"], "token_hex", side_effect=["first-key", "second-key"]):
            self.assertEqual(self.add()[0], 0)
            first = self.payload()
            self.assertEqual(self.add()[0], 0)
            second = self.payload()
        self.assertEqual((first.get("idempotency_key"), second.get("idempotency_key")), ("first-key", "second-key"))
        self.assertEqual(first["credential_ref"], "BTX_FIXTURE_CREDENTIAL")
        self.assertEqual(first["credential_ref_kind"], "env")
        self.assertIs(first["use_fake"], True)
        self.assertEqual(first["automatic_spend_atoms"], 0)

    def test_explicit_retry_forwards_the_same_key_and_request(self):
        self.assertEqual(self.add("--idempotency-key", "setup-fixture")[0], 0)
        first = self.payload()
        self.assertEqual(first["idempotency_key"], "setup-fixture")
        self.assertEqual(self.add("--idempotency-key=setup-fixture")[0], 0)
        self.assertEqual(self.payload(), first)

    def test_blank_key_is_rejected_before_rpc(self):
        code, reply = self.add("--idempotency-key", " ")
        self.assertEqual(code, 2)
        self.assertIn("must be nonempty", reply["error"])
        self.rpc.assert_not_called()


if __name__ == "__main__":
    unittest.main()
