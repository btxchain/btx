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


class CloudProbeVerdictTest(unittest.TestCase):
    def command(self, subcommand, method, reply):
        cli = runpy.run_path(str(CLI))
        output = io.StringIO()
        code = 0
        rpc = Mock(return_value=reply)
        with contextlib.redirect_stdout(output), patch.dict(cli["main"].__globals__, {"_rpc_dev": rpc}):
            try:
                cli["main"](["--json", "cloud", subcommand])
            except SystemExit as exc:
                code = exc.code
        rpc.assert_called_once()
        self.assertEqual(rpc.call_args.args[1], method)
        return code, json.loads(output.getvalue())

    def test_failed_probe_keeps_helper_diagnostic(self):
        reply = {"configured": True, "probe_ok": False, "probe_error": "store write failed"}
        code, body = self.command("test", "testcloudstorage", reply)
        self.assertEqual(code, 1)
        self.assertIs(body["ok"], False)
        self.assertIs(body["available"], True)
        self.assertEqual(body["result"], reply)

    def test_missing_probe_verdict_cannot_report_success(self):
        code, body = self.command("test", "testcloudstorage", {"configured": True})
        self.assertEqual(code, 1)
        self.assertIs(body["ok"], False)

    def test_healthy_probe(self):
        code, body = self.command("test", "testcloudstorage", {"probe_ok": True})
        self.assertEqual(code, 0)
        self.assertIs(body["ok"], True)
        self.assertIs(body["result"]["probe_ok"], True)

    def test_status_remains_an_inspection(self):
        code, body = self.command("status", "getcloudstorageinfo", {"configured": False})
        self.assertEqual(code, 0)
        self.assertIs(body["available"], True)
        self.assertIs(body["result"]["configured"], False)


if __name__ == "__main__":
    unittest.main()
