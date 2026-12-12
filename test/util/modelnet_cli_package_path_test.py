#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Check model package inspection across separate client and helper directories."""

from contextlib import redirect_stdout
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "contrib/modelnet/btx-model"
VECTORS = ROOT / "src/test/data/agent-package"


class ModelCliPackagePathTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.caller = Path(work.name).resolve() / "caller"
        self.helper = self.caller.with_name("helper")
        for directory in (self.caller, self.helper):
            directory.mkdir()
        self.selected = (VECTORS / "model-agent.btx").read_bytes()
        self.other = (VECTORS / "collection-agent.btx").read_bytes()
        (self.caller / "saved model.btx").write_bytes(self.selected)
        (self.helper / "saved model.btx").write_bytes(self.other)
        self.assertNotEqual(self.selected, self.other)
        previous = Path.cwd()
        os.chdir(self.caller)
        self.addCleanup(os.chdir, previous)
        self.main = runpy.run_path(str(CLI))["main"]

    def read_package(self, _sock, method, params, **_kwargs):
        self.assertEqual(method, "inspectbtxpackage")
        (request,) = params
        if "path" in request:
            try:
                content = (self.helper / request["path"]).read_bytes()
            except FileNotFoundError:
                return None, {"code": "INVALID_PARAMETER", "message": "package path"}
        else:
            self.assertEqual(set(request), {"hex"})
            content = bytes.fromhex(request["hex"])
        return {"ok": True, "bytes": len(content), "sha384": hashlib.sha384(content).hexdigest()}, None

    def inspect(self, operand):
        out = StringIO()
        code = 0
        with patch.dict(self.main.__globals__, {"_try_rpc": self.read_package}), redirect_stdout(out):
            try:
                self.main(["--json", "--socket", "scratch.sock", "package", "inspect", operand])
            except SystemExit as error:
                code = error.code
        return code, json.loads(out.getvalue())

    def test_relative_package_reads_the_callers_file(self):
        rc, response = self.inspect("./saved model.btx")
        self.assertEqual(rc, 0)
        result = response["result"]
        print(f"relative inspection selected {result['sha384']} ({result['bytes']} bytes)")
        self.assertEqual(result["sha384"], hashlib.sha384(self.selected).hexdigest())
        self.assertEqual(result["bytes"], len(self.selected))
        self.assertEqual((self.caller / "saved model.btx").read_bytes(), self.selected)
        self.assertEqual((self.helper / "saved model.btx").read_bytes(), self.other)

    def test_explicit_absolute_file_and_hex(self):
        for operand in (str(self.helper / "saved model.btx"), self.other.hex()):
            with self.subTest(operand_kind="absolute" if operand.startswith("/") else "hex"):
                rc, response = self.inspect(operand)
                self.assertEqual(rc, 0)
                self.assertEqual(response["result"]["sha384"], hashlib.sha384(self.other).hexdigest())

    def test_missing_path_remains_an_inspection_error(self):
        rc, response = self.inspect("./missing.btx")
        self.assertEqual(rc, 1)
        self.assertIs(response["ok"], False)
        self.assertIn("package path", response["error"])


if __name__ == "__main__":
    unittest.main()
