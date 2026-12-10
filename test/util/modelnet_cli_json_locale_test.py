#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Exercise the standalone ModelNet JSON CLI across stdout encodings."""

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest


CLI = Path(__file__).resolve().parents[2] / "contrib/modelnet/btx-model"
MODEL_ID = "a" * 96
NAME = "Modèle 东京"
CHECKOUT = "/fixture/Modèle 东京"
DISPLAY = {"schema_version": 2, "model_id": MODEL_ID, "name": NAME, "local": True}


class ModelCliJsonLocaleTest(unittest.TestCase):
    def run_cli(self, encoding, verb, method, *, result=None, error=None, json_mode=True):
        env = dict(os.environ, PYTHONIOENCODING=encoding)
        with tempfile.TemporaryDirectory(prefix="btxmn-", dir="/tmp") as tmp:
            path = os.path.join(tmp, "modeld.sock")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.settimeout(5)
                listener.bind(path)
                listener.listen(1)
                command = [sys.executable, "-B", str(CLI)]
                if json_mode:
                    command.append("--json")
                command.extend(["--socket", path, verb, MODEL_ID])
                with subprocess.Popen(
                    command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                ) as proc:
                    try:
                        conn, _ = listener.accept()
                        with conn:
                            conn.settimeout(5)
                            with conn.makefile("rb") as reader:
                                req = json.loads(reader.readline())
                            self.assertEqual(req["method"], method)
                            self.assertEqual(req["params"], [MODEL_ID])
                            reply = {"id": req["id"], "result": result, "error": error}
                            conn.sendall((json.dumps(reply, ensure_ascii=False) + "\n").encode("utf-8"))
                        out, err = proc.communicate(timeout=5)
                    finally:
                        if proc.poll() is None:
                            proc.kill()
                            proc.communicate()
        try:
            data = json.loads(out.decode(encoding))
        except (UnicodeError, json.JSONDecodeError):
            data = None
        print(f"{verb}/{encoding}/json={json_mode}: status={proc.returncode}, "
              f"bytes={len(out)}, parsed={data is not None}, newline={out.endswith(bytes([10]))}, "
              f"encoding_error={b'UnicodeEncodeError' in err}")
        return proc.returncode, data, out, err

    def test_read_existing_non_ascii_model(self):
        rc, data, out, err = self.run_cli("ascii", "show", "showmodel", result=DISPLAY)
        self.assertEqual((rc, err), (0, b""))
        self.assertTrue(out.endswith(b"\n"))
        self.assertEqual(data, DISPLAY)

    def test_read_existing_non_ascii_checkout(self):
        result = {"schema_version": 2, "path": CHECKOUT, "usable_runtime_root": CHECKOUT, "files": []}
        rc, data, out, err = self.run_cli("ascii", "path", "exportmodelpath", result=result)
        self.assertEqual((rc, err), (0, b""))
        self.assertTrue(out.endswith(b"\n"))
        self.assertEqual(data["path"], CHECKOUT)
        self.assertEqual(data["usable_runtime_root"], CHECKOUT)

    def test_refusal_keeps_its_structured_diagnostic_and_status(self):
        rc, data, out, err = self.run_cli(
            "ascii", "show", "showmodel", error={"code": "IO", "message": "cannot read " + CHECKOUT},
        )
        self.assertEqual((rc, err), (1, b""))
        self.assertTrue(out.endswith(b"\n"))
        self.assertIs(data["ok"], False)
        self.assertEqual(data["error"], "showmodel: IO: cannot read " + CHECKOUT)
        self.assertEqual(data["automatic_spend_atoms"], 0)

    def test_ascii_only_receipt_control(self):
        result = dict(DISPLAY, name="Local model")
        rc, data, out, err = self.run_cli("ascii", "show", "showmodel", result=result)
        self.assertEqual((rc, data, err), (0, result, b""))
        self.assertTrue(out.endswith(b"\n"))

    def test_utf8_standard_and_json_control(self):
        for json_mode in (False, True):
            with self.subTest(json_mode=json_mode):
                rc, data, out, _ = self.run_cli("utf-8", "show", "showmodel", result=DISPLAY, json_mode=json_mode)
                self.assertEqual((rc, data), (0, DISPLAY))
                if not json_mode:
                    self.assertIn(NAME.encode("utf-8"), out)


if __name__ == "__main__":
    unittest.main()
