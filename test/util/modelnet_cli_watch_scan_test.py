#!/usr/bin/env python3
"""Exercise btx-model watch-scan against a scratch Unix-socket helper."""

import json
import os
from pathlib import Path
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest

CLI = Path(__file__).resolve().parents[2] / "contrib/modelnet/btx-model"
WATCH = "watch inputs"


class WatchScanFixture(socketserver.StreamRequestHandler):
    timeout = 2

    def handle(self):
        request = json.loads(self.rfile.readline())
        method, params = request["method"], request["params"]
        self.server.calls.append((method, params))
        reply = {"id": request["id"], "result": None, "error": None}
        if method != "scanmodelwatch":
            reply["error"] = {"code": "METHOD_NOT_FOUND"}
        else:
            watch = (params[0] if params else "") or self.server.configured_watch
            # Like the native helper, open relative paths in the helper's directory.
            directory = self.server.directory / watch
            if not directory.is_dir():
                reply["error"] = {"code": "INVALID_PARAMETER", "message": "watch dir missing"}
            else:
                reply["result"] = {
                    "watch_dir": watch,
                    "files": sorted(entry.name for entry in directory.iterdir() if entry.is_file()),
                }
        self.wfile.write((json.dumps(reply) + "\n").encode("utf-8"))


class ModelCliWatchScanTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="btx-watch-")
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        self.caller = root / "caller"
        self.helper = root / "helper"
        self.watch = self.caller / WATCH
        self.make_watch(self.watch, "caller.txt")
        self.make_watch(self.helper / "configured", "configured.txt")

        self.socket_path = root / "watch.sock"
        self.server = socketserver.UnixStreamServer(str(self.socket_path), WatchScanFixture)
        self.addCleanup(self.server.server_close)
        self.server.directory = self.helper
        self.server.configured_watch = "configured"
        self.server.calls = []
        worker = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(self.server.shutdown)

    @staticmethod
    def make_watch(directory, filename):
        directory.mkdir(parents=True)
        (directory / filename).touch()

    def assert_scan(self, args, params, watch, filename):
        proc = subprocess.run(
            [sys.executable, str(CLI), "--json", "--socket", str(self.socket_path), "watch-scan", *args],
            cwd=self.caller, capture_output=True, text=True, timeout=5, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["files"], [filename])
        self.assertEqual(json.loads(proc.stdout)["watch_dir"], watch)
        self.assertEqual(self.server.calls, [("scanmodelwatch", params)])

    def test_relative_override_uses_callers_directory(self):
        relative = f"./{WATCH}"
        expected = os.path.join(self.caller.resolve(), relative)
        self.assert_scan((relative,), [expected], expected, "caller.txt")

    def test_same_name_in_helper_directory_does_not_win(self):
        self.make_watch(self.helper / WATCH, "helper.txt")
        expected = str(self.watch.resolve())
        self.assert_scan((WATCH,), [expected], expected, "caller.txt")

    def test_absolute_override_is_preserved(self):
        absolute = str(self.watch)
        self.assert_scan((absolute,), [absolute], absolute, "caller.txt")

    def test_omitted_override_uses_configured_directory(self):
        self.assert_scan((), [], "configured", "configured.txt")

    def test_empty_override_uses_configured_directory(self):
        self.assert_scan(("",), [""], "configured", "configured.txt")


if __name__ == "__main__":
    unittest.main()
