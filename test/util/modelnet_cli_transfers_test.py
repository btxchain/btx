#!/usr/bin/env python3
"""Exercise btx-model transfer views against a scratch Unix socket."""

import json
from pathlib import Path
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest

CLI = Path(__file__).resolve().parents[2] / "contrib/modelnet/btx-model"

TRANSFERS = [
    {"model_id": "11" * 48, "job_id": "queued-job", "state": "queued", "bytes_per_sec": 0},
    {"model_id": "22" * 48, "job_id": "failed-job", "state": "failed", "bytes_per_sec": 0},
    {"model_id": "33" * 48, "job_id": "running-job", "state": "downloading"},
    {"model_id": "44" * 48, "job_id": "partial-job", "state": "local", "percent": 25},
    {"model_id": "55" * 48, "job_id": "finished-job", "state": "done"},
    {"model_id": "66" * 48, "state": "seeding", "percent": 100},
    {"model_id": "77" * 48, "state": "failed"},
    {"model_id": "88" * 48, "job_id": "historical-job", "state": "failed", "percent": 100},
]
REPLY = {
    "schema_version": 2,
    "transfers": TRANSFERS,
    "count": len(TRANSFERS),
    "active_transfers": 1,
    "automatic_spend_atoms": 0,
}


class TransfersFixture(socketserver.StreamRequestHandler):
    timeout = 2

    def handle(self):
        request = json.loads(self.rfile.readline())
        call = (request["method"], request["params"])
        self.server.calls.append(call)
        reply = {"id": request["id"], "result": None, "error": None}
        if call == ("getmodeltransfers", []):
            reply["result"] = REPLY
        else:
            reply["error"] = {"code": "METHOD_NOT_FOUND"}
        self.wfile.write((json.dumps(reply) + "\n").encode("utf-8"))


class ModelCliTransfersTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="btx-ls-")
        self.addCleanup(work.cleanup)
        self.socket_path = str(Path(work.name) / "modeld.sock")
        self.server = socketserver.UnixStreamServer(self.socket_path, TransfersFixture)
        self.addCleanup(self.server.server_close)
        self.server.calls = []
        worker = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(self.server.shutdown)

    def invoke(self, *args):
        self.server.calls.clear()
        result = subprocess.run(
            [sys.executable, str(CLI), "--json", "--socket", self.socket_path, *args],
            capture_output=True, text=True, timeout=5, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.server.calls, [("getmodeltransfers", [])])
        return json.loads(result.stdout)

    def test_incomplete_keeps_first_time_jobs_without_progress(self):
        for flag in ("--incomplete", "--downloading"):
            with self.subTest(flag=flag):
                result = self.invoke("ls", flag)
                self.assertEqual(result["transfers"], TRANSFERS[:4])
                self.assertEqual(result["count"], 4)
                self.assertEqual(result["filter"], "incomplete")
                self.assertEqual(result["active_transfers"], 1)
                self.assertEqual(result["automatic_spend_atoms"], 0)

    def test_default_ls_and_transfers_remain_unfiltered(self):
        for verb in ("ls", "transfers"):
            with self.subTest(verb=verb):
                self.assertEqual(self.invoke(verb), REPLY)


if __name__ == "__main__":
    unittest.main()
