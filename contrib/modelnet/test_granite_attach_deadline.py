"""Check the attach command against a disposable Unix RPC fixture."""

import json
from pathlib import Path
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest


POLLER = Path(__file__).with_name("granite_attach_poll.py")
JOB = {"status": "done", "job_id": "wanted", "model_id": "model"}
MODEL = {"model_id": "model", "bytes": 3, "seeded": True, "bytes_verified": True}


class AttachDeadlineTest(unittest.TestCase):
    def run_poller(self, *, reply_delay=0, status="done"):
        calls = []
        sent_job_reply = threading.Event()

        class Helper(socketserver.StreamRequestHandler):
            def handle(self):
                request = json.loads(self.rfile.readline())
                method = request["method"]
                calls.append((method, request["params"]))
                if method == "getmodeljob":
                    time.sleep(reply_delay)
                    result = {"jobs": [dict(JOB, status=status)]}
                    sent_job_reply.set()
                elif method == "listmodels":
                    result = {"models": [MODEL]}
                else:
                    raise AssertionError(method)
                try:
                    self.wfile.write(json.dumps({"result": result}).encode() + b"\n")
                except BrokenPipeError:
                    # The timed-out client has already closed this test connection.
                    pass

        with tempfile.TemporaryDirectory(prefix="btx-attach-", dir="/tmp") as directory:
            sock = Path(directory) / "helper.sock"
            with socketserver.UnixStreamServer(str(sock), Helper) as server:
                thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
                thread.start()
                try:
                    result = subprocess.run(
                        [sys.executable, str(POLLER), "--sock", str(sock), "--job-id", "wanted",
                         "--expect-bytes", "3", "--timeout", "0.2"],
                        capture_output=True, text=True, timeout=1.5, check=False,
                    )
                    returned_before_reply = not sent_job_reply.is_set()
                finally:
                    server.shutdown()
                    thread.join()
        return result, calls, returned_before_reply

    def test_late_success_still_times_out(self):
        result, calls, returned_before_reply = self.run_poller(reply_delay=0.55)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("getmodeljob timeout", result.stderr)
        self.assertNotIn("GRANITE_ATTACH PASS", result.stdout)
        self.assertTrue(returned_before_reply, "the poller waited for a reply past its deadline")
        self.assertEqual(calls, [("getmodeljob", ["wanted"])])

    def test_timely_success_still_checks_the_catalog(self):
        result, calls, _ = self.run_poller()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('GRANITE_ATTACH PASS {"bytes": 3', result.stdout)
        self.assertEqual(calls, [("getmodeljob", ["wanted"]), ("listmodels", [])])

    def test_unfinished_job_does_not_wait_a_full_poll_interval(self):
        result, calls, _ = self.run_poller(status="running")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("getmodeljob timeout", result.stderr)
        self.assertNotIn("GRANITE_ATTACH PASS", result.stdout)
        self.assertEqual(calls, [("getmodeljob", ["wanted"])])


if __name__ == "__main__":
    unittest.main()
