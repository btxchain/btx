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
    def run_poller(self, *, reply_delay=0, status="done", job_batches=None,
                   job_id="wanted", deadline=0.2):
        calls = []
        sent_job_reply = threading.Event()
        batches = iter(job_batches or [[dict(JOB, status=status)]])
        last_batch = []

        class Helper(socketserver.StreamRequestHandler):
            def handle(self):
                nonlocal last_batch
                request = json.loads(self.rfile.readline())
                method = request["method"]
                calls.append((method, request["params"]))
                if method == "getmodeljob":
                    time.sleep(reply_delay)
                    last_batch = next(batches, last_batch)
                    wanted = request["params"]
                    rows = [job for job in last_batch if not wanted or job["job_id"] == wanted[0]]
                    result = {"jobs": rows}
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
                    args = ["--job-id", job_id] if job_id else []
                    result = subprocess.run(
                        [sys.executable, str(POLLER), "--sock", str(sock), *args,
                         "--expect-bytes", "3", "--timeout", str(deadline)],
                        env={"JOB_ID": ""},
                        capture_output=True, text=True, timeout=deadline + 1.3, check=False,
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

    def test_previous_success_cannot_replace_the_attached_failure(self):
        previous = dict(JOB, job_id="previous", created_ms=1)
        observed = dict(JOB, status="running", created_ms=2)
        result, calls, _ = self.run_poller(
            job_id=None, deadline=3,
            job_batches=[[observed, previous], [dict(observed, status="failed", last_err="transfer stopped"), previous]],
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("retrieve failed", result.stderr)
        self.assertIn("transfer stopped", result.stderr)
        self.assertNotIn("GRANITE_ATTACH PASS", result.stdout)
        self.assertEqual(calls, [("getmodeljob", []), ("getmodeljob", ["wanted"])])

    def test_a_new_running_job_cannot_replace_the_attached_completion(self):
        observed = dict(JOB, status="running", created_ms=2)
        newer = dict(JOB, job_id="newer", status="running", created_ms=3)
        result, calls, _ = self.run_poller(
            job_id=None, deadline=3,
            job_batches=[[observed], [dict(observed, status="done"), newer]],
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout.split("GRANITE_ATTACH PASS ", 1)[1])
        self.assertEqual(report["job_id"], "wanted")
        self.assertEqual(report["model_id"], "model")
        self.assertEqual(calls, [("getmodeljob", []), ("getmodeljob", ["wanted"]), ("listmodels", [])])

    def test_disappearing_job_cannot_fall_back_to_previous_success(self):
        observed = dict(JOB, status="running", created_ms=2)
        previous = dict(JOB, job_id="previous", created_ms=1)
        result, calls, _ = self.run_poller(
            job_id=None, deadline=3, job_batches=[[observed], [previous]],
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("getmodeljob timeout", result.stderr)
        self.assertNotIn("GRANITE_ATTACH PASS", result.stdout)
        self.assertEqual(calls, [("getmodeljob", []), ("getmodeljob", ["wanted"])])


if __name__ == "__main__":
    unittest.main()
