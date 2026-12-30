#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A stale mining PID file whose PID now belongs to another process.

After a crash or reboot live-mining-loop.pid and btxd-supervised.pid stay
behind. Neither start, stop nor the supervisor may take the process that has
the PID now for its own. The other process here is a real one.
"""
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

MINING = Path(__file__).resolve().parents[2] / "contrib" / "mining"
STUB_CLI = """#!/bin/sh
for arg in "$@"; do
  case "$arg" in
    stop) echo stop >> "$STATE/calls"; exit 0;;
    getblockcount|getmininginfo|generatetoaddress)
      [ -e "$STATE/node-started" ] || { echo "error: could not connect" >&2; exit 1; }
      case "$arg" in
        getblockcount) echo 1;;
        getmininginfo) echo '{"chain_guard":{"healthy":true,"should_pause_mining":false,"reason":"ok"}}';;
        *) echo '["block"]';;
      esac
      exit 0;;
  esac
done
echo '{}'
"""


@unittest.skipIf(os.name == "nt", "POSIX shell scripts")
@unittest.skipUnless(shutil.which("jq"), "jq is not installed")
class MiningStalePidfileTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.results = self.root / "results"
        self.results.mkdir()
        self.pidfile = self.results / "live-mining-loop.pid"
        self.other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
        self.addCleanup(self.other.wait)
        self.addCleanup(self.other.kill)
        cli = self.root / "stub-cli"
        cli.write_text(STUB_CLI)
        node = self.root / "stub-node"
        node.write_text('#!/bin/sh\ntouch "$STATE/node-started"\n')
        cli.chmod(0o700)
        node.chmod(0o700)
        self.options = [f"--results-dir={self.results}", f"--cli={cli}", f"--daemon={node}", "--address=fixture-only"]
        self.env = {**os.environ, "STATE": str(self.root), "BTX_MINING_HOST_OS_FOR_TEST": "Linux",
                    "BTX_MINING_USE_DEFAULT_BOOTSTRAP_PEERS": "0", "BTX_MINING_WAIT_FOR_RPC_SECS": "2",
                    "BTX_MINING_STOP_WAIT_SECS": "1"}

    def run_script(self, name, *args):
        return subprocess.run(["bash", str(MINING / name), *args], env=self.env, cwd=self.root,
                              capture_output=True, text=True, timeout=60)

    def assert_other_untouched(self):
        time.sleep(0.2)
        self.assertIsNone(self.other.poll(), "the unrelated process was stopped")

    def test_stop_leaves_the_other_process_alone(self):
        self.pidfile.write_text(f"{self.other.pid}\n")
        proc = self.run_script("stop-live-mining.sh", f"--results-dir={self.results}")
        self.assert_other_untouched()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(self.pidfile.exists())

    def test_start_mines_and_stop_ends_it(self):
        self.pidfile.write_text(f"{self.other.pid}\n")
        proc = self.run_script("start-live-mining.sh", *self.options, "--sleep=1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Started live mining loop", proc.stdout)
        loop_pid = int(self.pidfile.read_text())
        self.addCleanup(self.kill_quietly, loop_pid)
        self.assertNotEqual(loop_pid, self.other.pid)

        again = self.run_script("start-live-mining.sh", *self.options, "--sleep=1")
        self.assertIn(f"already running with PID {loop_pid}", again.stdout)

        self.run_script("stop-live-mining.sh", f"--results-dir={self.results}")
        with self.assertRaises(ProcessLookupError):
            os.kill(loop_pid, 0)
        self.assert_other_untouched()

    def test_supervisor_starts_the_node(self):
        (self.results / "btxd-supervised.pid").write_text(f"{self.other.pid}\n")
        self.env["BTX_MINING_MAX_LOOPS"] = "3"
        self.run_script("live-mining-loop.sh", *self.options, "--sleep=0")
        self.assertTrue((self.root / "node-started").exists(), "the node was never started")
        self.assertIn("block", (self.results / "live-mining-loop.log").read_text())
        self.assert_other_untouched()

    @staticmethod
    def kill_quietly(pid):
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


if __name__ == "__main__":
    unittest.main()
