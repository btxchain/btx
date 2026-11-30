"""Exercise the market frontend with an ordinary mode request and a real fixture child."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

WRAPPER = Path(__file__).resolve().parents[1] / "tools" / "btx_market.py"
CHILD = """
import pathlib, sys, time
receipt, behavior = sys.argv[1:3]
with pathlib.Path(receipt).open("a", encoding="utf-8") as log:
    log.write(sys.stdin.read().strip() + "\\n")
if behavior == "timeout":
    time.sleep(30)
if behavior == "refuse":
    sys.stderr.write("mode refused by fixture")
    sys.exit(7)
print('{"mode":"observe"}')
"""


class MarketCLICompletionTest(unittest.TestCase):
    def invoke(self, behavior):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            request = root / "request.json"
            request.write_text('{"mode":"observe"}')
            child = root / "cli.py"
            child.write_text(CHILD)
            dispatched, output = root / "calls", root / "response"
            real_run = subprocess.run

            def run_child(command, **kwargs):
                self.assertEqual(command, ["test-cli", "-regtest=1", "-stdin", "setswapmode"])
                self.assertEqual(kwargs["timeout"], 180)
                kwargs["timeout"] = 2 if behavior == "timeout" else 10
                return real_run([sys.executable, str(child), str(dispatched), behavior], **kwargs)

            args = [str(WRAPPER), "--cli", "test-cli", "--regtest", "--request", str(request),
                    "--output", str(output), "mode"]
            out, err = StringIO(), StringIO()
            with patch.object(sys, "argv", args), patch.object(subprocess, "run", side_effect=run_child):
                with redirect_stdout(out), redirect_stderr(err), self.assertRaises(SystemExit) as exit_status:
                    runpy.run_path(str(WRAPPER), run_name="__main__")
            self.assertEqual(dispatched.read_text().splitlines(), ['{"mode":"observe"}'])
            return exit_status.exception.code, out.getvalue(), err.getvalue(), output.read_text() if output.exists() else None

    def test_timeout_after_dispatch_is_an_unknown_outcome(self):
        status, out, err, saved = self.invoke("timeout")
        self.assertEqual((status, out, saved), (1, "", None))
        self.assertIn("unknown", err.lower())
        self.assertIn("before retrying", err.lower())

    def test_refusal_and_success_remain_distinct(self):
        status, out, err, saved = self.invoke("refuse")
        self.assertEqual((status, out, err.strip(), saved), (7, "", "mode refused by fixture", None))
        status, out, err, saved = self.invoke("success")
        self.assertEqual((status, err, json.loads(saved)), (0, "", {"mode": "observe"}))
        self.assertTrue(out.strip().endswith("response"))


if __name__ == "__main__":
    unittest.main()
