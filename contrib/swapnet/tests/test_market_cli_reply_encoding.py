"""Check the market wrapper's saved JSON receipt under a legacy locale."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

WRAPPER = Path(__file__).resolve().parents[1] / "tools" / "btx_market.py"
HARNESS = r"""
import getpass
import locale
import os
from pathlib import Path
import runpy
import subprocess
import sys
from contextlib import ExitStack
from unittest.mock import patch

CHILD = r'''
import json
from pathlib import Path
import sys

log, behavior = sys.argv[1:]
request = json.load(sys.stdin)
assert set(request) == {"passphrase"}
with Path(log).open("ab") as stream:
    stream.write(b"exportswaprecovery\n")
if behavior == "refusal":
    sys.stderr.write("fixture refused export\n")
    raise SystemExit(9)
if behavior == "legacy-refusal":
    sys.stderr.buffer.write(b"fixture refused export in caf\xe9\n")
    raise SystemExit(9)
path = "/example/caf\u00e9-\u00c1/recovery.snr" if behavior == "unicode" else "/example/recovery.snr"
result = {"path": path, "sha256": "1" * 64, "encrypted": True}
sys.stdout.buffer.write(json.dumps(result, ensure_ascii=False).encode("utf-8") + b"\n")
'''

wrapper, receipt, trace, behavior = sys.argv[1:]
child_run = subprocess.run
def fixture_run(command, **kwargs):
    assert command == ["fixture-btx-cli", "-regtest=1", "-stdin", "exportswaprecovery"]
    return child_run([sys.executable, "-c", CHILD, trace, behavior], **kwargs)

print("Wrapper locale:", locale.getpreferredencoding(False), file=sys.stderr)
sys.argv = [wrapper, "recovery-export", "--cli", "fixture-btx-cli", "--regtest"]
if receipt != "-":
    sys.argv.extend(("--output", receipt))
with ExitStack() as stack:
    stack.enter_context(patch.object(subprocess, "run", side_effect=fixture_run))
    stack.enter_context(patch.object(getpass, "getpass", return_value="fixture prompt value, never used as a real secret"))
    if behavior == "disk-full":
        stack.enter_context(patch.object(os, "fsync", side_effect=OSError("fixture disk full")))
    runpy.run_path(wrapper, run_name="__main__")
"""


class MarketReplyEncodingTest(unittest.TestCase):
    def invoke(self, behavior, *, save_output=True):
        with tempfile.TemporaryDirectory() as temporary:
            receipt = Path(temporary) / "result.json"
            trace = Path(temporary) / "dispatch.txt"
            env = dict(os.environ, LC_ALL="C", PYTHONUTF8="0", PYTHONCOERCECLOCALE="0", PYTHONIOENCODING="ascii")
            result = subprocess.run(
                [sys.executable, "-c", HARNESS, str(WRAPPER), str(receipt) if save_output else "-", str(trace), behavior],
                env=env, capture_output=True, encoding="utf-8", timeout=15,
            )
            calls = trace.read_text(encoding="ascii").splitlines()
            saved = receipt.read_bytes() if receipt.exists() else None
            print(result.stderr.replace(temporary, "<scratch>").strip())
            print(f"{behavior}: exit={result.returncode}, dispatches={len(calls)}, saved={saved is not None}")
            self.assertEqual(calls, ["exportswaprecovery"])
            return result, saved

    def assert_saved_response(self, behavior, path):
        result, saved = self.invoke(behavior)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("result.json", result.stdout)
        self.assertEqual(json.loads(saved), {"path": path, "sha256": "1" * 64, "encrypted": True})
        self.assertIn(path.encode("utf-8"), saved)

    def test_saves_unicode_reply_exactly(self):
        self.assert_saved_response("unicode", "/example/caf\u00e9-\u00c1/recovery.snr")

    def test_saves_ascii_reply(self):
        self.assert_saved_response("ascii", "/example/recovery.snr")

    def test_prints_unicode_reply_in_documented_stdout_mode(self):
        result, saved = self.invoke("unicode", save_output=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "path": "/example/caf\u00e9-\u00c1/recovery.snr", "sha256": "1" * 64, "encrypted": True,
        })
        self.assertIsNone(saved)

    def test_prints_ascii_reply_in_documented_stdout_mode(self):
        result, saved = self.invoke("ascii", save_output=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "path": "/example/recovery.snr", "sha256": "1" * 64, "encrypted": True,
        })
        self.assertIsNone(saved)

    def test_stdout_native_refusal_has_no_receipt(self):
        result, saved = self.invoke("refusal", save_output=False)
        self.assertEqual((result.returncode, result.stdout, saved), (9, "", None))
        self.assertIn("fixture refused export", result.stderr)

    def test_legacy_diagnostic_preserves_native_exit_code(self):
        result, saved = self.invoke("legacy-refusal", save_output=False)
        self.assertEqual((result.returncode, result.stdout, saved), (9, "", None))
        self.assertIn("fixture refused export", result.stderr)

    def test_native_refusal_removes_incomplete_receipt(self):
        result, saved = self.invoke("refusal")
        self.assertEqual((result.returncode, result.stdout, saved), (9, "", None))
        self.assertIn("fixture refused export", result.stderr)

    def test_saved_receipt_write_failure_removes_incomplete_receipt(self):
        result, saved = self.invoke("disk-full")
        self.assertEqual((result.returncode, result.stdout, saved), (1, "", None))
        self.assertIn("Native operation succeeded, but its result could not be saved", result.stderr)


if __name__ == "__main__":
    unittest.main()
