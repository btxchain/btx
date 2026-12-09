"""Exercise the market wrapper's JSON handoff under a legacy text locale."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

WRAPPER = Path(__file__).resolve().parents[1] / "tools" / "btx_market.py"
HARNESS = """
import json
import locale
from pathlib import Path
import runpy
import subprocess
import sys
from unittest.mock import patch

trace = Path(sys.argv[1])
print(f"Python default text encoding: {locale.getpreferredencoding(False)}", file=sys.stderr)

def fixture_cli(command, *, input, **kwargs):
    assert command == ["fixture-cli", "-regtest=1", "-stdin", "setswapassetpolicy"]
    with trace.open("a", encoding="utf-8") as log:
        log.write(json.dumps(json.loads(input)) + "\\n")
    return subprocess.CompletedProcess(command, 0, b'{"ready":true}\\n', b"")

sys.argv = sys.argv[2:]
with patch.object(subprocess, "run", side_effect=fixture_cli):
    runpy.run_path(sys.argv[0], run_name="__main__")
"""


class MarketRequestEncodingTest(unittest.TestCase):
    def invoke(self, request_bytes):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            request = root / "request.json"
            request.write_bytes(request_bytes)
            calls = root / "fixture_calls.jsonl"
            command = [
                sys.executable, "-c", HARNESS, str(calls), str(WRAPPER),
                "--cli", "fixture-cli", "--regtest", "--request", str(request),
                "asset-policy",
            ]
            env = {
                **os.environ, "LC_ALL": "C", "PYTHONUTF8": "0",
                "PYTHONCOERCECLOCALE": "0", "PYTHONIOENCODING": "utf-8",
            }
            result = subprocess.run(command, env=env, encoding="utf-8", capture_output=True, timeout=15)
            recorded = [json.loads(line) for line in calls.read_text(encoding="utf-8").splitlines()] if calls.exists() else []
            print(result.stderr.strip())
            print(f"wrapper_exit={result.returncode} fixture_dispatches={len(recorded)}")
            return result, recorded

    def assert_request_is_forwarded(self, cookie_path):
        body = {"policy": {
            "asset": "btc:" + "2" * 64 + ":0:native",
            "rpc_url": "http://127.0.0.1:18443",
            "cookie_path": cookie_path,
        }}
        result, recorded = self.invoke(json.dumps(body, ensure_ascii=False).encode("utf-8"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(recorded, [body])
        self.assertEqual(json.loads(result.stdout), {"ready": True})

    def test_unicode_cookie_path_survives_legacy_locale(self):
        self.assert_request_is_forwarded("/example/café/bitcoin.cookie")

    def test_ascii_request_remains_supported(self):
        self.assert_request_is_forwarded("/example/bitcoin.cookie")

    def test_malformed_utf8_is_rejected_before_dispatch(self):
        result, recorded = self.invoke(b'{"policy":{"cookie_path":"\xff"}}')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(recorded, [])
        self.assertEqual(result.stdout, "")
        self.assertIn("decode", result.stderr.lower())


if __name__ == "__main__":
    unittest.main()
