#!/usr/bin/env python3
"""Exercise the Python keepalive CLI through a simulated daemon restart."""
import base64
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / "contrib/mining/live-mining-loop.py"


class MiningRpcCookieRestartTest(unittest.TestCase):
    def run_restart(self, missing_cookie, config_fallback=False):
        with tempfile.TemporaryDirectory() as work:
            cookie = Path(work) / "custom.cookie"
            old = "__cookie__:fixture-old"
            new = "__cookie__:fixture-new"
            cookie.write_text(old)
            config = Path(work) / "btx.conf"
            if config_fallback:
                config.write_text("rpcuser=fixture-config\nrpcpassword=fixture-config-pass\n")
            requests = []

            def credential_header(value):
                return "Basic " + base64.b64encode(value.encode()).decode()

            class Handler(BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass

                def do_POST(self):
                    request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                    auth = self.headers["Authorization"]
                    number = len(requests) + 1
                    events = {"method": request["method"]}
                    requests.append(events)
                    if number == 2:
                        if missing_cookie:
                            cookie.unlink()
                        else:
                            cookie.write_text(new)
                        events["result"] = "disconnect"
                        self.close_connection = True
                        return

                    wanted = old if number == 1 else new
                    if number == 3 and missing_cookie:
                        cookie.write_text(new)
                    if auth != credential_header(wanted):
                        events["result"] = "unauthorized"
                        self.send_response(401)
                        self.end_headers()
                        return
                    events["result"] = "accepted"
                    self.send_response(200)
                    self.end_headers()
                    # A marker from the responder, with no simulated chain or mining.
                    self.wfile.write(json.dumps({"result": [f"fixture-reply-{number}"], "error": None}).encode())

            with HTTPServer(("127.0.0.1", int(os.environ.get("BTX_TEST_MINING_PORT", "0"))), Handler) as server:
                worker = threading.Thread(target=server.serve_forever, daemon=True)
                worker.start()
                try:
                    proc = subprocess.run(
                        [sys.executable, "-B", str(SCRIPT), "--rpcconnect=127.0.0.1",
                         f"--rpcport={server.server_port}", f"--rpccookiefile={cookie}", f"--conf={config}",
                         "--require-backend=", "--address=fixture-only", "--max-loops=4", "--sleep=0"],
                        env={**os.environ, "HOME": work}, capture_output=True, text=True, timeout=15,
                    )
                finally:
                    server.shutdown()
                    worker.join(5)

            output = proc.stdout.splitlines()
            actual = [request["result"] for request in requests]
            print(json.dumps({"cookie_temporarily_absent": missing_cookie, "config_fallback": config_fallback, "exit": proc.returncode,
                              "responses": actual, "stdout": output}), flush=True)
            self.assertEqual(proc.returncode, 0, proc.stderr.replace(work, "<temporary>"))
            self.assertEqual({request["method"] for request in requests}, {"generatetoaddress"})
            self.assertEqual(actual, ["accepted", "disconnect",
                                      "unauthorized" if missing_cookie else "accepted", "accepted"])
            expected = ["fixture-reply-1", "fixture-reply-4"] if missing_cookie else [
                "fixture-reply-1", "fixture-reply-3", "fixture-reply-4"
            ]
            self.assertEqual(output, expected)

    def test_recovers_from_cookie_gap(self):
        self.run_restart(missing_cookie=True)

    def test_recovers_from_immediate_cookie_rotation(self):
        self.run_restart(missing_cookie=False)

    def test_explicit_cookie_restarts_with_config_credentials_present(self):
        self.run_restart(missing_cookie=True, config_fallback=True)

    def test_preserves_explicit_password_pair_and_config_only(self):
        spec = importlib.util.spec_from_file_location("mining_loop_fixture", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as work:
            config = Path(work) / "btx.conf"
            config.write_text("rpcuser=fixture-config\nrpcpassword=fixture-config-pass\n")
            cookie = Path(work) / "custom.cookie"
            cookie.write_text("__cookie__:fixture-cookie")
            choices = (
                ([f"--rpccookiefile={cookie}", "--rpcuser=fixture-flag", "--rpcpassword=fixture-flag-pass"],
                 "fixture-flag:fixture-flag-pass"),
                ([], "fixture-config:fixture-config-pass"),
            )
            for flags, expected in choices:
                with self.subTest(explicit=bool(flags)):
                    args = module.parse_args([f"--conf={config}", *flags])
                    config_result = module.resolve_rpc_config(args)
                    self.assertEqual(config_result.auth_header(),
                                     "Basic " + base64.b64encode(expected.encode()).decode())


if __name__ == "__main__":
    unittest.main()
