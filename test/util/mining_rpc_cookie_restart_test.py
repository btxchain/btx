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
    def run_required_backend(self, replies, max_loops):
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                requests.append(request["method"])
                status, result, error = replies[len(requests) - 1] if len(requests) <= len(replies) else (500, None, None)
                body = json.dumps({"id": request["id"], "result": result, "error": error}).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with tempfile.TemporaryDirectory() as work, HTTPServer(("127.0.0.1", 0), Handler) as server:
            cookie = Path(work) / "warmup.cookie"
            cookie.write_text("__cookie__:fixture-warmup")
            worker = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
            worker.start()
            try:
                proc = subprocess.run(
                    [sys.executable, "-B", str(SCRIPT), "--rpcconnect=127.0.0.1",
                     f"--rpcport={server.server_port}", f"--rpccookiefile={cookie}",
                     "--require-backend=metal", "--max-backend-fallbacks=0", "--address=fixture-only",
                     f"--max-loops={max_loops}", "--sleep=0"],
                    env={**os.environ, "HOME": work}, capture_output=True, text=True, timeout=15,
                )
            finally:
                server.shutdown()
                worker.join(5)

        return proc, requests

    def test_required_backend_waits_for_daemon_warmup(self):
        warmup = (500, None, {"code": -28, "message": "Loading block index"})
        healthy = (200, {"backend_runtime": {"active_backend": "metal"}}, None)
        first_block = (200, ["fixture-before-restart"], None)
        recovered_block = (200, ["fixture-after-warmup"], None)
        for already_mining in (False, True):
            with self.subTest(already_mining=already_mining):
                previous = [healthy, first_block] if already_mining else []
                proc, requests = self.run_required_backend(
                    [*previous, warmup, healthy, recovered_block], max_loops=3 if already_mining else 2,
                )
                earlier_requests = ["getmininginfo", "generatetoaddress"] if already_mining else []
                earlier_blocks = ["fixture-before-restart"] if already_mining else []
                print(json.dumps({"already_mining": already_mining, "exit": proc.returncode,
                                  "methods": requests, "stdout": proc.stdout.splitlines()}), flush=True)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(requests, [*earlier_requests, "getmininginfo", "getmininginfo", "generatetoaddress"])
                self.assertEqual(proc.stdout.splitlines(), [*earlier_blocks, "fixture-after-warmup"])

    def test_required_backend_still_refuses_other_failures(self):
        scenarios = (
            ("backend-mismatch", (200, {"backend_runtime": {"active_backend": "cpu"}}, None)),
            ("fallback-limit", (200, {"backend_runtime": {
                "active_backend": "metal", "metal_fallbacks_to_cpu": 1,
            }}, None)),
            ("other-http-error", (500, None, {"code": -1, "message": "Operation failed"})),
        )
        for name, reply in scenarios:
            with self.subTest(case=name):
                proc, requests = self.run_required_backend([reply], max_loops=2)
                print(json.dumps({"case": name, "exit": proc.returncode, "methods": requests}), flush=True)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertEqual(requests, ["getmininginfo"])
                self.assertEqual(proc.stdout, "")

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

    def test_default_cookie_refresh_retries_and_keeps_startup_and_backend_guards(self):
        for case in ("unguarded", "strict", "backend mismatch", "missing at startup"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as work:
                cookie = Path(work) / ".cookie"
                config = Path(work) / "btx.conf"
                config.write_text("")
                old = "Basic " + base64.b64encode(b"__cookie__:fixture-before").decode()
                new = "Basic " + base64.b64encode(b"__cookie__:fixture-after").decode()
                if case != "missing at startup":
                    cookie.write_text("__cookie__:fixture-before")
                strict = case in ("strict", "backend mismatch")
                responses = []
                generated = 0
                deferred = 0

                class Handler(BaseHTTPRequestHandler):
                    def log_message(self, *args):
                        pass

                    def do_POST(self):
                        nonlocal generated, deferred
                        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                        method = request["method"]
                        if generated == 1 and deferred == 0:
                            cookie.unlink()
                            deferred = 1
                        elif deferred == 1:
                            cookie.write_text("__cookie__:fixture-after")
                            deferred = 2

                        auth = self.headers["Authorization"]
                        expected_auth = new if deferred else old
                        status = 200
                        result = None
                        if not cookie.is_file() or auth != expected_auth:
                            status = 401
                        elif method == "getmininginfo":
                            backend = "cpu" if case == "backend mismatch" else "metal"
                            result = {"backend_runtime": {"active_backend": backend}}
                        elif method == "generatetoaddress":
                            generated += 1
                            result = [f"fixture-generation-{generated}"]
                        else:
                            status = 400
                        responses.append((method, status))
                        self.send_response(status)
                        self.end_headers()
                        self.wfile.write(json.dumps({"result": result, "error": None}).encode())

                with HTTPServer(("127.0.0.1", 0), Handler) as server:
                    worker = threading.Thread(target=server.serve_forever, daemon=True)
                    worker.start()
                    try:
                        proc = subprocess.run(
                            [sys.executable, "-B", str(SCRIPT), "--rpcconnect=127.0.0.1",
                             f"--rpcport={server.server_port}", f"--datadir={work}", f"--conf={config}",
                             "--require-backend=metal" if strict else "--require-backend=",
                             "--max-backend-fallbacks=0", "--address=fixture-only", "--max-loops=4", "--sleep=0"],
                            env={**os.environ, "HOME": work}, capture_output=True, text=True, timeout=15,
                        )
                    finally:
                        server.shutdown()
                        worker.join(5)
                print(json.dumps({"default_cookie_case": case, "exit": proc.returncode,
                                  "responses": responses, "stdout": proc.stdout.splitlines()}), flush=True)
                if case == "missing at startup":
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn("cannot authenticate to JSON-RPC", proc.stderr)
                    self.assertEqual(responses, [])
                elif case == "backend mismatch":
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn("backend requirement failed:", proc.stderr)
                    self.assertEqual(responses, [("getmininginfo", 200)])
                else:
                    self.assertEqual(proc.returncode, 0, proc.stderr.replace(work, "<temporary>"))
                    generate = ("generatetoaddress", 200)
                    backend = ("getmininginfo", 200)
                    expected = ([backend, generate, ("getmininginfo", 401),
                                 ("getmininginfo", 401), backend, generate] if strict else
                                [generate, ("generatetoaddress", 401), ("generatetoaddress", 401), generate])
                    self.assertEqual(responses, expected)
                    self.assertEqual(proc.stdout.splitlines(), ["fixture-generation-1", "fixture-generation-2"])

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
