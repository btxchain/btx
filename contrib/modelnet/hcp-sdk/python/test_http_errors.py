#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Loopback HTTP error, 202 unknown, and timeout tests for the HCP/1 Python SDK."""

from __future__ import annotations

import json
import sys
import threading
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import btx_hcp  # noqa: E402
from btx_hcp import HcpClient, HcpError  # noqa: E402


class _ScenarioHandler(BaseHTTPRequestHandler):
    def _respond(self):
        self.server.hits.append(self.path)
        mode = self.server.mode
        if mode == "202_json":
            body = json.dumps({"operation_id": "op-42", "state": "ACCEPTED"}).encode("utf-8")
            self.send_response(202)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if mode == "202_empty":
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if mode == "202_non_json":
            body = b"accepted-async"
            self.send_response(202)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if mode == "202_json_list":
            body = b'["queued"]'
            self.send_response(202)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if mode == "html_502":
            body = b"<html><body><h1>502 Bad Gateway</h1></body></html>"
            self.send_response(502)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if mode == "non_utf8_500":
            body = b"\xff\xfe\x80upstream-error"
            self.send_response(500)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if mode == "timeout":
            self.server.release_timeout.wait(timeout=2.0)
            try:
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")
            except OSError:
                pass
            return
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        self._respond()

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        if length:
            self.rfile.read(length)
        self._respond()

    def log_message(self, fmt, *args):  # noqa: ARG002
        return


class TestHcpHttpErrors(unittest.TestCase):
    def setUp(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _ScenarioHandler)
        self.httpd.hits = []
        self.httpd.mode = "ok"
        self.httpd.release_timeout = threading.Event()
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.client = HcpClient(f"http://127.0.0.1:{self.port}")

    def tearDown(self):
        self.httpd.release_timeout.set()
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)

    def test_hcp_error_unknown_flag(self):
        self.assertTrue(HcpError("UNKNOWN", "timeout", 0).unknown)
        self.assertTrue(HcpError("HTTP", "accepted", 202).unknown)
        self.assertFalse(HcpError("HTTP", "bad gateway", 502).unknown)

    def test_202_json_dict_merges_unknown_and_status(self):
        self.httpd.mode = "202_json"
        out = self.client.submit_finance_intent("intent-1")
        self.assertTrue(out["unknown"])
        self.assertEqual(out["status"], 202)
        self.assertEqual(out["operation_id"], "op-42")
        self.assertEqual(out["state"], "ACCEPTED")
        self.assertEqual(len(self.httpd.hits), 1)

    def test_202_empty_and_non_json_return_unknown(self):
        self.httpd.mode = "202_empty"
        self.assertEqual(self.client.submit_finance_intent("intent-2"), {"status": 202, "unknown": True})

        self.httpd.mode = "202_non_json"
        self.assertEqual(self.client.submit_finance_intent("intent-3"), {"status": 202, "unknown": True})

        self.httpd.mode = "202_json_list"
        self.assertEqual(
            self.client.submit_finance_intent("intent-4"),
            {"status": 202, "unknown": True, "detail": ["queued"]},
        )

    def test_502_html_and_500_non_utf8_raise_hcp_http_error(self):
        self.httpd.mode = "html_502"
        with self.assertRaises(HcpError) as ctx:
            self.client.get_profile()
        self.assertEqual(ctx.exception.code, "HTTP")
        self.assertEqual(ctx.exception.status, 502)
        self.assertFalse(ctx.exception.unknown)
        self.assertIn("502 Bad Gateway", str(ctx.exception))

        self.httpd.mode = "non_utf8_500"
        with self.assertRaises(HcpError) as ctx:
            self.client.get_profile()
        self.assertEqual(ctx.exception.code, "HTTP")
        self.assertEqual(ctx.exception.status, 500)
        self.assertFalse(ctx.exception.unknown)
        self.assertIn("\ufffd", str(ctx.exception))
        self.assertIn("upstream-error", str(ctx.exception))

    def test_socket_timeout_maps_to_unknown_error(self):
        self.httpd.mode = "timeout"
        fast_client = HcpClient(f"http://127.0.0.1:{self.port}", timeout=0.1)
        with self.assertRaises(HcpError) as ctx:
            fast_client.submit_finance_intent("intent-timeout")
        self.assertEqual(ctx.exception.code, "UNKNOWN")
        self.assertEqual(ctx.exception.status, 0)
        self.assertTrue(ctx.exception.unknown)
        self.assertEqual(len(self.httpd.hits), 1)

    def test_urlerror_wrapping_timeout_maps_to_unknown_error(self):
        with mock.patch.object(
            btx_hcp._OPENER,
            "open",
            side_effect=urllib.error.URLError(TimeoutError("timed out")),
        ):
            with self.assertRaises(HcpError) as ctx:
                self.client.submit_finance_intent("intent-url-timeout")
        self.assertEqual(ctx.exception.code, "UNKNOWN")
        self.assertEqual(ctx.exception.status, 0)
        self.assertTrue(ctx.exception.unknown)


if __name__ == "__main__":
    unittest.main()
