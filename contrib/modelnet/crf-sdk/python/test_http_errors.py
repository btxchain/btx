#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Loopback HTTP error and redirect tests for the CRF v1.1 Python SDK."""

from __future__ import annotations

import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from btx_cr11 import CognitiveReserveClient, Cr11Error  # noqa: E402


def _noop_auth(_method: str, _url: str) -> dict[str, str]:
    return {}


class _ScenarioHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.server.hits.append(self.path)
        mode = self.server.mode
        if mode == "redirect":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_address[1]}/redirected")
            self.end_headers()
            return
        if mode == "html_502":
            body = b"<html><body><h1>502 Bad Gateway</h1></body></html>"
            self.send_response(502)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if mode == "empty_503":
            self.send_response(503)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if mode == "non_utf8_500":
            body = b"\xff\xfe\x80gateway-error"
            self.send_response(500)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if mode == "json_400":
            body = json.dumps({"error": "bad_request"}).encode("utf-8")
            self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):  # noqa: ARG002
        return


class TestCr11HttpErrors(unittest.TestCase):
    def setUp(self):
        self.validated: list[tuple[str, object]] = []
        self.httpd = HTTPServer(("127.0.0.1", 0), _ScenarioHandler)
        self.httpd.hits = []
        self.httpd.mode = "ok"
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.client = CognitiveReserveClient(
            f"http://127.0.0.1:{self.port}",
            _noop_auth,
            self._record_validate,
            lab_origin="http://127.0.0.1",
        )

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)

    def _record_validate(self, schema: str, value: object) -> None:
        self.validated.append((schema, value))

    def test_302_redirect_raises_explicit_policy_error(self):
        self.httpd.mode = "redirect"
        with self.assertRaises(Cr11Error) as ctx:
            self.client.getCognitiveReserveExtension()
        self.assertEqual(ctx.exception.code, "REDIRECT_REQUIRES_EXPLICIT_PROVIDER_POLICY")
        self.assertEqual(ctx.exception.status, 302)
        self.assertIn("/redirected", str(ctx.exception))
        self.assertEqual(len(self.httpd.hits), 1)

    def test_502_html_error_raises_cr11_http_error(self):
        self.httpd.mode = "html_502"
        with self.assertRaises(Cr11Error) as ctx:
            self.client.getCognitiveReserveExtension()
        self.assertEqual(ctx.exception.code, "HTTP")
        self.assertEqual(ctx.exception.status, 502)
        self.assertIn("502 Bad Gateway", str(ctx.exception))

    def test_503_empty_error_body_raises_cr11_http_error(self):
        self.httpd.mode = "empty_503"
        with self.assertRaises(Cr11Error) as ctx:
            self.client.getCognitiveReserveExtension()
        self.assertEqual(ctx.exception.code, "HTTP")
        self.assertEqual(ctx.exception.status, 503)

    def test_500_non_utf8_error_body_raises_cr11_http_error(self):
        self.httpd.mode = "non_utf8_500"
        with self.assertRaises(Cr11Error) as ctx:
            self.client.getCognitiveReserveExtension()
        self.assertEqual(ctx.exception.code, "HTTP")
        self.assertEqual(ctx.exception.status, 500)
        self.assertIn("\ufffd", str(ctx.exception))
        self.assertIn("gateway-error", str(ctx.exception))

    def test_400_json_error_validates_and_raises_cr11_http_error(self):
        self.httpd.mode = "json_400"
        with self.assertRaises(Cr11Error) as ctx:
            self.client.getCognitiveReserveExtension()
        self.assertEqual(ctx.exception.code, "HTTP")
        self.assertEqual(ctx.exception.status, 400)
        self.assertEqual(self.validated, [("Error", {"error": "bad_request"})])


if __name__ == "__main__":
    unittest.main()
