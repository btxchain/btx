# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Security tests for HCP/1 Python SDK path validation and redirect handling."""
from __future__ import annotations

import http.server
import json
import sys
import threading
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from btx_hcp import HcpClient, HcpError  # noqa: E402
from mcp_wrapper import HcpMcpWrapper  # noqa: E402


class _CaptureHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.server.hits.append((self.path, dict(self.headers)))
        if self.server.redirect_to:
            self.send_response(302)
            self.send_header("Location", self.server.redirect_to)
            self.end_headers()
            return
        body = json.dumps({"path": self.path, "ok": True}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):  # noqa: A002
        pass


def _start_server(redirect_to: str | None = None):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _CaptureHandler)
    srv.hits = []
    srv.redirect_to = redirect_to
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, t


class HcpClientSecurityTests(unittest.TestCase):
    def test_rejects_traversal_and_special_path_segments(self):
        client = HcpClient("http://127.0.0.1:9")
        wrapper = HcpMcpWrapper(client)
        bad_values = [
            "../treasury/balances",
            "..",
            ".",
            "",
            "a/b",
            "a\\b",
            "x#y",
            "x?y",
            "%2e%2e",
            "op\x00id",
            "op\nid",
        ]
        for bad in bad_values:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    client.poll_operation(bad)
                with self.assertRaises(ValueError):
                    client.confirm_device(bad, "challenge")
                with self.assertRaises(ValueError):
                    client.get_package(bad)
                with self.assertRaises(ValueError):
                    wrapper.call_tool("hcp_poll_operation", {"operation_id": bad})

    def test_disables_redirect_following_to_prevent_header_leak(self):
        target, target_t = _start_server()
        redir, redir_t = _start_server(redirect_to=f"http://127.0.0.1:{target.server_address[1]}/steal")
        try:
            client = HcpClient(
                f"http://127.0.0.1:{redir.server_address[1]}",
                access_token="synthetic-bearer",
                dpop="synthetic-dpop",
            )
            with self.assertRaises(HcpError) as ctx:
                client.poll_operation("op-123")
            self.assertEqual(ctx.exception.status, 302)
            self.assertEqual(len(target.hits), 0)
            self.assertEqual(len(redir.hits), 1)
            self.assertEqual(redir.hits[0][0], "/operations/op-123")
        finally:
            redir.shutdown()
            redir.server_close()
            redir_t.join(timeout=2)
            target.shutdown()
            target.server_close()
            target_t.join(timeout=2)

    def test_valid_operation_id_succeeds(self):
        srv, t = _start_server()
        try:
            client = HcpClient(f"http://127.0.0.1:{srv.server_address[1]}")
            out = client.poll_operation("op-123_abc.v1")
            self.assertEqual(out, {"path": "/operations/op-123_abc.v1", "ok": True})
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
