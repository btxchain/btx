#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Test that the auto-updater can download from an ordinary web server.

A local server offers a manifest and a signature that does not verify. The node
has to download both and then refuse the signature. The server sends the body
once with a Content-Length and once in chunks. A server that sends one byte at
a time must not hold the download past its deadline of 20 seconds.
"""

import http.server
import json
import threading
import time

from test_framework.test_framework import BitcoinTestFramework


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        path = self.path.split("?")[0]
        body = self.server.files.get(path)
        if body is None:
            self.send_error(404)
            return
        self.server.seen.append(path)
        self.send_response(200)
        if self.server.chunked:
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.write(b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body))
        else:
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not self.server.slow:
                self.wfile.write(body)
                return
            try:
                for byte in body:
                    self.wfile.write(bytes([byte]))
                    time.sleep(0.5)
            except OSError:
                pass  # the node gave up, as it should

    def log_message(self, *args):
        pass


class AutoUpdateFetchTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def run_test(self):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        origin = f"http://127.0.0.1:{server.server_address[1]}"
        server.files = {
            "/version.txt": json.dumps({
                "version": "99.0.0",
                "script_url": f"{origin}/install.sh",
                "sig_url": f"{origin}/version.txt.sig",
                "script_sha256": "00" * 32,
            }).encode(),
            "/version.txt.sig": b"00" * 2420,
        }
        server.seen = []
        server.chunked = False
        server.slow = False
        threading.Thread(target=server.serve_forever, daemon=True).start()
        args = [
            "-autoupdate=1",
            "-autoupdatedevorigin",
            f"-autoupdatemanifesturl={origin}/version.txt",
            f"-autoupdatetrustedorigin={origin}",
            "-autoupdateseamless=0",
            "-autoupdateinitialdelay=0",
            "-autoupdateinitialjitter=0",
            "-debug=autoupdate",
        ]
        for chunked in (False, True):
            self.log.info(f"Download the manifest and the signature, chunked={chunked}")
            server.chunked = chunked
            server.seen.clear()
            self.stop_node(0)
            with self.nodes[0].assert_debug_log(["Auto-update check skipped: bad-signature"], unexpected_msgs=["fetch-failed"], timeout=30):
                self.start_node(0, extra_args=args)
            assert "/version.txt" in server.seen and "/version.txt.sig" in server.seen

        self.log.info("Give up on a server that sends one byte at a time")
        server.chunked = False
        server.slow = True
        self.stop_node(0)
        assert len(server.files["/version.txt"]) * 0.5 > 60
        with self.nodes[0].assert_debug_log(["Auto-update check skipped: fetch-failed"], timeout=40):
            self.start_node(0, extra_args=args)
        self.stop_node(0)
        server.shutdown()
        server.server_close()


if __name__ == '__main__':
    AutoUpdateFetchTest(__file__).main()
