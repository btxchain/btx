#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Test that the auto-updater can download from an ordinary web server.

A local server offers a manifest and a signature that does not verify. The node
has to download both and then refuse the signature. The server sends the body
once with a Content-Length and once in chunks. A server that sends one byte at
a time must not hold the download past its deadline of 20 seconds, and an address
that does not answer must leave time for the next address of the same host. An
address that is slower than the others must still be used when they refuse.
"""

import http.server
import json
import os
import platform
import socket
import sys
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
                self.server.cut_short.append(path)  # the node gave up, as it should

    def log_message(self, *args):
        pass


class Server(http.server.ThreadingHTTPServer):
    def __init__(self, listener=None):
        self.seen = []
        self.cut_short = []
        self.chunked = False
        self.slow = False
        super().__init__(("127.0.0.1", 0), Handler, bind_and_activate=listener is None)
        if listener is not None:
            self.socket.close()
            self.socket = listener


# Used as -autoupdatepython: the node's script runs unchanged, but the host has
# the given ports of 127.0.0.1 as its addresses. The file tells that it started.
RESOLVER = """#!{python}
import socket
import sys

def getaddrinfo(host, port, *args, **kwargs):
    open({started!r}, "w", encoding="utf8").close()
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p)) for p in {ports}]

socket.getaddrinfo = getaddrinfo
script = sys.argv[sys.argv.index("-c") + 1]
sys.argv = ["-c"] + sys.argv[sys.argv.index("-c") + 2:]
exec(compile(script, "fetch", "exec"))
"""


def silent_listener():
    """Listen without accepting and fill the queue: further connects get no answer."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(0)
    waiting = [listener]
    for _ in range(1000):
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.settimeout(0.5)
        waiting.append(client)
        try:
            client.connect(listener.getsockname())
        except socket.timeout:
            return waiting
    raise AssertionError("the queue of the listener does not fill")


class AutoUpdateFetchTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def run_test(self):
        self.test_download()
        self.test_silent_address()
        self.test_slow_address()

    def files(self, origin):
        return {
            "/version.txt": json.dumps({
                "version": "99.0.0",
                "script_url": f"{origin}/install.sh",
                "sig_url": f"{origin}/version.txt.sig",
                "script_sha256": "00" * 32,
            }).encode(),
            "/version.txt.sig": b"00" * 2420,
        }

    def node_args(self, origin):
        return [
            "-autoupdate=1",
            "-autoupdatedevorigin",
            f"-autoupdatemanifesturl={origin}/version.txt",
            f"-autoupdatetrustedorigin={origin}",
            "-autoupdateseamless=0",
            "-autoupdateinitialdelay=0",
            "-autoupdateinitialjitter=0",
            "-debug=autoupdate",
        ]

    def test_download(self):
        server = Server()
        origin = f"http://127.0.0.1:{server.server_address[1]}"
        server.files = self.files(origin)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        args = self.node_args(origin)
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
        # The timeout above grows with --timeout-factor. This does not: the node
        # left before the server had sent the body.
        self.wait_until(lambda: "/version.txt" in server.cut_short, timeout=10)
        self.stop_node(0)
        server.shutdown()
        server.server_close()

    def test_silent_address(self):
        if platform.system() == "Windows":
            return  # -autoupdatepython takes a script with a shebang line here
        self.log.info("Use the next address of a host when the ones before it do not answer")
        waiting = silent_listener()
        silent = waiting[0].getsockname()[1]
        server = Server()
        port = server.server_address[1]
        origin = f"http://127.0.0.1:{port}"
        server.files = self.files(origin)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        resolver, _ = self.resolver("silent", [silent, silent, silent, port])
        with self.nodes[0].assert_debug_log(["Auto-update check skipped: bad-signature"], unexpected_msgs=["fetch-failed"], timeout=60):
            self.start_node(0, extra_args=self.node_args(origin) + [f"-autoupdatepython={resolver}"])
        self.stop_node(0)
        for sock in waiting:
            sock.close()
        server.shutdown()
        server.server_close()

    def test_slow_address(self):
        if platform.system() == "Windows":
            return  # -autoupdatepython takes a script with a shebang line here
        self.log.info("Use an address that takes longer than its share when the ones after it refuse")
        waiting = silent_listener()
        port = waiting[0].getsockname()[1]
        origin = f"http://127.0.0.1:{port}"
        # Eight addresses, so each has a share of 2.5 seconds. Nothing listens on port 1.
        resolver, started = self.resolver("slow", [port] + [1] * 7)
        server = Server(waiting[0])
        server.files = self.files(origin)

        def answer_late():
            while not os.path.exists(started):
                time.sleep(0.05)
            time.sleep(3)
            waiting[0].listen(16)
            server.serve_forever()

        threading.Thread(target=answer_late, daemon=True).start()
        with self.nodes[0].assert_debug_log(["Auto-update check skipped: bad-signature"], unexpected_msgs=["fetch-failed"], timeout=60):
            self.start_node(0, extra_args=self.node_args(origin) + [f"-autoupdatepython={resolver}"])
        self.stop_node(0)
        server.shutdown()
        for sock in waiting:
            sock.close()

    def resolver(self, name, ports):
        path = os.path.join(self.options.tmpdir, f"resolver_{name}.py")
        started = os.path.join(self.options.tmpdir, f"started_{name}")
        with open(path, "w", encoding="utf8") as file:
            file.write(RESOLVER.format(python=sys.executable, ports=ports, started=started))
        os.chmod(path, 0o700)
        return path, started


if __name__ == '__main__':
    AutoUpdateFetchTest(__file__).main()
