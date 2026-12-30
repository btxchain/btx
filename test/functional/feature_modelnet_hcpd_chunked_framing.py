#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Verify btx-hcpd supports HTTP/1.1 Transfer-Encoding: chunked and rejects invalid Content-Length."""

import json
import socket
import subprocess
import time
from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, get_datadir_path


def find_free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def raw_http(port, chunks, delay=0.0):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        for idx, chunk in enumerate(chunks):
            if idx > 0 and delay > 0:
                time.sleep(delay)
            s.sendall(chunk)
        buf = b""
        while True:
            d = s.recv(65536)
            if not d:
                break
            buf += d
    assert buf, "expected HTTP response, got abrupt EOF"
    head, body = buf.split(b"\r\n\r\n", 1)
    status = int(head.split(b"\r\n", 1)[0].split()[1])
    return status, head.decode("ascii", errors="replace"), json.loads(body.decode("utf-8"))


class ModelNetHcpdChunkedFramingTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 0
        self.setup_clean_chain = True
        self.proc = None
        self.proc_log = None

    def setup_network(self):
        pass

    def setup_nodes(self):
        pass

    def skip_test_if_missing_module(self):
        self.skip_if_platform_not_posix()
        builddir = self.config["environment"].get("BUILDDIR")
        self.hcpd = Path(builddir) / "bin" / "btx-hcpd"
        if not self.hcpd.is_file():
            raise SkipTest("btx-hcpd not found")

    def run_test(self):
        port = find_free_port()
        d = Path(get_datadir_path(self.options.tmpdir, 0)) / "hcpd"
        d.mkdir(parents=True, exist_ok=True)
        self.proc_log = open(d / "hcpd.log", "a", encoding="utf-8")
        self.proc = subprocess.Popen(
            [str(self.hcpd), f"-bind=127.0.0.1:{port}", f"-datadir={d}"],
            stdout=self.proc_log,
            stderr=subprocess.STDOUT,
        )
        try:
            for _ in range(50):
                if self.proc.poll() is not None:
                    raise AssertionError(f"btx-hcpd exited early rc={self.proc.returncode}")
                try:
                    socket.create_connection(("127.0.0.1", port), 0.2).close()
                    time.sleep(0.2)
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                raise AssertionError("btx-hcpd did not listen")

            payload = b'{"limit":0}'
            # 1. Baseline Content-Length request succeeds.
            st, _, res = raw_http(port, [
                f"POST /capabilities/search HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {len(payload)}\r\nContent-Type: application/json\r\n\r\n".encode()
                + payload
            ])
            assert_equal(st, 200)
            assert_equal(res["hits"], [])

            # 2. Single-write Transfer-Encoding: chunked decodes cleanly.
            ch_hdr = b"POST /capabilities/search HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n"
            ch_body = f"{len(payload):x}\r\n".encode() + payload + b"\r\n0\r\n\r\n"
            st, _, res = raw_http(port, [ch_hdr + ch_body])
            assert_equal(st, 200)
            assert_equal(res["hits"], [])

            # 3. Split-write chunked body with malformed JSON must read the body (400, not 200 empty body).
            bad = b"{bad"
            st, _, err_res = raw_http(
                port,
                [ch_hdr, f"{len(bad):x}\r\n".encode(), bad + b"\r\n0\r\n\r\n"],
                delay=0.1,
            )
            assert_equal(st, 400)
            assert_equal(err_res["error"]["code"], "NONCANONICAL_BYTES")

            # 4. Split-write multi-chunk valid JSON succeeds.
            st, _, res = raw_http(
                port,
                [ch_hdr, b'5\r\n{"lim\r\n', b'6\r\nit":0}\r\n0\r\n\r\n'],
                delay=0.1,
            )
            assert_equal(st, 200)
            assert_equal(res["hits"], [])

            # 5. Malformed Content-Length returns HTTP 400 instead of silent drop or 0-byte truncation.
            for bad_cl in (b"-5", b"abc", b"10xyz"):
                st, _, err_res = raw_http(port, [
                    b"POST /capabilities/search HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: "
                    + bad_cl
                    + b"\r\nContent-Type: application/json\r\n\r\n"
                    + payload
                ])
                assert_equal(st, 400)
                assert_equal(err_res["error"]["code"], "BAD_REQUEST")

            # 6. Ambiguous Content-Length + Transfer-Encoding: chunked is rejected with 400.
            st, _, err_res = raw_http(port, [
                b"POST /capabilities/search HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 11\r\nTransfer-Encoding: chunked\r\n\r\n"
                + ch_body
            ])
            assert_equal(st, 400)
            assert_equal(err_res["error"]["code"], "BAD_REQUEST")

            # 7. Daemon remains healthy for subsequent GET /profile.
            st, _, prof = raw_http(port, [b"GET /profile HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"])
            assert_equal(st, 200)
            assert "body" in prof
        finally:
            if self.proc is not None and self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
            if self.proc_log is not None:
                self.proc_log.close()


if __name__ == "__main__":
    ModelNetHcpdChunkedFramingTest(__file__).main()
