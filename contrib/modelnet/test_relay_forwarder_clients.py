#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Unit tests for modelnet ledger, relay, bridge forwarder, and reference RPC clients."""
from __future__ import annotations

import gc
import importlib.util
import io
import json
import os
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import warnings
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

MODELNET_DIR = Path(__file__).resolve().parent
CRF_REF_DIR = MODELNET_DIR / "crf-reference"
DIR_CLIENT_DIR = MODELNET_DIR / "reference-directory-client"
ECON_CLIENT_DIR = MODELNET_DIR / "reference-economy-client"
FORWARDER_PATH = MODELNET_DIR / "bounty" / "e2e-bridge-forwarder.py"
RELAY_PATH = MODELNET_DIR / "userspace_relay.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _open_fd_count() -> int:
    return len(os.listdir("/proc/self/fd"))


class AtomicLedgerFdTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if str(CRF_REF_DIR) not in sys.path:
            sys.path.insert(0, str(CRF_REF_DIR))
        from reference.reserve import AtomicLedger  # noqa: E402

        cls.AtomicLedger = AtomicLedger

    def test_init_and_account_close_sqlite_connections(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "ledger.db")
            gc.collect()
            fd_before = _open_fd_count()
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ResourceWarning)
                for i in range(25):
                    ledger = self.AtomicLedger(db_path)
                    ledger.account(f"e{i}", 1000, 100, 500)
                with self.assertRaises(sqlite3.IntegrityError):
                    ledger.account("e0", 1000, 100, 500)
                gc.collect()
            fd_after = _open_fd_count()
            res_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
            self.assertEqual(res_warnings, [], f"unexpected ResourceWarnings: {res_warnings}")
            self.assertLessEqual(fd_after - fd_before, 2)


class UserspaceRelayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.relay = _load_module("userspace_relay_mod", RELAY_PATH)

    def test_ephemeral_port_and_splice_roundtrip(self):
        # Start an echo upstream server on an ephemeral port.
        upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        upstream.bind(("127.0.0.1", 0))
        upstream.listen(4)
        upstream_port = upstream.getsockname()[1]

        def echo_once():
            conn, _ = upstream.accept()
            with conn:
                data = conn.recv(1024)
                if data:
                    conn.sendall(b"echo:" + data)

        t = threading.Thread(target=echo_once, daemon=True)
        t.start()

        with subprocess.Popen(
            [
                sys.executable,
                str(RELAY_PATH),
                "--listen",
                "127.0.0.1:0",
                "--to",
                f"127.0.0.1:{upstream_port}",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ) as proc:
            try:
                assert proc.stdout is not None
                line = proc.stdout.readline().strip()
                self.assertIn("userspace_relay listen 127.0.0.1:", line)
                bound_str = line.split("127.0.0.1:", 1)[1].split(" ", 1)[0]
                bound_port = int(bound_str)
                self.assertGreater(bound_port, 0)

                with socket.create_connection(("127.0.0.1", bound_port), timeout=5.0) as cli:
                    cli.settimeout(5.0)
                    cli.sendall(b"ping")
                    reply = cli.recv(1024)
                self.assertEqual(reply, b"echo:ping")
                t.join(timeout=5.0)
            finally:
                proc.send_signal(signal.SIGINT)
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5.0)
                upstream.close()

    def test_failed_upstream_closes_sockets_and_sets_connect_timeout(self):
        created: list[mock.MagicMock] = []
        ls_sock = mock.MagicMock()
        ls_sock.getsockname.return_value = ("127.0.0.1", 43210)
        client_fail = mock.MagicMock()
        client_ok = mock.MagicMock()
        ls_sock.accept.side_effect = [
            (client_fail, ("127.0.0.1", 11111)),
            (client_ok, ("127.0.0.1", 11112)),
            KeyboardInterrupt(),
        ]

        up_fail = mock.MagicMock()
        up_fail.connect.side_effect = OSError("connection refused")
        up_ok = mock.MagicMock()

        sock_iter = iter([ls_sock, up_fail, up_ok])

        def fake_socket(*args, **kwargs):
            s = next(sock_iter)
            created.append(s)
            return s

        buf = io.StringIO()
        with (
            mock.patch.object(sys, "argv", ["userspace_relay.py", "--listen", "127.0.0.1:0", "--to", "127.0.0.1:9999"]),
            mock.patch.object(self.relay.socket, "socket", side_effect=fake_socket),
            mock.patch.object(self.relay.threading, "Thread") as thread_cls,
            redirect_stdout(buf),
        ):
            rc = self.relay.main()

        self.assertEqual(rc, 0)
        self.assertIn("127.0.0.1:43210 -> 127.0.0.1:9999", buf.getvalue())
        up_fail.settimeout.assert_called_once_with(self.relay.CONNECT_TIMEOUT_S)
        up_fail.close.assert_called_once()
        client_fail.close.assert_called_once()
        self.assertEqual(
            up_ok.settimeout.call_args_list,
            [mock.call(self.relay.CONNECT_TIMEOUT_S), mock.call(None)],
        )
        thread_cls.assert_called_once_with(target=self.relay.splice, args=(client_ok, up_ok), daemon=True)
        ls_sock.close.assert_called_once()


class BridgeForwarderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fwd = _load_module("e2e_bridge_forwarder_mod", FORWARDER_PATH)

    def test_unix_rpc_closes_socket_on_errors(self):
        gc.collect()
        fd_before = _open_fd_count()
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.sock"
            bad_json_sock = Path(tmp) / "bad.sock"
            slow_sock = Path(tmp) / "slow.sock"

            def serve_once(path: Path, payload: bytes | None, delay: float = 0.0):
                srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                srv.bind(str(path))
                srv.listen(1)

                def run():
                    try:
                        conn, _ = srv.accept()
                        with conn:
                            conn.recv(4096)
                            if delay:
                                time.sleep(delay)
                            if payload is not None:
                                conn.sendall(payload)
                    finally:
                        srv.close()

                t = threading.Thread(target=run, daemon=True)
                t.start()
                return t

            t_bad = serve_once(bad_json_sock, b"not-json\n")
            t_slow = serve_once(slow_sock, None, delay=0.25)

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ResourceWarning)
                with self.assertRaises(OSError):
                    self.fwd.unix_rpc(missing, "ping", timeout=0.5)
                with self.assertRaises(json.JSONDecodeError):
                    self.fwd.unix_rpc(bad_json_sock, "ping", timeout=1.0)
                with self.assertRaises(TimeoutError):
                    self.fwd.unix_rpc(slow_sock, "ping", timeout=0.05)
                t_bad.join(timeout=2.0)
                t_slow.join(timeout=2.0)
                gc.collect()
        fd_after = _open_fd_count()
        res_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
        self.assertEqual(res_warnings, [], f"unexpected ResourceWarnings: {res_warnings}")
        self.assertEqual(fd_before, fd_after)

    def test_idle_client_times_out_and_server_reuses_address(self):
        self.assertTrue(self.fwd.ReusableThreadingTCPServer.allow_reuse_address)

        class FastTimeoutHandler(self.fwd.Handler):
            CLIENT_TIMEOUT_S = 0.05
            sock = Path("/nonexistent")

        srv = self.fwd.ReusableThreadingTCPServer(("127.0.0.1", 0), FastTimeoutHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            self.assertGreater(port, 0)
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as cli:
                cli.settimeout(2.0)
                # Send nothing; server handler must time out and close connection.
                data = cli.recv(1024)
            self.assertEqual(data, b"")
        finally:
            srv.shutdown()
            t.join(timeout=5.0)
            srv.server_close()

    def test_cli_prints_ephemeral_port_and_closes_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            unix_path = Path(tmp) / "rpc.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(unix_path))
            srv.listen(4)

            def serve_rpc():
                try:
                    conn, _ = srv.accept()
                    with conn:
                        conn.recv(4096)
                        conn.sendall(json.dumps({"result": {"results": [{"id": "b1"}]}}).encode() + b"\n")
                except OSError:
                    pass

            t = threading.Thread(target=serve_rpc, daemon=True)
            t.start()

            with subprocess.Popen(
                [sys.executable, str(FORWARDER_PATH), str(unix_path), "0"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            ) as proc:
                try:
                    assert proc.stdout is not None
                    port_line = proc.stdout.readline().strip()
                    bound_port = int(port_line)
                    self.assertGreater(bound_port, 0)

                    with socket.create_connection(("127.0.0.1", bound_port), timeout=5.0) as cli:
                        cli.sendall(b"GET /api/v1/bounties?q=test HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        resp = b""
                        while True:
                            chunk = cli.recv(4096)
                            if not chunk:
                                break
                            resp += chunk
                    self.assertIn(b"200 OK", resp)
                    body = json.loads(resp.split(b"\r\n\r\n", 1)[1].decode())
                    self.assertEqual(body["results"], [{"id": "b1"}])
                finally:
                    proc.send_signal(signal.SIGINT)
                    try:
                        proc.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5.0)
                    srv.close()
                    t.join(timeout=2.0)


class ReferenceClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir_client = _load_module("directory_client_mod", DIR_CLIENT_DIR / "directory_client.py")
        cls.econ_client = _load_module("economy_client_mod", ECON_CLIENT_DIR / "economy_client.py")

    def _assert_rpc_no_fd_leak(self, mod):
        gc.collect()
        fd_before = _open_fd_count()
        with tempfile.TemporaryDirectory() as tmp:
            missing = str(Path(tmp) / "missing.sock")
            bad_sock = str(Path(tmp) / "bad.sock")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(bad_sock)
            srv.listen(1)

            def serve_bad():
                try:
                    conn, _ = srv.accept()
                    with conn:
                        conn.recv(4096)
                        conn.sendall(b"{bad json\n")
                finally:
                    srv.close()

            t = threading.Thread(target=serve_bad, daemon=True)
            t.start()

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ResourceWarning)
                with mock.patch.dict(os.environ, {"MODELD_SOCK": missing}):
                    with self.assertRaises(OSError):
                        mod.rpc("ping", timeout=0.5)
                with mock.patch.dict(os.environ, {"MODELD_SOCK": bad_sock}):
                    with self.assertRaises(json.JSONDecodeError):
                        mod.rpc("ping", timeout=1.0)
                t.join(timeout=2.0)
                gc.collect()
        fd_after = _open_fd_count()
        res_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
        self.assertEqual(res_warnings, [], f"unexpected ResourceWarnings: {res_warnings}")
        self.assertEqual(fd_before, fd_after)

    def test_directory_client_rpc_no_fd_leak(self):
        self._assert_rpc_no_fd_leak(self.dir_client)

    def test_economy_client_rpc_no_fd_leak(self):
        self._assert_rpc_no_fd_leak(self.econ_client)

    def test_paged_terminates_on_repeated_cursor_cycle(self):
        pages = [
            {"results": [{"name": "m1"}], "cursor": "c1"},
            {"results": [{"name": "m2"}], "cursor": "c2"},
            {"results": [{"name": "m3"}], "cursor": "c1"},
            {"results": [{"name": "should-not-fetch"}], "cursor": "c3"},
        ]
        calls = 0

        def fake_rpc(method, params):
            nonlocal calls
            page = pages[calls]
            calls += 1
            return page

        with mock.patch.object(self.dir_client, "rpc", side_effect=fake_rpc):
            items = self.dir_client._paged("browsemodels", {})

        self.assertEqual(calls, 3)
        self.assertEqual([x["name"] for x in items], ["m1", "m2", "m3"])

    def test_paged_terminates_on_repeated_initial_cursor(self):
        calls = 0

        def fake_rpc(method, params):
            nonlocal calls
            calls += 1
            return {"results": [{"name": f"m{calls}"}], "cursor": "c0"}

        with mock.patch.object(self.dir_client, "rpc", side_effect=fake_rpc):
            items = self.dir_client._paged("browsemodels", {"cursor": "c0"})

        self.assertEqual(calls, 1)
        self.assertEqual([x["name"] for x in items], ["m1"])

    def test_paged_enforces_max_pages_cap(self):
        calls = 0

        def fake_rpc(method, params):
            nonlocal calls
            calls += 1
            return {"results": [{"name": f"m{calls}"}], "cursor": f"c{calls}"}

        with mock.patch.object(self.dir_client, "rpc", side_effect=fake_rpc):
            items = self.dir_client._paged("browsemodels", {}, max_pages=5)

        self.assertEqual(calls, 5)
        self.assertEqual(len(items), 5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
