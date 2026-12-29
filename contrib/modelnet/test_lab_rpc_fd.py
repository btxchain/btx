# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Unit tests for socket cleanup in the modelnet lab RPC helpers."""
from __future__ import annotations

import gc
import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
import warnings
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

MODELNET_DIR = Path(__file__).resolve().parent
FD_DIR = "/proc/self/fd" if os.path.isdir("/proc/self/fd") else "/dev/fd"
_RealSocket = socket.socket


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    saved_path = list(sys.path)
    try:
        with mock.patch.object(subprocess, "Popen", side_effect=AssertionError(f"{path.name} started a process on import")):
            spec.loader.exec_module(mod)
    finally:
        sys.path[:] = saved_path
    return mod


def _open_fd_count() -> int:
    return len(os.listdir(FD_DIR))


@contextmanager
def _serve_once(path: Path, payload: bytes | None):
    """Answer one unix RPC request. A None payload holds the connection open."""
    srv = _RealSocket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(path))
    srv.listen(1)
    srv.settimeout(5.0)
    requests: list[dict] = []
    release = threading.Event()

    def run():
        try:
            conn, _ = srv.accept()
            with conn:
                conn.settimeout(5.0)
                data = b""
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                if data:
                    requests.append(json.loads(data.decode()))
                if payload is None:
                    release.wait(5.0)
                else:
                    conn.sendall(payload)
        except OSError:
            pass
        finally:
            srv.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    try:
        yield requests
    finally:
        release.set()
        t.join(timeout=6.0)


class _LabRpcCase:
    SCRIPT = ""

    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module(f"lab_rpc_{cls.SCRIPT.replace('-', '_')}", MODELNET_DIR / f"{cls.SCRIPT}.py")

    def setUp(self):
        # Keep the unix socket path short enough for macOS.
        tmp = tempfile.TemporaryDirectory(prefix="btx-rpc-", dir="/tmp")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def call(self, sock: Path, params, timeout: float = 2.0):
        raise NotImplementedError

    def _assert_closes_on_error(self, sock: Path, params, error, timeout: float = 2.0):
        gc.collect()
        fd_before = _open_fd_count()
        caller = threading.current_thread()
        created: list[socket.socket] = []

        class RecordingSocket(_RealSocket):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                if threading.current_thread() is caller:
                    created.append(self)

            def settimeout(self, value):
                # Shorten helpers whose timeout is fixed at 30 seconds.
                super().settimeout(min(value, timeout) if value is not None else value)

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)
            with mock.patch.object(socket, "socket", RecordingSocket):
                try:
                    self.call(sock, params, timeout)
                except error as exc:
                    # The traceback keeps the helper frame alive, as wait_unix does.
                    held = exc
                else:
                    self.fail(f"{self.SCRIPT} did not raise {error.__name__}")
            self.assertEqual(len(created), 1)
            leaked = created[0].fileno() != -1
            created.clear()
            del held
            gc.collect()
        res_warnings = [str(w.message) for w in caught if issubclass(w.category, ResourceWarning)]
        self.assertFalse(leaked, f"{self.SCRIPT} left its RPC socket open after {error.__name__}: {res_warnings}")
        self.assertEqual(res_warnings, [], f"unexpected ResourceWarnings: {res_warnings}")
        return fd_before

    def test_missing_socket_closes_fd(self):
        fd_before = self._assert_closes_on_error(self.tmp / "missing.sock", [], OSError)
        self.assertEqual(fd_before, _open_fd_count())

    def test_unserializable_request_closes_fd(self):
        sock = self.tmp / "req.sock"
        with _RealSocket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
            srv.bind(str(sock))
            srv.listen(1)
            fd_before = self._assert_closes_on_error(sock, [object()], TypeError)
            self.assertEqual(fd_before, _open_fd_count())

    def test_timeout_closes_fd(self):
        gc.collect()
        fd_before = _open_fd_count()
        sock = self.tmp / "slow.sock"
        with _serve_once(sock, None) as requests:
            self._assert_closes_on_error(sock, [], TimeoutError, timeout=0.1)
        self.assertEqual(requests[0]["method"], "ping")
        self.assertEqual(fd_before, _open_fd_count())

    def test_bad_json_closes_fd(self):
        gc.collect()
        fd_before = _open_fd_count()
        sock = self.tmp / "bad.sock"
        with _serve_once(sock, b"not-json\n"):
            self._assert_closes_on_error(sock, [], json.JSONDecodeError)
        self.assertEqual(fd_before, _open_fd_count())

    def test_success_returns_result(self):
        gc.collect()
        fd_before = _open_fd_count()
        sock = self.tmp / "ok.sock"
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)
            with _serve_once(sock, b'{"result": {"ok": true}, "error": null}\n') as requests:
                result = self.call(sock, ["a", 1])
            gc.collect()
        self.assertEqual(result, {"ok": True})
        self.assertEqual(requests, [{"jsonrpc": "1.0", "id": 1, "method": "ping", "params": ["a", 1]}])
        res_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
        self.assertEqual(res_warnings, [], f"unexpected ResourceWarnings: {res_warnings}")
        self.assertEqual(fd_before, _open_fd_count())


class _PathRpcCase(_LabRpcCase):
    def call(self, sock: Path, params, timeout: float = 2.0):
        return self.mod.rpc(sock, "ping", params, timeout)


class _GlobalSockRpcCase(_LabRpcCase):
    def call(self, sock: Path, params, timeout: float = 2.0):
        with mock.patch.object(self.mod, "SOCK", sock):
            return self.mod.rpc("ping", params, timeout)


class BountyScenariosRpcTests(_LabRpcCase, unittest.TestCase):
    SCRIPT = "e2e-bounty-scenarios"

    def call(self, sock: Path, params, timeout: float = 2.0):
        return self.mod.unix_rpc(sock, "ping", params)


class GraniteHostRoundtripRpcTests(_PathRpcCase, unittest.TestCase):
    SCRIPT = "granite_host_roundtrip"


class GraniteLoopbackRetrieveRpcTests(_GlobalSockRpcCase, unittest.TestCase):
    SCRIPT = "granite_loopback_retrieve"


class GraniteSecondProcessRetrieveRpcTests(_GlobalSockRpcCase, unittest.TestCase):
    SCRIPT = "granite_second_process_retrieve"


class GraniteUserScenariosRpcTests(_PathRpcCase, unittest.TestCase):
    SCRIPT = "granite_user_scenarios"


class TwoHelperRetrieveRpcTests(_LabRpcCase, unittest.TestCase):
    SCRIPT = "two_helper_retrieve"

    def call(self, sock: Path, params, timeout: float = 2.0):
        return self.mod.rpc(sock, "ping", params)


if __name__ == "__main__":
    unittest.main(verbosity=2)
