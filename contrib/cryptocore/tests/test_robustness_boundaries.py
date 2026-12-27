import copy
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from btx_cryptocore import canonical, evidence, management, migration
from btx_cryptocore.backend import CryptoError, NativeBackend
from btx_cryptocore.client import RemoteClient
from btx_cryptocore.custody import CustodyError, CustodyService, LocalNode, SigningKey
from btx_cryptocore.evidence import (
    EvidenceError,
    HistoricalKey,
    ReceiptLedger,
    merkle_proof,
    sign_document,
    verify_batch_inclusion,
)
from btx_cryptocore.identity import IdentityError
from btx_cryptocore.ipc import Dispatcher, IPCError, PeerBinding, UnixServer
from btx_cryptocore.policy import PolicyError

from _evidence_test_backend import FixtureBackend
from policy_fixtures import Fixture, GENESIS
from test_custody import CHANGE_SCRIPT, INPUT_SCRIPT, OUTPUT_SCRIPT, TestNode


def _open_fd_set() -> set[int]:
    return {int(name) for name in os.listdir("/proc/self/fd")}


class EvidenceRobustnessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        os.chmod(self.temp.name, 0o700)
        self.addCleanup(self.temp.cleanup)
        self.backend = FixtureBackend()
        self.path = str(Path(self.temp.name) / "receipts.sqlite")
        self.key = HistoricalKey("receipt", "ML-DSA-44", self.backend.keys["receipt"], 0, 1000)

    def test_assert_checkpoint_forwards_trusted_observed_at_ms(self):
        ledger = ReceiptLedger(
            self.path,
            self.backend,
            ledger_id="ledger1",
            key_ref="receipt",
            key_id="receipt",
            clock=lambda: 100,
        )
        self.addCleanup(ledger.close)
        ledger.append("op1", {"step": 1})
        cp = ledger.checkpoint()
        ledger.append("op2", {"step": 2})

        revoked_key = HistoricalKey(
            "receipt", "ML-DSA-44", self.key.public_key, 0, 500, revoked_at_ms=300
        )
        with self.assertRaises(EvidenceError):
            ledger.assert_checkpoint(cp, lambda _: revoked_key, now_ms=400)

        checked = ledger.assert_checkpoint(
            cp, lambda _: revoked_key, now_ms=400, trusted_observed_at_ms=200
        )
        self.assertEqual(checked["anchored_sequence"], 1)
        self.assertEqual(checked["local_sequence"], 2)

    def test_receipt_ledger_init_closes_db_on_identity_mismatch(self):
        ledger = ReceiptLedger(
            self.path,
            self.backend,
            ledger_id="ledger1",
            key_ref="receipt",
            key_id="receipt",
            clock=lambda: 100,
        )
        ledger.close()

        closed = []
        real_secure_database = evidence.secure_database

        class TrackingConn:
            def __init__(self, inner):
                self._inner = inner

            def execute(self, *args, **kwargs):
                return self._inner.execute(*args, **kwargs)

            def close(self):
                closed.append(True)
                return self._inner.close()

        with patch.object(
            evidence, "secure_database", side_effect=lambda p: TrackingConn(real_secure_database(p))
        ):
            with self.assertRaisesRegex(EvidenceError, "ledger identity mismatch"):
                ReceiptLedger(
                    self.path,
                    self.backend,
                    ledger_id="ledger2",
                    key_ref="receipt",
                    key_id="receipt",
                    clock=lambda: 100,
                )
        self.assertEqual(closed, [True])

    def test_verify_batch_inclusion_returns_false_on_malformed_inputs(self):
        ledger = ReceiptLedger(
            self.path,
            self.backend,
            ledger_id="ledger1",
            key_ref="receipt",
            key_id="receipt",
            clock=lambda: 100,
        )
        self.addCleanup(ledger.close)
        rec = ledger.append("op1", {"step": 1})
        records = ledger.export(1, 1)
        valid_proof = merkle_proof(self.backend, records, 0)
        valid_batch = ledger.batch(1, 1)
        self.assertTrue(
            verify_batch_inclusion(
                self.backend, rec, valid_proof, valid_batch, lambda _: self.key, now_ms=200
            )
        )

        # Malformed proof types and fields
        for bad_proof in [None, [], "not-a-dict", {**valid_proof, "index": "0"}, {**valid_proof, "index": True}]:
            with self.subTest(bad_proof=bad_proof):
                self.assertFalse(
                    verify_batch_inclusion(
                        self.backend, rec, bad_proof, valid_batch, lambda _: self.key, now_ms=200
                    )
                )

        # Malformed signed batch body fields
        base_body = copy.deepcopy(valid_batch["body"])
        bad_bodies = [
            {**base_body, "first_sequence": "1"},
            {**base_body, "last_sequence": None},
            {**base_body, "first_sequence": True},
            {**base_body, "root": 12345},
            {k: v for k, v in base_body.items() if k != "root"},
        ]
        for bad_body in bad_bodies:
            bad_batch = sign_document(self.backend, bad_body, "receipt", "receipt", "ML-DSA-44")
            with self.subTest(bad_body=bad_body):
                self.assertFalse(
                    verify_batch_inclusion(
                        self.backend, rec, valid_proof, bad_batch, lambda _: self.key, now_ms=200
                    )
                )


class SubprocessBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=Path.home())
        os.chmod(self.temp.name, 0o700)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def _write_script(self, name: str, body: str) -> str:
        path = self.root / name
        path.write_text("#!" + sys.executable + "\n" + body)
        path.chmod(0o700)
        return str(path)

    def test_native_backend_wait_timeout_raises_crypto_error(self):
        script = self._write_script(
            "hang_after_close.py",
            "import os, sys, time\n"
            "sys.stdin.read()\n"
            "os.close(1)\n"
            "os.close(2)\n"
            "time.sleep(5)\n",
        )
        manifest = self.root / "manifest.json"
        manifest.write_text("{}")
        manifest.chmod(0o600)
        backend = NativeBackend(script, str(manifest), require_approved=False, timeout=0.15)
        with self.assertRaisesRegex(CryptoError, "timeout"):
            backend._call("status")

    def test_remote_client_broken_pipe_and_wait_timeout_raise_ipc_error(self):
        manifest = self.root / "remote.json"
        manifest.write_bytes(
            canonical.dumps({"mode": "APPROVED", "gateway": {"profile": "BTX-PQ1-FIPS-V1"}})
        )
        manifest.chmod(0o600)

        hang_script = self._write_script(
            "remote_hang.py",
            "import os, sys, time\n"
            "sys.stdin.read()\n"
            "os.close(1)\n"
            "os.close(2)\n"
            "time.sleep(5)\n",
        )
        client = RemoteClient(hang_script, str(manifest), timeout=0.15)
        with self.assertRaisesRegex(IPCError, "REMOTE_REQUEST_TIMEOUT"):
            client.call("health", {})

        noop_script = self._write_script("remote_noop.py", "import sys\nsys.exit(0)\n")
        client2 = RemoteClient(noop_script, str(manifest), timeout=2.0)
        with patch("btx_cryptocore.client.os.write", side_effect=BrokenPipeError("closed")):
            with self.assertRaisesRegex(IPCError, "REMOTE_REQUEST_REJECTED"):
                client2.call("health", {})

    def test_local_node_broken_pipe_and_wait_timeout_raise_custody_error(self):
        config = self.root / "btx.conf"
        config.write_text("rpcuser=u\nrpcpassword=p\n")
        config.chmod(0o600)

        hang_script = self._write_script(
            "node_hang.py",
            "import os, sys, time\n"
            "sys.stdin.read()\n"
            "os.close(1)\n"
            "os.close(2)\n"
            "time.sleep(5)\n",
        )
        node = LocalNode(
            hang_script, str(config), "watchonly", rpc_port=18443, expected_node_id="1" * 64, timeout=0.15
        )
        with self.assertRaisesRegex(CustodyError, "NODE_TIMEOUT"):
            node.call("getwalletinfo")

        noop_script = self._write_script("node_noop.py", "import sys\nsys.exit(0)\n")
        node2 = LocalNode(
            noop_script, str(config), "watchonly", rpc_port=18443, expected_node_id="1" * 64, timeout=2.0
        )
        with patch("btx_cryptocore.custody.os.write", side_effect=BrokenPipeError("closed")):
            with self.assertRaisesRegex(CustodyError, "NODE_REQUEST_REJECTED"):
                node2.call("getblockhash", 0)


class NonDictJsonGuardTests(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()
        self.addCleanup(self.f.close)
        self.node = TestNode(self.f)
        self.f.backend.keys["test-treasury-ref"] = self.f.keys["treasury"]
        self.service = CustodyService(
            self.f.policy,
            self.node,
            [SigningKey("treasury", "test-treasury-ref", "ML-DSA-44", self.f.keys["treasury"])],
            network="main",
            genesis_hash=GENESIS,
            change_scripts=frozenset({CHANGE_SCRIPT}),
            require_approved=False,
        )

    def test_dispatcher_handle_non_dict_authorization_raises_ipc_error(self):
        dispatcher = Dispatcher(
            self.service, {os.geteuid(): PeerBinding("agent1", frozenset({"authorize"}))}
        )
        for bad_auth in [None, [], "str", 123, {"body": None}, {"body": []}, {"body": "x"}]:
            req = {
                "version": 1,
                "request_id": "req1",
                "method": "authorize",
                "params": {"authorization": bad_auth},
            }
            with self.subTest(bad_auth=bad_auth), self.assertRaisesRegex(
                IPCError, "AUTHORIZATION_CALLER_SCOPE"
            ):
                dispatcher.handle(req, os.geteuid())

    def test_policy_approve_non_dict_envelope_or_body_raises_policy_error(self):
        for bad_env in [None, [], "str", 42, {"body": None}, {"body": []}, {"body": "x"}]:
            with self.subTest(bad_env=bad_env), self.assertRaisesRegex(
                PolicyError, "INVALID_APPROVAL_ENVELOPE"
            ):
                self.f.policy.approve(bad_env, actor_id="agent1")

    def test_custody_inspect_non_dict_inputs_raise_custody_error(self):
        for bad_pkg in [None, [], "not-a-dict", 123]:
            with self.subTest(bad_pkg=bad_pkg), self.assertRaisesRegex(CustodyError, "BCP1_FORMAT"):
                self.service.inspect(bad_pkg)

        # Non-dict input entry inside package["inputs"]
        pkg_bad_entry = copy.deepcopy(self.node.package)
        pkg_bad_entry["inputs"] = ["not-a-dict"]
        with self.assertRaisesRegex(CustodyError, "BCP1_INPUT_ENTRY"):
            self.service.inspect(pkg_bad_entry)

        # Non-dict raw vin entry from decoderawtransaction
        real_call = self.node.call

        def bad_vin_call(method, *params):
            if method == "decoderawtransaction":
                return {
                    "vin": ["not-a-dict"],
                    "vout": [{"n": 0, "value": 1, "scriptPubKey": {"hex": OUTPUT_SCRIPT}}],
                }
            return real_call(method, *params)

        with patch.object(self.node, "call", side_effect=bad_vin_call):
            with self.assertRaisesRegex(CustodyError, "RAW_PREVOUT_MISMATCH"):
                self.service.inspect(self.node.package)

        # Non-dict scriptPubKey in gettxout
        def bad_txout_spk(method, *params):
            if method == "gettxout":
                return {"value": 1, "scriptPubKey": "not-a-dict"}
            return real_call(method, *params)

        with patch.object(self.node, "call", side_effect=bad_txout_spk):
            with self.assertRaisesRegex(CustodyError, "PREVOUT_VALUE_OR_SCRIPT_MISMATCH"):
                self.service.inspect(self.node.package)

        # Non-dict vout entry and non-dict output scriptPubKey
        def bad_vout_spk(method, *params):
            if method == "decoderawtransaction":
                return {
                    "vin": [{"txid": "1" * 64, "vout": 0}],
                    "vout": [{"n": 0, "value": 1, "scriptPubKey": None}],
                }
            return real_call(method, *params)

        with patch.object(self.node, "call", side_effect=bad_vout_spk):
            with self.assertRaisesRegex(CustodyError, "NON_P2MR_OUTPUT"):
                self.service.inspect(self.node.package)

    def test_management_dispatch_non_dict_envelope_and_non_str_op_raise_value_error(self):
        backend = FixtureBackend()
        for bad_op in [None, 123, [], {}]:
            with self.subTest(bad_op=bad_op), self.assertRaises(ValueError):
                management.dispatch(backend, {"version": 1, "operation": bad_op, "parameters": {}})

        with tempfile.TemporaryDirectory(dir=Path.home()) as tmp:
            os.chmod(tmp, 0o700)
            provider_manifest = Path(tmp) / "provider.json"
            provider_manifest.write_bytes(canonical.dumps({"ok": True}))
            provider_manifest.chmod(0o600)
            trusted_keys = [
                {
                    "key_id": "rel1",
                    "algorithm": "ML-DSA-87",
                    "public_key_b64": canonical.b64(b"k" * 2592),
                    "not_before_ms": 0,
                    "not_after_ms": 9_999_999_999_999,
                    "revoked": False,
                }
            ]
            for bad_env in [None, [], "str", {"manifest": None}, {"manifest": []}]:
                req = {
                    "version": 1,
                    "operation": "release-verify",
                    "parameters": {
                        "envelope": bad_env,
                        "trusted_keys": trusted_keys,
                        "threshold": 1,
                        "loader_version": 1,
                        "product": "btx",
                        "channel": "stable",
                        "staging_root": tmp,
                        "target_provider_manifest": str(provider_manifest),
                    },
                }
                with self.subTest(bad_env=bad_env), self.assertRaisesRegex(
                    ValueError, "release envelope manifest required"
                ):
                    management.dispatch(backend, req)


class ResourceCleanupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=Path.home())
        os.chmod(self.temp.name, 0o700)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_publish_transport_closes_snapshot_dir_fd_when_checkpoint_parent_fails(self):
        fixture = Fixture()
        self.addCleanup(fixture.close)
        snapshot = self.root / "enrollment.json"
        before_fds = _open_fd_set()
        with self.assertRaisesRegex(IdentityError, "PUBLICATION_PATH_MUST_BE_ABSOLUTE"):
            fixture.trust.publish_transport(
                "organization",
                snapshot_file=str(snapshot),
                checkpoint_file="relative/checkpoint",
                group=os.getegid(),
            )
        after_fds = _open_fd_set()
        self.assertEqual(before_fds, after_fds)

    def test_unix_server_init_cleans_up_socket_pool_and_file_on_error(self):
        fixture = Fixture()
        self.addCleanup(fixture.close)

        class ServiceStub:
            def __init__(self, f):
                self.backend, self.policy = f.backend, f.policy

        dispatcher = Dispatcher(
            ServiceStub(fixture), {os.geteuid(): PeerBinding("agent1", frozenset({"health"}))}
        )
        sock_path = self.root / "ipc.sock"
        before_fds = _open_fd_set()
        with patch("btx_cryptocore.ipc.os.chmod", side_effect=OSError("chmod failed")):
            with self.assertRaisesRegex(OSError, "chmod failed"):
                UnixServer(str(sock_path), dispatcher)
        after_fds = _open_fd_set()
        self.assertFalse(sock_path.exists())
        self.assertEqual(before_fds, after_fds)

    def test_migration_manager_init_closes_fds_on_error(self):
        backend = FixtureBackend()
        # Case 1: _check_fd fails on world-readable lock file
        dir1 = self.root / "mig1"
        dir1.mkdir(mode=0o700)
        lock1 = dir1 / ".cryptocore-migration.lock"
        lock1.write_bytes(b"")
        lock1.chmod(0o644)
        before_fds = _open_fd_set()
        with self.assertRaisesRegex(migration.MigrationError, "private, regular, single-link"):
            migration.MigrationManager(str(dir1), backend, kek_ref="kek1")
        self.assertEqual(before_fds, _open_fd_set())

        # Case 2: secure_database fails after both directory_fd and lock_fd are opened
        dir2 = self.root / "mig2"
        dir2.mkdir(mode=0o700)
        before_fds = _open_fd_set()
        with patch.object(migration, "secure_database", side_effect=RuntimeError("db open failed")):
            with self.assertRaisesRegex(RuntimeError, "db open failed"):
                migration.MigrationManager(str(dir2), backend, kek_ref="kek1")
        self.assertEqual(before_fds, _open_fd_set())


if __name__ == "__main__":
    unittest.main()
