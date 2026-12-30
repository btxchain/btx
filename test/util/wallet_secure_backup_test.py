#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

from io import StringIO
from pathlib import Path
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


MODULE_PATH = Path(__file__).resolve().parents[2] / "scripts" / "wallet_secure_backup.py"
SPEC = importlib.util.spec_from_file_location("wallet_secure_backup", MODULE_PATH)
wallet_secure_backup = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = wallet_secure_backup
SPEC.loader.exec_module(wallet_secure_backup)


class FakeCLIContext:
    def __init__(self):
        self.calls = []

    def run_json(self, method, *args, **kwargs):
        self.calls.append((method, args, kwargs))
        if method == "getwalletinfo":
            return {"private_keys_enabled": True, "unlocked_until": 1}
        if method == "backupwalletbundlearchive":
            return {
                "archive_file": str(args[0]),
                "archive_sha256": "00" * 32,
                "bundle_name": "wallet.bundle",
                "bundle_files": ["manifest.json", "getbalances.json"],
                "warnings": [],
                "integrity": {"integrity_ok": True},
            }
        raise AssertionError(f"unexpected method {method}")

    def run_text(self, method, *args, **kwargs):
        raise AssertionError(f"unexpected text RPC {method}")


class WalletSecureBackupTest(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "C locale does not set the Windows ANSI code page")
    def test_cli_reads_utf8_under_ascii_locale(self):
        script = r"""
import locale
from pathlib import Path
import runpy
import sys
from unittest import mock

assert locale.getpreferredencoding(False).lower() in {"ascii", "us-ascii", "ansi_x3.4-1968"}
module = runpy.run_path(sys.argv[1])
ctx = module["CLIContext"]("btx-cli", Path("/node"), ["-regtest"])
name = "\u6a21\u578b"
response = '{"wallets":[{"name":"' + name + '"}]}'
fixture = (
    "import sys; assert sys.stdin.buffer.read() == b'test-only\\n'; "
    f"sys.stdout.buffer.write({response.encode('utf-8')!r})"
)
with mock.patch.object(ctx, "command", return_value=[
    sys.executable, "-c", fixture,
]):
    assert ctx.run_json("listwalletdir", input_text="test-only\n") == {"wallets": [{"name": name}]}
"""
        env = dict(os.environ, LC_ALL="C", PYTHONUTF8="0", PYTHONCOERCECLOCALE="0")
        subprocess.run([sys.executable, "-c", script, str(MODULE_PATH)], env=env, check=True)

    def test_wallet_option_distinguishes_node_and_unnamed_wallet(self):
        ctx = wallet_secure_backup.CLIContext("btx-cli", Path("/node"), ["-regtest"])
        node_args = ["btx-cli", "-datadir=/node", "-regtest"]
        self.assertEqual(ctx.command("listwallets"), [*node_args, "listwallets"])
        self.assertEqual(ctx.command("getwalletinfo", wallet=""),
                         [*node_args, "-rpcwallet=", "getwalletinfo"])
        self.assertEqual(ctx.command("getwalletinfo", wallet="team/wallet"),
                         [*node_args, "-rpcwallet=team/wallet", "getwalletinfo"])

    def test_all_wallet_destinations_include_unnamed_wallet(self):
        names = ["", "team/wallet", "wallet.dat.bundle.btx/other"]
        for encrypted in (False, True):
            with self.subTest(encrypted=encrypted), tempfile.TemporaryDirectory() as tempdir:
                root = Path(tempdir).resolve()
                args = ["wallet_secure_backup.py", "--datadir", tempdir, "--output-dir", tempdir]
                if encrypted:
                    args.append("--encrypt-output")
                ctx = mock.Mock()
                ctx.run_json.side_effect = {
                    "listwalletdir": {"wallets": [{"name": name} for name in names]},
                    "listwallets": names,
                    "getblockchaininfo": {"chain": "regtest", "blocks": 0},
                }.__getitem__
                ctx.run_text.return_value = "btx-cli test"
                with mock.patch.object(sys, "argv", args), mock.patch("sys.stdout", new_callable=StringIO), \
                     mock.patch.object(wallet_secure_backup, "CLIContext", return_value=ctx), \
                     mock.patch.object(wallet_secure_backup, "prompt_archive_passphrase", return_value="test-only"), \
                     mock.patch.object(wallet_secure_backup, "export_wallet", return_value={}) as directory, \
                     mock.patch.object(wallet_secure_backup, "export_wallet_archive", return_value={}) as archive:
                    self.assertEqual(wallet_secure_backup.main(), 0)
                (backup_root,) = root.iterdir()
                actual = archive if encrypted else directory
                (directory if encrypted else archive).assert_not_called()
                path_key = "archive_path" if encrypted else "wallet_dir"
                expected = [f"{name}.bundle.btx" if encrypted else name for name in names[1:]]
                expected.insert(0, "wallet.dat/wallet.dat.bundle.btx" if encrypted else "wallet.dat")
                self.assertEqual([(call.kwargs["wallet"], call.kwargs[path_key]) for call in actual.call_args_list],
                                 [(name, backup_root / path) for name, path in zip(names, expected)])

    def test_directory_export_handles_child_selected_before_parent(self):
        requested = ["team/cold", "team"]
        with tempfile.TemporaryDirectory() as tempdir:
            args = ["wallet_secure_backup.py", "--datadir", tempdir, "--output-dir", tempdir,
                    *[f"--wallet={name}" for name in requested]]
            ctx = mock.Mock()
            ctx.run_json.side_effect = {
                "listwalletdir": {"wallets": [{"name": name} for name in requested]},
                "listwallets": requested,
                "getblockchaininfo": {"chain": "regtest", "blocks": 0},
            }.__getitem__
            ctx.run_text.return_value = "btx-cli test"

            def write_export(*, wallet, wallet_dir, **_kwargs):
                wallet_secure_backup.ensure_dir(wallet_dir)
                return {"wallet": wallet}

            with mock.patch.object(sys, "argv", args), mock.patch("sys.stdout", new_callable=StringIO), \
                 mock.patch.object(wallet_secure_backup, "CLIContext", return_value=ctx), \
                 mock.patch.object(wallet_secure_backup, "export_wallet", side_effect=write_export):
                self.assertEqual(wallet_secure_backup.main(), 0)

            (manifest_path,) = Path(tempdir).glob("*/manifest.json")
            manifest = json.loads(manifest_path.read_text())
            self.assertEqual(manifest["wallets"], requested)
            self.assertEqual(manifest["exported_wallets"], [{"wallet": "team"}, {"wallet": "team/cold"}])

    def test_wallet_unlock_uses_stdinwalletpassphrase(self):
        class UnlockCLIContext:
            def __init__(self):
                self.calls = []

            def run_text(self, method, *args, **kwargs):
                self.calls.append((method, args, kwargs))
                if method == "walletpassphrase":
                    return ""
                raise AssertionError(f"unexpected text RPC {method}")

        ctx = UnlockCLIContext()
        with mock.patch("getpass.getpass", return_value="wallet-pass"):
            unlocked = wallet_secure_backup.maybe_unlock_wallet(
                ctx,
                "wallet",
                {"private_keys_enabled": True, "unlocked_until": 0},
                timeout=30,
            )

        self.assertTrue(unlocked)
        self.assertEqual(len(ctx.calls), 1)
        method, args, kwargs = ctx.calls[0]
        self.assertEqual(method, "walletpassphrase")
        self.assertEqual(args, ("30",))
        self.assertEqual(kwargs["wallet"], "wallet")
        self.assertEqual(kwargs["input_text"], "wallet-pass\n")
        self.assertEqual(kwargs["extra_cli_args"], ["-stdinwalletpassphrase"])

    def test_plaintext_export_writes_wallet_balances_snapshot(self):
        class PlaintextFakeCLIContext:
            def __init__(self):
                self.calls = []

            def run_json(self, method, *args, **kwargs):
                self.calls.append((method, args, kwargs))
                if method == "getwalletinfo":
                    return {"private_keys_enabled": True, "unlocked_until": 1}
                if method == "getbalances":
                    return {"mine": {"trusted": "3.5", "untrusted_pending": "0", "immature": "0"}}
                if method == "z_gettotalbalance":
                    return {"transparent": "3.5", "shielded": "0", "total": "3.5"}
                if method == "z_verifywalletintegrity":
                    return {"integrity_ok": True, "warnings": ["rehydrate after unlock"]}
                if method == "listdescriptors":
                    return {"descriptors": []}
                if method == "z_listaddresses":
                    return []
                raise AssertionError(f"unexpected method {method}")

            def run_text(self, method, *args, **kwargs):
                self.calls.append((method, args, kwargs))
                if method == "backupwallet":
                    return ""
                raise AssertionError(f"unexpected text RPC {method}")

        for wallet in ("wallet", "team/wallet"):
            with self.subTest(wallet=wallet):
                ctx = PlaintextFakeCLIContext()
                warnings_handle = StringIO()
                with tempfile.TemporaryDirectory() as tempdir:
                    wallet_dir = Path(tempdir) / wallet
                    result = wallet_secure_backup.export_wallet(
                        ctx,
                        wallet,
                        wallet_dir,
                        unlock_timeout=30,
                        skip_viewing_keys=False,
                        warnings_handle=warnings_handle,
                    )

                    self.assertEqual(result["backup_file"], str(wallet_dir / f"{wallet_dir.name}.backup.dat"))
                    backup = next(call for call in ctx.calls if call[0] == "backupwallet")
                    self.assertEqual(backup[1], (result["backup_file"],))
                    self.assertEqual(backup[2]["wallet"], wallet)
                    self.assertTrue(result["integrity_ok"])
                    self.assertEqual(result["integrity_warnings"], ["rehydrate after unlock"])
                    self.assertTrue((wallet_dir / "getbalances.json").is_file())
                    balances = (wallet_dir / "getbalances.json").read_text(encoding="utf-8")
                    self.assertIn('"trusted": "3.5"', balances)
                    integrity = (wallet_dir / "z_verifywalletintegrity.json").read_text(encoding="utf-8")
                    self.assertIn('"integrity_ok": true', integrity)
                    backup_index = next(i for i, call in enumerate(ctx.calls) if call[0] == "backupwallet")
                    integrity_index = next(i for i, call in enumerate(ctx.calls) if call[0] == "z_verifywalletintegrity")
                    self.assertLess(integrity_index, backup_index)
                    self.assertIn("rehydrate after unlock", warnings_handle.getvalue())

    def test_archive_export_passes_placeholder_wallet_passphrase_and_bool(self):
        ctx = FakeCLIContext()
        warnings_handle = StringIO()
        with tempfile.TemporaryDirectory() as tempdir:
            archive_path = Path(tempdir) / "wallet.bundle.btx"
            result = wallet_secure_backup.export_wallet_archive(
                ctx,
                "wallet",
                archive_path,
                unlock_timeout=30,
                skip_viewing_keys=True,
                archive_passphrase="archive-pass",
                warnings_handle=warnings_handle,
            )

        self.assertEqual(result["bundle_files"], ["manifest.json", "getbalances.json"])
        backup_call = next(call for call in ctx.calls if call[0] == "backupwalletbundlearchive")
        self.assertEqual(backup_call[1], (str(archive_path), "", "false"))
        self.assertEqual(backup_call[2]["input_text"], "archive-pass\n")
        self.assertEqual(backup_call[2]["extra_cli_args"], ["-stdinbundlepassphrase"])

    def test_archive_export_uses_rpc_default_viewing_key_policy(self):
        ctx = FakeCLIContext()
        warnings_handle = StringIO()
        with tempfile.TemporaryDirectory() as tempdir:
            archive_path = Path(tempdir) / "wallet.bundle.btx"
            wallet_secure_backup.export_wallet_archive(
                ctx,
                "wallet",
                archive_path,
                unlock_timeout=30,
                skip_viewing_keys=False,
                archive_passphrase="archive-pass",
                warnings_handle=warnings_handle,
            )

        backup_call = next(call for call in ctx.calls if call[0] == "backupwalletbundlearchive")
        self.assertEqual(backup_call[1], (str(archive_path), ""))
        self.assertEqual(backup_call[2]["input_text"], "archive-pass\n")
        self.assertEqual(backup_call[2]["extra_cli_args"], ["-stdinbundlepassphrase"])

    def test_archive_export_records_integrity_warnings(self):
        class IntegrityWarningCLIContext(FakeCLIContext):
            def run_json(self, method, *args, **kwargs):
                self.calls.append((method, args, kwargs))
                if method == "getwalletinfo":
                    return {"private_keys_enabled": True, "unlocked_until": 1}
                if method == "backupwalletbundlearchive":
                    return {
                        "archive_file": str(args[0]),
                        "archive_sha256": "00" * 32,
                        "bundle_name": "wallet.bundle",
                        "bundle_files": ["manifest.json", "getbalances.json"],
                        "warnings": [],
                        "integrity": {
                            "integrity_ok": False,
                            "warnings": ["shielded scan is incomplete"],
                        },
                    }
                raise AssertionError(f"unexpected method {method}")

        ctx = IntegrityWarningCLIContext()
        warnings_handle = StringIO()
        with tempfile.TemporaryDirectory() as tempdir:
            archive_path = Path(tempdir) / "wallet.bundle.btx"
            result = wallet_secure_backup.export_wallet_archive(
                ctx,
                "wallet",
                archive_path,
                unlock_timeout=30,
                skip_viewing_keys=False,
                archive_passphrase="archive-pass",
                warnings_handle=warnings_handle,
            )

        self.assertEqual(result["integrity_ok"], False)
        self.assertEqual(result["integrity_warnings"], ["shielded scan is incomplete"])
        self.assertIn("wallet\tintegrity\tshielded scan is incomplete", warnings_handle.getvalue())

    def test_plaintext_export_surfaces_generic_integrity_failure(self):
        class IntegrityFailureCLIContext:
            def __init__(self):
                self.calls = []

            def run_json(self, method, *args, **kwargs):
                self.calls.append((method, args, kwargs))
                if method == "getwalletinfo":
                    return {"private_keys_enabled": True, "unlocked_until": 1}
                if method == "getbalances":
                    return {"mine": {"trusted": "3.5", "untrusted_pending": "0", "immature": "0"}}
                if method == "z_gettotalbalance":
                    return {"transparent": "3.5", "shielded": "0", "total": "3.5"}
                if method == "z_verifywalletintegrity":
                    return {"integrity_ok": False, "warnings": []}
                if method == "listdescriptors":
                    return {"descriptors": []}
                if method == "z_listaddresses":
                    return []
                raise AssertionError(f"unexpected method {method}")

            def run_text(self, method, *args, **kwargs):
                self.calls.append((method, args, kwargs))
                if method == "backupwallet":
                    return ""
                raise AssertionError(f"unexpected text RPC {method}")

        ctx = IntegrityFailureCLIContext()
        warnings_handle = StringIO()
        with tempfile.TemporaryDirectory() as tempdir:
            wallet_dir = Path(tempdir) / "wallet"
            result = wallet_secure_backup.export_wallet(
                ctx,
                "wallet",
                wallet_dir,
                unlock_timeout=30,
                skip_viewing_keys=False,
                warnings_handle=warnings_handle,
            )

        self.assertEqual(result["integrity_ok"], False)
        self.assertIn("integrity verification failed without a detailed warning", warnings_handle.getvalue())


if __name__ == "__main__":
    unittest.main()
