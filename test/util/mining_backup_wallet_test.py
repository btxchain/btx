#!/usr/bin/env python3
"""Check repeat invocations of the shell backup wrapper with a disposable CLI."""
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / "contrib/mining/backup-wallet.sh"
CLI = """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
cmd, *args = [arg for arg in sys.argv[1:] if not arg.startswith('-')]
if cmd == 'help':
    sys.exit(0 if args in (['backupwalletbundle'], ['getbalances']) else 1)
if cmd == 'backupwalletbundle':
    out = Path(args[0])
    out.mkdir(exist_ok=False)
    (out / 'fixture').write_text(os.environ['RECORD'])
    print(json.dumps({'record': os.environ['RECORD']}))
elif cmd == 'backupwallet':
    with Path(args[0]).open("x") as file:
        file.write(os.environ["RECORD"])
else:
    print(json.dumps({'record': os.environ['RECORD']}))
"""


class BackupWalletTest(unittest.TestCase):
    def check_repeat(self, fmt, advance_clock, default_format=False):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            cli = work / "fake-cli"
            cli.write_text(CLI)
            cli.chmod(0o755)
            date = work / "date"
            date.write_text('#!/bin/sh\nprintf "%s\\n" "$STAMP"\n')
            date.chmod(0o755)
            outputs = []
            fields_by_run = []
            for i in range(2):
                env = dict(os.environ, RECORD=str(i), STAMP=f"20261130-00000{i if advance_clock else 0}",
                           PATH=str(work) + os.pathsep + os.environ["PATH"])
                cmd = ["bash", str(SCRIPT), f"--cli={cli}", f"--backup-dir={work / 'backups'}"]
                if default_format:
                    env.pop("BTX_WALLET_BACKUP_FORMAT", None)
                else:
                    cmd.append(f"--format={fmt}")
                proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=10)
                if i and fmt == "bundle":
                    self.assertTrue(outputs[0][1].read_bytes(), "second invocation truncated the first receipt")
                self.assertEqual(proc.returncode, 0, proc.stderr)
                fields = dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)
                fields_by_run.append(fields)
                if i == 0 or advance_clock:
                    standard = f"miner-{env['STAMP']}"
                    ext = ".bundle.json" if fmt == "bundle" else ".sqlite.bak"
                    key = "bundle_result" if fmt == "bundle" else "wallet_backup"
                    self.assertEqual(Path(fields[key]), work / "backups" / (standard + ext))
                if fmt == "bundle":
                    outputs.append((Path(fields["bundle_dir"]) / "fixture", Path(fields["bundle_result"])))
                else:
                    outputs.append((Path(fields["wallet_backup"]), Path(fields["checksum"])))
            for i, (data, receipt) in enumerate(outputs):
                self.assertEqual(data.read_text(), str(i))
                self.assertTrue(receipt.is_file())
                self.assertEqual(receipt.stat().st_mode & 0o077, 0)
                if fmt == "bundle":
                    self.assertEqual(json.loads(receipt.read_text()), {"record": str(i)})
                else:
                    digest = hashlib.sha256(data.read_bytes()).hexdigest()
                    self.assertEqual(receipt.read_text().split()[0], digest)
                    for key in ("descriptors_backup", "walletinfo_backup", "balances_backup"):
                        self.assertEqual(json.loads(Path(fields_by_run[i][key]).read_text()), {"record": str(i)})

    def test_preexisting_sidecar_and_concurrent_invocations(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            out = work / "backups"
            out.mkdir()
            old = out / "miner-20261130-000000.balances.json"
            old.write_text('{"historical":true}')
            cli = work / "fake-cli"
            cli.write_text(CLI)
            cli.chmod(0o755)
            date = work / "date"
            date.write_text('#!/bin/sh\necho 20261130-000000\n')
            date.chmod(0o755)

            def invoke(n):
                env = dict(os.environ, RECORD=str(n), PATH=str(work) + os.pathsep + os.environ["PATH"])
                proc = subprocess.run(["bash", str(SCRIPT), f"--cli={cli}", f"--backup-dir={out}"],
                                      env=env, capture_output=True, text=True, timeout=10)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                fields = dict(line.split("=", 1) for line in proc.stdout.splitlines())
                result = Path(fields["bundle_result"])
                self.assertEqual(result.parent, out)
                self.assertEqual(json.loads(result.read_bytes()), {"record": str(n)})
                self.assertEqual((Path(fields["bundle_dir"]) / "fixture").read_text(), str(n))
                return result

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                paths = list(pool.map(invoke, range(4)))
            self.assertEqual(len(set(paths)), 4)
            self.assertEqual(old.read_text(), '{"historical":true}')

    def test_relative_backup_dir_is_resolved_before_wallet_rpc(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder).resolve()
            daemon_cwd = work / "daemon"
            daemon_cwd.mkdir()
            fake = work / "fake-cli"
            fake.write_text(CLI)
            fake.chmod(0o755)
            cli = work / "cli"
            cli.write_text('#!/bin/sh\ncd "$DAEMON_CWD" || exit 1\nexec "$BACKUP_FAKE" "$@"\n')
            cli.chmod(0o755)
            env = dict(os.environ, DAEMON_CWD=str(daemon_cwd), BACKUP_FAKE=str(fake), RECORD="fixture")
            for fmt in ("bundle", "legacy"):
                with self.subTest(format=fmt):
                    caller = work / fmt
                    caller.mkdir()
                    proc = subprocess.run(
                        ["bash", str(SCRIPT), f"--cli={cli}", "--backup-dir=save here", f"--format={fmt}"],
                        cwd=caller, env=env, capture_output=True, text=True, timeout=10,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    fields = dict(line.split("=", 1) for line in proc.stdout.splitlines())
                    output = caller / "save here"
                    artifact = (Path(fields["bundle_dir"]) / "fixture" if fmt == "bundle"
                                else Path(fields["wallet_backup"]))
                    self.assertTrue(artifact.is_relative_to(output))
                    self.assertEqual(artifact.read_text(), "fixture")
                    self.assertFalse((daemon_cwd / "save here").exists())

    def test_nested_wallet_names_keep_the_exact_rpc_wallet(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder).resolve()
            fake = work / "fake-cli"
            fake.write_text(CLI)
            fake.chmod(0o755)
            cli = work / "cli"
            cli.write_text('#!/bin/sh\n'
                           '[ "$1" = "-rpcwallet=$EXPECTED_WALLET" ] || exit 65\n'
                           f'exec {shlex.quote(str(fake))} "$@"\n')
            cli.chmod(0o755)
            for wallet in ("teams/miner one", str(work / "external/miner one")):
                for fmt in ("bundle", "legacy"):
                    with self.subTest(wallet=wallet, format=fmt), tempfile.TemporaryDirectory(dir=work) as target:
                        output = Path(target) / "backups"
                        env = dict(os.environ, EXPECTED_WALLET=wallet, RECORD="selected wallet")
                        result = subprocess.run(
                            ["bash", str(SCRIPT), f"--cli={cli}", f"--wallet={wallet}",
                             f"--backup-dir={output}", f"--format={fmt}"],
                            env=env, capture_output=True, text=True, timeout=10,
                        )
                        self.assertEqual(result.returncode, 0, result.stderr)
                        fields = dict(line.split("=", 1) for line in result.stdout.splitlines())
                        backup = Path(fields["bundle_dir" if fmt == "bundle" else "wallet_backup"])
                        self.assertEqual(backup.parent, output)
                        self.assertTrue(backup.name.startswith("miner one-"), backup)
                        artifact = backup / "fixture" if fmt == "bundle" else backup
                        self.assertEqual(artifact.read_text(), "selected wallet")
                        receipt = Path(fields["bundle_result" if fmt == "bundle" else "checksum"])
                        self.assertEqual(receipt.parent, output)
                        self.assertTrue(receipt.read_bytes())

    def test_custom_node_options_are_forwarded_to_every_rpc(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder).resolve()
            config = work / "node config.conf"
            datadir = work / "node data"
            fake = work / "fake-cli"
            fake.write_text(CLI)
            fake.chmod(0o755)
            cli = work / "checked-cli"
            expected = (f"-datadir={datadir}", f"-conf={config}", "-chain=regtest",
                        "-rpcport=29443", "-rpcwallet=teams/miner one")
            checks = [f'[ "$1" = {shlex.quote(arg)} ] || exit 65; shift' for arg in expected]
            cli.write_text("\n".join(["#!/bin/sh", *checks, f'exec {shlex.quote(str(fake))} "$@"', ""]))
            cli.chmod(0o755)
            env = dict(os.environ, RECORD="custom node wallet")
            for fmt in ("bundle", "legacy"):
                with self.subTest(format=fmt):
                    result = subprocess.run(
                        ["bash", str(SCRIPT), f"--cli={cli}", f"--datadir={datadir}",
                         f"--conf={config}", "--chain=regtest", "--rpcport=29443",
                         "--wallet=teams/miner one", f"--backup-dir={work / fmt}", f"--format={fmt}"],
                        env=env, capture_output=True, text=True, timeout=10,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    fields = dict(line.split("=", 1) for line in result.stdout.splitlines())
                    artifact = (Path(fields["bundle_dir"]) / "fixture" if fmt == "bundle"
                                else Path(fields["wallet_backup"]))
                    self.assertEqual(artifact.read_text(), "custom node wallet")

    def test_legacy_checksum_follows_moved_wallet_bytes(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder).resolve()
            cli = work / "fake-cli"
            cli.write_text(CLI)
            cli.chmod(0o755)
            original = work / "original backups"
            copied = work / "recovery media"
            copied.mkdir()
            result = subprocess.run(
                ["bash", str(SCRIPT), f"--cli={cli}", "--wallet=teams/miner one",
                 f"--backup-dir={original}", "--format=legacy"],
                env=dict(os.environ, RECORD="test backup bytes"),
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            fields = dict(line.split("=", 1) for line in result.stdout.splitlines())
            backup = Path(fields["wallet_backup"])
            receipt = Path(fields["checksum"])
            self.assertEqual(backup.parent, original)
            self.assertEqual(receipt.parent, original)
            self.assertEqual(receipt.stat().st_mode & 0o077, 0)
            self.assertIn("miner one-", backup.name)
            copy = Path(shutil.copyfile(backup, copied / backup.name))
            shutil.copyfile(receipt, copied / receipt.name)

            def verify_copy():
                return subprocess.run(
                    ["shasum", "-a", "256", "-c", receipt.name],
                    cwd=copied, capture_output=True, text=True, timeout=10,
                )

            with self.subTest("changed copy while original exists"):
                copy.write_bytes(b"modified fixture bytes")
                check = verify_copy()
                print(f"changed copy while original exists: checksum exit {check.returncode}", flush=True)
                self.assertNotEqual(check.returncode, 0, "checksum accepted changed bytes in the copied backup")

            with self.subTest("healthy copy after original moves"):
                shutil.copyfile(backup, copy)
                original.rename(work / "original disconnected")
                check = verify_copy()
                print(f"healthy copy after original moves: checksum exit {check.returncode}", flush=True)
                self.assertEqual(check.returncode, 0, check.stderr.replace(str(work), "<fixture>"))

    def test_default_format_still_creates_a_bundle(self):
        self.check_repeat("bundle", advance_clock=False, default_format=True)

    def test_repeated_backups(self):
        for fmt in ("bundle", "legacy"):
            for advance in (True, False):
                with self.subTest(fmt=fmt, advance=advance):
                    self.check_repeat(fmt, advance)


if __name__ == "__main__":
    unittest.main()
