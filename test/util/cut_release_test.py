#!/usr/bin/env python3
"""Unit coverage for scripts/release/cut_release.py."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import fnmatch
import importlib.util
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT_PATH = ROOT / "scripts" / "release" / "cut_release.py"


def load_module():
    spec = importlib.util.spec_from_file_location("cut_release", SCRIPT_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class CutReleaseTest(unittest.TestCase):
    def setUp(self):
        self.module = load_module()

    def _create_primary_guix_outputs(
        self,
        repo_root: pathlib.Path,
        tag: str,
    ) -> tuple[pathlib.Path, dict[str, pathlib.Path]]:
        version = self.module.derive_version_from_tag(tag)
        output_dir = repo_root / f"guix-build-{self.module.derive_version_from_tag(tag)}" / "output"
        primary_assets: dict[str, pathlib.Path] = {}
        file_names = {
            "x86_64-linux-gnu": f"bitcoin-{version}-x86_64-linux-gnu.tar.gz",
            "x86_64-linux-gnu-cuda12": f"bitcoin-{version}-x86_64-linux-gnu-cuda12.tar.gz",
            "x86_64-linux-gnu-cuda13": f"bitcoin-{version}-x86_64-linux-gnu-cuda13.tar.gz",
            "aarch64-linux-gnu": f"bitcoin-{version}-aarch64-linux-gnu.tar.gz",
            "x86_64-w64-mingw32": f"bitcoin-{version}-win64-pgpverifiable.zip",
            "x86_64-apple-darwin": f"bitcoin-{version}-x86_64-apple-darwin-unsigned.tar.gz",
            "arm64-apple-darwin": f"bitcoin-{version}-arm64-apple-darwin-unsigned.tar.gz",
        }
        for host in self.module.PRIMARY_GUIX_OUTPUTS:
            host_dir = output_dir / host
            host_dir.mkdir(parents=True, exist_ok=True)
            asset_path = host_dir / file_names[host]
            asset_path.write_text(f"{host}\n", encoding="utf-8")
            primary_assets[host] = asset_path

        # Extra Guix artifacts should not become primary platform assets.
        (output_dir / "x86_64-linux-gnu" / f"bitcoin-{version}-x86_64-linux-gnu-debug.tar.gz").write_text(
            "debug\n",
            encoding="utf-8",
        )
        (output_dir / "x86_64-apple-darwin" / f"bitcoin-{version}-x86_64-apple-darwin-unsigned.zip").write_text(
            "zip\n",
            encoding="utf-8",
        )
        return output_dir, primary_assets

    def test_default_guix_output_dir_follows_release_tag(self):
        repo_root = pathlib.Path("/tmp/btx-node")
        output_dir = self.module.default_guix_output_dir(repo_root, "v29.2")
        self.assertEqual(output_dir, repo_root / "guix-build-29.2" / "output")

    def test_primary_patterns_accept_canonical_packaged_archive_names(self):
        canonical_names = {
            "x86_64-linux-gnu": "btx-0.33.0-x86_64-linux-gnu.tar.gz",
            "x86_64-linux-gnu-cuda12": "btx-0.33.0-x86_64-linux-gnu-cuda12.tar.gz",
            "x86_64-linux-gnu-cuda13": "btx-0.33.0-x86_64-linux-gnu-cuda13.tar.gz",
            "aarch64-linux-gnu": "btx-0.33.0-aarch64-linux-gnu.tar.gz",
            "x86_64-w64-mingw32": "btx-0.33.0-x86_64-w64-mingw32.zip",
            "x86_64-apple-darwin": "btx-0.33.0-x86_64-apple-darwin.tar.gz",
            "arm64-apple-darwin": "btx-0.33.0-arm64-apple-darwin.tar.gz",
        }
        for host, archive_name in canonical_names.items():
            with self.subTest(host=host):
                self.assertTrue(
                    any(fnmatch.fnmatch(archive_name, pattern) for pattern in self.module.PRIMARY_HOST_PATTERNS[host])
                )

    def test_main_stages_existing_outputs_and_auto_discovers_attestations(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            repo_root = root / "btx-node"
            repo_root.mkdir()
            output_dir, primary_assets = self._create_primary_guix_outputs(repo_root, "v29.2")
            attestations_dir = root / "guix.sigs" / "29.2" / "alice"
            attestations_dir.mkdir(parents=True)
            (attestations_dir / "noncodesigned.SHA256SUMS").write_text("attest\n", encoding="utf-8")

            commands: list[list[str]] = []
            original_run_checked = self.module.run_checked
            try:
                self.module.run_checked = lambda command, **kwargs: commands.append(command)
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    exit_code = self.module.main(
                        [
                            "--repo-root",
                            str(repo_root),
                            "--tag",
                            "v29.2",
                            "--bundle-dir",
                            str(root / "bundle"),
                        ]
                    )
            finally:
                self.module.run_checked = original_run_checked

            self.assertEqual(exit_code, 0)
            self.assertEqual(len(commands), 3)
            verify_command = commands[0]
            self.assertEqual(verify_command[0], sys.executable)
            self.assertTrue(
                verify_command[1].endswith("/scripts/release/verify_release_btxd.py")
            )
            self.assertIn("--archive", verify_command)
            collect_command = commands[1]
            self.assertEqual(collect_command[0], sys.executable)
            self.assertTrue(
                collect_command[1].endswith("/scripts/release/collect_release_assets.py")
            )
            self.assertEqual(collect_command[2], "--output-dir")
            for host in self.module.PRIMARY_GUIX_OUTPUTS:
                self.assertIn(str(primary_assets[host].resolve()), collect_command)
                self.assertIn(str(primary_assets[host].resolve()), verify_command)
            self.assertNotIn(
                str((output_dir / "x86_64-linux-gnu" / "bitcoin-29.2-x86_64-linux-gnu-debug.tar.gz").resolve()),
                collect_command,
            )
            self.assertNotIn(
                str((output_dir / "x86_64-apple-darwin" / "bitcoin-29.2-x86_64-apple-darwin-unsigned.zip").resolve()),
                collect_command,
            )
            self.assertIn("--attestations-dir", collect_command)
            self.assertIn(str((root / "guix.sigs" / "29.2").resolve()), collect_command)
            self.assertIn("--dry-run", commands[2])

            summary = json.loads(output.getvalue())
            self.assertEqual(summary["guix_output_dir"], str(output_dir.resolve()))
            self.assertEqual(
                summary["primary_archives"],
                [str(primary_assets[host].resolve()) for host in self.module.PRIMARY_GUIX_OUTPUTS],
            )
            self.assertEqual(summary["attestations_dir"], [str((root / "guix.sigs" / "29.2").resolve())])
            self.assertEqual(summary["published"], False)

    def test_main_generates_snapshot_and_publishes_release(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            repo_root = root / "btx-node"
            repo_root.mkdir()
            _, primary_assets = self._create_primary_guix_outputs(repo_root, "v29.2")

            commands: list[list[str]] = []
            original_run_checked = self.module.run_checked
            try:
                self.module.run_checked = lambda command, **kwargs: commands.append(command)
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    exit_code = self.module.main(
                        [
                            "--repo-root",
                            str(repo_root),
                            "--tag",
                            "v29.2",
                            "--bundle-dir",
                            str(root / "bundle"),
                            "--generate-snapshot",
                            "--rollback",
                            "60776",
                            "--btx-cli",
                            str(repo_root / "build-btx" / "bin" / "btx-cli"),
                            "--rpc-arg=-datadir=/srv/btx-main",
                            "--token-file",
                            str(root / "github.key"),
                            "--publish",
                        ]
                    )
            finally:
                self.module.run_checked = original_run_checked

            self.assertEqual(exit_code, 0)
            self.assertEqual(len(commands), 5)
            self.assertIn("generate_assumeutxo.py", commands[0][1])
            self.assertIn("--rollback", commands[0])
            self.assertIn("verify_release_btxd.py", commands[1][1])
            self.assertIn("--archive", commands[1])
            self.assertIn("collect_release_assets.py", commands[2][1])
            for host in self.module.PRIMARY_GUIX_OUTPUTS:
                self.assertIn(str(primary_assets[host].resolve()), commands[2])
            self.assertIn("--dry-run", commands[3])
            self.assertIn("--publish", commands[4])
            self.assertNotIn("--dry-run", commands[4])

            summary = json.loads(output.getvalue())
            self.assertTrue(summary["snapshot"].endswith("release-artifacts/29.2/snapshot/snapshot.dat"))
            self.assertTrue(summary["snapshot_manifest"].endswith("release-artifacts/29.2/snapshot/snapshot.manifest.json"))
            self.assertTrue(summary["snapshot_report"].endswith("release-artifacts/29.2/snapshot/snapshot.report.json"))
            self.assertEqual(summary["published"], True)

    def test_generated_snapshot_downloads_from_staged_manifest(self):
        def import_script(name, relative_path):
            spec = importlib.util.spec_from_file_location(name, ROOT / relative_path)
            assert spec is not None and spec.loader is not None
            module = importlib.util.module_from_spec(spec)
            sys.modules[name] = module
            spec.loader.exec_module(module)
            return module

        generator = import_script("cut_test_generator", "contrib/devtools/generate_assumeutxo.py")
        collector = import_script("cut_test_collector", "scripts/release/collect_release_assets.py")
        faststart = import_script("cut_test_faststart", "contrib/faststart/btx-faststart.py")
        snapshot_bytes = b"utxo\xff\x09\x00" + b"snapshot fixture"

        def dump(**kwargs):
            kwargs["snapshot_path"].write_bytes(snapshot_bytes)
            return {
                "base_height": 2,
                "txoutset_hash": "11" * 32,
                "nchaintx": 3,
                "base_hash": "22" * 32,
            }

        for local_name in ("snapshot.dat", "mainnet-utxo-2.dat"):
            with self.subTest(local_name=local_name), tempfile.TemporaryDirectory() as tmpdir:
                root = pathlib.Path(tmpdir)
                local_path = root / "generated" / local_name
                args = argparse.Namespace(
                    generate_snapshot=True, snapshot=None, snapshot_manifest=None,
                    snapshot_type="latest", rollback=None, tag="v29.2",
                    snapshot_out=str(local_path), snapshot_manifest_out=None,
                    snapshot_report_out=None, btx_cli="fixture-cli", chain="main", rpc_arg=[],
                )
                with (
                    mock.patch.object(self.module, "run_checked",
                                      side_effect=lambda command, **kwargs: generator.main(command[2:])),
                    mock.patch.object(generator, "run_dumptxoutset", side_effect=dump),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    snapshot, manifest, report = self.module.maybe_generate_snapshot(args, root)

                self.assertEqual(snapshot, local_path)
                self.assertEqual(pathlib.Path(json.loads(report.read_text())["snapshot"]["path"]), local_path.resolve())
                bundle = root / "bundle"
                bundle.mkdir()
                staged = collector.stage_snapshot_artifacts(
                    argparse.Namespace(snapshot=snapshot, snapshot_manifest=manifest), bundle,
                )
                paths = [path for _, path in staged]
                self.assertEqual([path.name for path in paths], ["snapshot.dat", "snapshot.manifest.json"])
                faststart_args = argparse.Namespace(
                    snapshot_url=None, snapshot_sha256=None, snapshot_manifest=str(paths[1]), chain="main",
                )
                source, digest, name, _ = faststart.snapshot_from_args(faststart_args)
                with contextlib.redirect_stdout(io.StringIO()):
                    downloaded = faststart.download_snapshot(source, root / "download" / name, digest)
                    with self.assertRaisesRegex(ValueError, "Snapshot SHA256 mismatch"):
                        faststart.download_snapshot(source, root / "bad-download" / name, "00" * 32)
                self.assertEqual(downloaded.read_bytes(), snapshot_bytes)
                self.assertEqual(digest, hashlib.sha256(snapshot_bytes).hexdigest())
                self.assertFalse((root / "bad-download" / name).exists())

    def test_main_rejects_half_provided_snapshot_pair(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            repo_root = root / "btx-node"
            repo_root.mkdir()
            self._create_primary_guix_outputs(repo_root, "v29.2")

            with self.assertRaisesRegex(ValueError, "must be provided together"):
                self.module.main(
                    [
                        "--repo-root",
                        str(repo_root),
                        "--tag",
                        "v29.2",
                        "--bundle-dir",
                        str(root / "bundle"),
                        "--snapshot",
                        str(root / "snapshot.dat"),
                    ]
                )

    def test_main_runs_agent_setup_smoke_install_when_requested(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            repo_root = root / "btx-node"
            repo_root.mkdir()
            _, primary_assets = self._create_primary_guix_outputs(repo_root, "v29.2")

            commands: list[list[str]] = []
            original_run_checked = self.module.run_checked
            try:
                self.module.run_checked = lambda command, **kwargs: commands.append(command)
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    exit_code = self.module.main(
                        [
                            "--repo-root",
                            str(repo_root),
                            "--tag",
                            "v29.2",
                            "--bundle-dir",
                            str(root / "bundle"),
                            "--smoke-platform",
                            "linux-x86_64",
                        ]
                    )
            finally:
                self.module.run_checked = original_run_checked

            self.assertEqual(exit_code, 0)
            self.assertEqual(len(commands), 4)
            self.assertIn("verify_release_btxd.py", commands[0][1])
            self.assertIn("--archive", commands[0])
            self.assertIn("collect_release_assets.py", commands[1][1])
            for host in self.module.PRIMARY_GUIX_OUTPUTS:
                self.assertIn(str(primary_assets[host].resolve()), commands[1])
            self.assertIn("--dry-run", commands[2])
            self.assertIn("btx-agent-setup.py", commands[3][1])
            self.assertIn("--platform", commands[3])
            self.assertIn("linux-x86_64", commands[3])
            self.assertIn("--force", commands[3])
            self.assertIn("--json", commands[3])

            summary = json.loads(output.getvalue())
            self.assertEqual(summary["smoke_platform"], "linux-x86_64")
            self.assertTrue(summary["smoke_install_dir"].endswith("bundle-smoke-linux-x86_64"))


    def test_relative_bundle_and_inputs_are_shared_by_release_steps(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir).resolve()
            repo_root = root / "checkout"
            self._create_primary_guix_outputs(repo_root, "v29.2")
            caller = root / "operator"
            caller.mkdir()
            bundle = caller / "staged bundle"
            output = io.StringIO()
            previous = pathlib.Path.cwd()
            try:
                os.chdir(caller)
                with mock.patch.object(self.module, "run_checked") as run, contextlib.redirect_stdout(output):
                    result = self.module.main([
                        "--repo-root", str(repo_root),
                        "--tag", "v29.2",
                        "--bundle-dir", bundle.name,
                        "--snapshot", "inputs/snapshot.dat",
                        "--snapshot-manifest", "inputs/snapshot.json",
                        "--checksum-signature", "inputs/SHA256SUMS.asc",
                        "--body-file", "inputs/release notes.md",
                        "--token-file", "inputs/token.txt",
                        "--source", "inputs/extra.txt",
                        "--attestations-dir", "inputs/attestations",
                        "--smoke-platform", "linux-x86_64",
                    ])
            finally:
                os.chdir(previous)

            self.assertEqual(result, 0)
            self.assertEqual(json.loads(output.getvalue())["bundle_dir"], str(bundle))
            commands = {pathlib.Path(call.args[0][1]).name: call.args[0] for call in run.call_args_list}
            for name, flag, expected in (
                ("collect_release_assets.py", "--output-dir", bundle),
                ("publish_github_release.py", "--bundle-dir", bundle),
                ("btx-agent-setup.py", "--release-manifest", bundle / "btx-release-manifest.json"),
                ("collect_release_assets.py", "--snapshot", caller / "inputs/snapshot.dat"),
                ("collect_release_assets.py", "--snapshot-manifest", caller / "inputs/snapshot.json"),
                ("collect_release_assets.py", "--checksum-signature", caller / "inputs/SHA256SUMS.asc"),
                ("publish_github_release.py", "--body-file", caller / "inputs/release notes.md"),
                ("publish_github_release.py", "--token-file", caller / "inputs/token.txt"),
                ("collect_release_assets.py", "--source", caller / "inputs/extra.txt"),
                ("collect_release_assets.py", "--attestations-dir", caller / "inputs/attestations"),
            ):
                command = commands[name]
                values = [command[index + 1] for index, value in enumerate(command) if value == flag]
                with self.subTest(script=name, flag=flag):
                    self.assertIn(str(expected), values)


if __name__ == "__main__":
    unittest.main()
