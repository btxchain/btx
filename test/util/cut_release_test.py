#!/usr/bin/env python3
"""Unit coverage for scripts/release/cut_release.py."""

from __future__ import annotations

import contextlib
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
REQUIRED_OUTPUTS = (
    "x86_64-linux-gnu",
    "x86_64-linux-gnu-cuda12",
    "aarch64-linux-gnu",
    "arm64-apple-darwin",
)
OPTIONAL_OUTPUTS = (
    "x86_64-linux-gnu-cuda13",
    "x86_64-w64-mingw32",
    "x86_64-apple-darwin",
)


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
        hosts: tuple[str, ...] | None = None,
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
        if hosts is None:
            hosts = self.module.PRIMARY_GUIX_OUTPUTS
        for host in hosts:
            host_dir = output_dir / host
            host_dir.mkdir(parents=True, exist_ok=True)
            asset_path = host_dir / file_names[host]
            asset_path.write_text(f"{host}\n", encoding="utf-8")
            primary_assets[host] = asset_path

        return output_dir, primary_assets

    def _cut_args(self, repo_root: pathlib.Path) -> list[str]:
        return [
            "--repo-root", str(repo_root),
            "--tag", "v29.2",
            "--bundle-dir", str(repo_root.parent / "bundle"),
        ]

    def _assert_archive_handoff(self, calls, assets):
        verify, collect, dry_run = (call.args[0] for call in calls)
        for command, script, flag in (
            (verify, "verify_release_btxd.py", "--archive"),
            (collect, "collect_release_assets.py", "--source"),
        ):
            self.assertEqual(pathlib.Path(command[1]).name, script)
            values = [command[index + 1] for index, value in enumerate(command) if value == flag]
            self.assertCountEqual(values, [str(asset.resolve()) for asset in assets])
        self.assertEqual(pathlib.Path(dry_run[1]).name, "publish_github_release.py")
        self.assertIn("--dry-run", dry_run)
        self.assertNotIn("--publish", dry_run)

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
            # Extra Guix artifacts must be excluded from the primary archive set.
            (output_dir / "x86_64-linux-gnu" / "bitcoin-29.2-x86_64-linux-gnu-debug.tar.gz").touch()
            (output_dir / "x86_64-apple-darwin" / "bitcoin-29.2-x86_64-apple-darwin-unsigned.zip").touch()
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

    def test_main_stages_required_outputs_and_available_optional_outputs(self):
        for optional in ((), *((host,) for host in OPTIONAL_OUTPUTS)):
            with self.subTest(optional=optional), tempfile.TemporaryDirectory() as tmpdir:
                repo_root = pathlib.Path(tmpdir) / "checkout"
                _, assets = self._create_primary_guix_outputs(repo_root, "v29.2", REQUIRED_OUTPUTS + optional)
                output = io.StringIO()
                with mock.patch.object(self.module, "run_checked") as run, contextlib.redirect_stdout(output):
                    self.assertEqual(self.module.main(self._cut_args(repo_root)), 0)
                self._assert_archive_handoff(run.call_args_list, assets.values())
                self.assertCountEqual(
                    json.loads(output.getvalue())["primary_archives"],
                    [str(asset.resolve()) for asset in assets.values()],
                )

    def test_main_rejects_any_missing_required_output_before_verification(self):
        for missing in REQUIRED_OUTPUTS:
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as tmpdir:
                repo_root = pathlib.Path(tmpdir) / "checkout"
                hosts = tuple(host for host in REQUIRED_OUTPUTS + OPTIONAL_OUTPUTS if host != missing)
                output_dir, _ = self._create_primary_guix_outputs(repo_root, "v29.2", hosts)
                with mock.patch.object(self.module, "run_checked") as run:
                    with self.assertRaises(FileNotFoundError) as error:
                        self.module.main(self._cut_args(repo_root))
                    self.assertEqual(
                        str(error.exception),
                        f"Missing required Guix output directories: {output_dir.resolve() / missing}",
                    )
                    run.assert_not_called()

    def test_main_requires_and_stages_only_explicitly_selected_outputs(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_root = pathlib.Path(tmpdir) / "checkout"
            selected = OPTIONAL_OUTPUTS[0]
            args = [*self._cut_args(repo_root), "--guix-host", selected]
            output_dir, _ = self._create_primary_guix_outputs(repo_root, "v29.2", REQUIRED_OUTPUTS)
            with mock.patch.object(self.module, "run_checked") as run:
                with self.assertRaises(FileNotFoundError) as error:
                    self.module.main(args)
                self.assertEqual(
                    str(error.exception),
                    f"Missing required Guix output directories: {output_dir.resolve() / selected}",
                )
                run.assert_not_called()

                _, assets = self._create_primary_guix_outputs(repo_root, "v29.2", OPTIONAL_OUTPUTS)
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(self.module.main(args), 0)
                self._assert_archive_handoff(run.call_args_list, [assets[selected]])

    def test_main_rejects_invalid_archive_in_present_optional_output(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_root = pathlib.Path(tmpdir) / "checkout"
            _, assets = self._create_primary_guix_outputs(repo_root, "v29.2")
            assets[OPTIONAL_OUTPUTS[0]].unlink()
            with mock.patch.object(self.module, "run_checked") as run:
                with self.assertRaisesRegex(FileNotFoundError, "canonical primary archive for x86_64-linux-gnu-cuda13"):
                    self.module.main(self._cut_args(repo_root))
                run.assert_not_called()

    def test_main_selects_available_outputs_after_default_guix_build(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_root = pathlib.Path(tmpdir) / "checkout"
            repo_root.mkdir()
            staged_hosts = REQUIRED_OUTPUTS + (OPTIONAL_OUTPUTS[0],)
            assets = {}

            def fake_run(command, *, cwd, env=None):
                if pathlib.Path(command[0]).name == "guix-build":
                    self.assertEqual(cwd, repo_root.resolve())
                    self.assertEqual(
                        env["HOSTS"].split(),
                        ["x86_64-linux-gnu", "aarch64-linux-gnu", "x86_64-w64-mingw32",
                         "x86_64-apple-darwin", "arm64-apple-darwin"],
                    )
                    _, built_assets = self._create_primary_guix_outputs(repo_root, "v29.2", staged_hosts)
                    assets.update(built_assets)

            with (
                mock.patch.object(self.module, "run_checked", side_effect=fake_run) as run,
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(self.module.main([*self._cut_args(repo_root), "--build-with-guix"]), 0)
            self.assertEqual(pathlib.Path(run.call_args_list[0].args[0][0]).name, "guix-build")
            self._assert_archive_handoff(run.call_args_list[1:], assets.values())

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
