#!/usr/bin/env python3
"""Unit coverage for the local release cutter and its archive handoff."""

from __future__ import annotations

import contextlib
import errno
import importlib.util
import io
import json
import os
import pathlib
import stat
import subprocess
import sys
import tarfile
import zipfile
import tempfile
import unittest
from unittest import mock

import bundle_windows_python_runtime_test as windows_fixture
from verify_release_btxd_test import make_pe


ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT_PATH = ROOT / "scripts" / "release" / "cut_local_release.py"


def load_module():
    spec = importlib.util.spec_from_file_location("cut_local_release", SCRIPT_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class PackageOutputRetryTest(unittest.TestCase):
    platforms = ("linux-x86_64", "windows-x86_64")

    def setUp(self):
        path = ROOT / "scripts" / "release" / "package_release_archive.py"
        spec = importlib.util.spec_from_file_location("package_release_archive", path)
        assert spec is not None
        assert spec.loader is not None
        self.package = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.package)

    def package_to(self, output_dir, platform, payload, stdout):
        archive_format = self.package.PLATFORM_CONFIGS[platform]["archive_format"]
        suffix = ".exe" if archive_format == "zip" else ""
        members = {f"bin/btx-cli{suffix}": b"cli fixture", f"bin/btxd{suffix}": payload}

        def stage_fixture(**kwargs):
            release_root = kwargs["temp_root"] / "btx-0.34.18"
            (release_root / "bin").mkdir(parents=True)
            for name, content in members.items():
                binary = release_root / name
                binary.write_bytes(content)
                binary.chmod(0o755)
            return release_root, list(members), []

        archive_name = self.package.archive_filename("0.34.18", platform, None)
        args = ["--output-dir", str(output_dir), "--version", "0.34.18",
                "--platform-id", platform, "--btxd", f"btxd{suffix}", "--btx-cli", f"btx-cli{suffix}"]
        with mock.patch.object(self.package, "stage_release_tree", side_effect=stage_fixture), \
             mock.patch.object(self.package, "source_date_epoch", return_value=1700000000), \
             contextlib.redirect_stdout(stdout):
            self.assertEqual(self.package.main(args), 0)
        path = output_dir / archive_name
        self.assertEqual(json.loads(stdout.getvalue()), {
            "archive_path": str(path),
            "archive_name": archive_name,
            "platform_id": platform,
            "archive_format": archive_format,
            "included_paths": list(members),
            "skipped_binaries": [],
        })
        if archive_format == "zip":
            with zipfile.ZipFile(path) as archive:
                for name, content in members.items():
                    member = f"btx-0.34.18/{name}"
                    self.assertEqual(archive.read(member), content)
                    info = archive.getinfo(member)
                    self.assertEqual(info.date_time, (1980, 1, 1, 0, 0, 0))
                    self.assertEqual(info.external_attr >> 16, 0o755)
        else:
            with tarfile.open(path, "r:gz") as archive:
                for name, content in members.items():
                    info = archive.getmember(f"btx-0.34.18/{name}")
                    self.assertEqual((info.uid, info.gid, info.mtime, info.mode), (0, 0, 1700000000, 0o755))
                    with archive.extractfile(info) as handle:
                        self.assertEqual(handle.read(), content)
        return path

    def test_failed_writer_leaves_final_archive_unchanged(self):
        for platform in self.platforms:
            for existing in (False, True):
                with self.subTest(platform=platform, existing=existing), tempfile.TemporaryDirectory() as tmpdir:
                    output_dir = pathlib.Path(tmpdir).resolve()
                    filename = self.package.archive_filename("0.34.18", platform, None)
                    path = output_dir / filename
                    original_bytes = None
                    if existing:
                        self.package_to(output_dir, platform, b"original distribution", io.StringIO())
                        original_bytes = path.read_bytes()

                    archive_class, writer = (
                        (zipfile.ZipFile, "writestr") if platform.startswith("windows")
                        else (tarfile.TarFile, "addfile")
                    )
                    original_writer = getattr(archive_class, writer)

                    def fail_after_payload(archive, *args, **kwargs):
                        original_writer(archive, *args, **kwargs)
                        if archive_class is zipfile.ZipFile or args[0].isfile():
                            raise OSError(errno.ENOSPC, "injected local archive write failure")

                    failed_output = io.StringIO()
                    with mock.patch.object(archive_class, writer, fail_after_payload), \
                         self.assertRaisesRegex(OSError, "injected local archive write failure"):
                        self.package_to(output_dir, platform, b"replacement content", failed_output)
                    self.assertEqual(failed_output.getvalue(), "")
                    expected_names = [filename] if existing else []
                    # Avoid hiding either failed-writer case behind archive parsing errors.
                    self.assertEqual(sorted(item.name for item in output_dir.iterdir()), expected_names)
                    if existing:
                        self.assertEqual(path.read_bytes(), original_bytes)
                    self.assertEqual(
                        self.package_to(output_dir, platform, b"replacement content", io.StringIO()),
                        path,
                    )

    def test_healthy_same_path_retry_writes_real_archive_and_report(self):
        for platform in self.platforms:
            with self.subTest(platform=platform), tempfile.TemporaryDirectory() as tmpdir:
                output_dir = pathlib.Path(tmpdir).resolve()
                path = self.package_to(output_dir, platform, b"original distribution", io.StringIO())
                original_bytes = path.read_bytes()
                path.chmod(0o640)
                previous_mode = stat.S_IMODE(path.stat().st_mode)
                replacement = self.package_to(output_dir, platform, b"replacement content", io.StringIO())
                self.assertEqual(path, replacement)
                self.assertNotEqual(path.read_bytes(), original_bytes)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), previous_mode)
                self.assertEqual(list(output_dir.iterdir()), [path])


class CutLocalReleaseTest(unittest.TestCase):
    def setUp(self):
        self.module = load_module()

    def _write_binary_pair(self, root: pathlib.Path, prefix: str) -> tuple[pathlib.Path, pathlib.Path]:
        btxd = root / f"{prefix}-btxd"
        btx_cli = root / f"{prefix}-btx-cli"
        btxd.write_text("daemon\n", encoding="utf-8")
        btx_cli.write_text("cli\n", encoding="utf-8")
        return btxd, btx_cli

    def test_parse_platform_spec_rejects_invalid_shape(self):
        with self.assertRaisesRegex(ValueError, "Invalid --platform-spec"):
            self.module.parse_platform_spec("linux-arm64:/tmp/btxd")

    def test_resolve_platform_specs_rejects_duplicate_platforms(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            btxd, btx_cli = self._write_binary_pair(root, "linux")
            raw = f"linux-arm64;{btxd};{btx_cli}"
            with self.assertRaisesRegex(ValueError, "Duplicate platform ids"):
                self.module.resolve_platform_specs([raw, raw])

    def test_windows_cut_forwards_both_runtime_inputs_to_the_real_packager(self):
        runtime = windows_fixture.RuntimeTest()
        self.addCleanup(runtime.doCleanups)
        runtime.setUp()
        for payload in runtime.source.rglob("*"):
            if payload.suffix in (".dll", ".pyd"):
                payload.write_bytes(make_pe([]))
        for name, dependencies in (
            ("btxd.exe", ["python312.dll", "libomp140.x86_64.dll"]),
            ("btx-cli.exe", []),
            ("btx-util.exe", []),
        ):
            (runtime.release / "bin" / name).write_bytes(make_pe(dependencies))
        openmp = runtime.root / "LLVM runtime"
        openmp.mkdir()
        (openmp / "libomp.dll").write_bytes(make_pe([]))
        (openmp / "LICENSE.txt").write_text("LLVM fixture licence", encoding="utf-8")
        support = runtime.root / "source support"
        for line in (ROOT / "scripts/release/support_files.txt").read_text().splitlines():
            name = line.split("#", 1)[0].strip()
            if name:
                target = support / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("fixture support file\n", encoding="utf-8")

        bundle = runtime.root / "bundle"
        daemon = runtime.release / "bin/btxd.exe"
        cli = runtime.release / "bin/btx-cli.exe"
        command = [
            sys.executable, "-B", str(SCRIPT_PATH), "--repo", "example/fixture",
            "--repo-root", str(ROOT), "--source-root", str(support),
            "--tag", "v0.34.18",
            "--platform-spec", f"windows-x86_64;{daemon};{cli}",
        ]

        def cut(*options, bundle_dir=bundle):
            return subprocess.run(
                [*command, "--bundle-dir", str(bundle_dir), *options], cwd=runtime.root, capture_output=True, text=True, timeout=25,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            )

        missing = cut()
        print("Missing runtime: exit", missing.returncode, flush=True)
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("Windows SwapNet requires --windows-python-runtime", missing.stderr)
        self.assertFalse((bundle / "btx-release-manifest.json").exists())

        result = cut("--windows-python-runtime", runtime.source.name, "--windows-openmp-runtime", openmp.name)
        print("Explicit runtimes: exit", result.returncode, flush=True)
        if result.returncode:
            print(result.stderr.replace(str(runtime.root), "<fixture>"), flush=True)
        self.assertEqual(result.returncode, 0, result.stderr.replace(str(runtime.root), "<fixture>"))
        incomplete_bundle = runtime.root / "incomplete bundle"
        missing_openmp = cut("--windows-python-runtime", runtime.source.name, bundle_dir=incomplete_bundle)
        self.assertNotEqual(missing_openmp.returncode, 0)
        self.assertIn("Linked OpenMP requires --windows-openmp-runtime", missing_openmp.stderr)
        self.assertFalse((incomplete_bundle / "btx-release-manifest.json").exists())
        print("Missing OpenMP: archive gate still fails before a manifest", flush=True)
        manifest = json.loads((bundle / "btx-release-manifest.json").read_text())
        name = manifest["platform_assets"]["windows-x86_64"]["asset_name"]
        with zipfile.ZipFile(bundle / name) as archive:
            self.assertEqual(archive.read("btx-0.34.18/bin/python312.dll"), (runtime.source / "python312.dll").read_bytes())
            self.assertEqual(archive.read("btx-0.34.18/bin/libomp140.x86_64.dll"), (openmp / "libomp.dll").read_bytes())
            self.assertEqual(archive.read("btx-0.34.18/share/licenses/llvm-openmp/LICENSE.txt"), b"LLVM fixture licence")
        print("Windows static gate, manifest and ZIP: Python DLL, OpenMP DLL and licence match", flush=True)

    def test_main_packages_collects_smokes_and_publishes(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            repo_root = root / "btx-node"
            repo_root.mkdir()
            mac_btxd, mac_btx_cli = self._write_binary_pair(root, "mac")
            linux_btxd, linux_btx_cli = self._write_binary_pair(root, "linux")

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
                            "v29.4.0-native-cli1",
                            "--bundle-dir",
                            str(root / "bundle"),
                            "--platform-spec",
                            f"macos-arm64;{mac_btxd};{mac_btx_cli}",
                            "--platform-spec",
                            f"linux-arm64;{linux_btxd};{linux_btx_cli}",
                            "--smoke-platform",
                            "macos-arm64",
                            "--publish",
                        ]
                    )
            finally:
                self.module.run_checked = original_run_checked

            self.assertEqual(exit_code, 0)
            self.assertEqual(len(commands), 7)
            self.assertIn("package_release_archive.py", commands[0][1])
            self.assertIn("--platform-id", commands[0])
            self.assertIn("macos-arm64", commands[0])
            self.assertIn("package_release_archive.py", commands[1][1])
            self.assertIn("linux-arm64", commands[1])
            self.assertIn("verify_release_btxd.py", commands[2][1])
            self.assertIn("--archive", commands[2])
            self.assertIn("collect_release_assets.py", commands[3][1])
            self.assertIn("--required-platform", commands[3])
            self.assertIn("macos-arm64", commands[3])
            self.assertIn("linux-arm64", commands[3])
            self.assertIn("--dry-run", commands[4])
            self.assertIn("btx-agent-setup.py", commands[5][1])
            self.assertIn("macos-arm64", commands[5])
            self.assertIn("--publish", commands[6])

            summary = json.loads(output.getvalue())
            self.assertEqual(summary["platform_ids"], ["macos-arm64", "linux-arm64"])
            self.assertEqual(summary["smoke_platform"], "macos-arm64")
            self.assertTrue(summary["smoke_install_dir"].endswith("bundle-smoke-macos-arm64"))
            self.assertTrue(summary["published"])


    def test_relative_bundle_and_inputs_are_shared_by_release_steps(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir).resolve()
            repo_root = root / "checkout"
            repo_root.mkdir()
            caller = root / "operator"
            caller.mkdir()
            bundle = caller / "staged bundle"
            btxd, btx_cli = self._write_binary_pair(root, "linux")
            output = io.StringIO()
            previous = pathlib.Path.cwd()
            try:
                os.chdir(caller)
                with mock.patch.object(self.module, "run_checked") as run, contextlib.redirect_stdout(output):
                    result = self.module.main([
                        "--repo-root", str(repo_root),
                        "--tag", "v0.0.0",
                        "--bundle-dir", bundle.name,
                        "--platform-spec", f"linux-x86_64;{btxd};{btx_cli}",
                        "--snapshot", "inputs/snapshot.dat",
                        "--snapshot-manifest", "inputs/snapshot.json",
                        "--checksum-signature", "inputs/SHA256SUMS.asc",
                        "--body-file", "inputs/release notes.md",
                        "--token-file", "inputs/token.txt",
                        "--release-source", "inputs/extra.txt",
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
            ):
                command = commands[name]
                values = [command[index + 1] for index, value in enumerate(command) if value == flag]
                with self.subTest(script=name, flag=flag):
                    self.assertIn(str(expected), values)

    def test_platform_aliases_match_collector_and_reject_alias_duplicates(self):
        collector_path = ROOT / "scripts" / "release" / "collect_release_assets.py"
        spec = importlib.util.spec_from_file_location("collect_release_assets", collector_path)
        assert spec is not None and spec.loader is not None
        collector = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = collector
        spec.loader.exec_module(collector)

        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            cpu_d, cpu_c = self._write_binary_pair(root, "cpu")
            cuda_d, cuda_c = self._write_binary_pair(root, "cuda")
            mac_d, mac_c = self._write_binary_pair(root, "mac")

            specs = self.module.resolve_platform_specs([
                f"linux-x86_64-cpu;{cpu_d};{cpu_c}",
                f"linux-x86_64-cuda;{cuda_d};{cuda_c}",
                f"macos-arm64-metal;{mac_d};{mac_c}",
            ])
            platform_ids = [str(item["platform_id"]) for item in specs]
            archives = self.module.packaged_archive_paths(ROOT, root, "0.34.18", platform_ids)
            classified = {}
            for archive in archives:
                info = collector.classify_primary_platform_asset(archive.name)
                self.assertIsNotNone(info, archive.name)
                classified[info["platform_id"]] = info

            args = self.module.parse_args([
                "--tag", "v0.34.18",
                "--bundle-dir", str(root / "bundle"),
                "--smoke-platform", "linux-x86_64-cpu",
            ])
            collect_cmd = self.module.build_collect_command(args, ROOT, root, platform_ids)
            required = [
                collect_cmd[i + 1]
                for i, tok in enumerate(collect_cmd)
                if tok == "--required-platform"
            ]
            collector.validate_required_platforms(classified, required)
            self.assertEqual(platform_ids, ["linux-x86_64", "linux-x86_64-cuda12", "macos-arm64"])

            smoke_cmd = self.module.build_smoke_install_command(args, ROOT)
            assert smoke_cmd is not None
            self.assertEqual(smoke_cmd[smoke_cmd.index("--platform") + 1], "linux-x86_64")

            # Duplicate canonical + alias specs must be rejected instead of colliding on one archive.
            with self.assertRaisesRegex(ValueError, "Duplicate platform ids"):
                self.module.resolve_platform_specs([
                    f"linux-x86_64;{cpu_d};{cpu_c}",
                    f"linux-x86_64-cpu;{cpu_d};{cpu_c}",
                ])

    def test_build_publish_command_draft_excludes_publish_and_public_validation(self):
        repo_root = pathlib.Path("/tmp/btx-node")
        draft_args = self.module.parse_args(
            [
                "--tag",
                "v0.34.18",
                "--bundle-dir",
                "/tmp/bundle",
                "--publish",
                "--draft",
            ]
        )
        live_draft_cmd = self.module.build_publish_command(draft_args, repo_root, dry_run=False)
        self.assertIn("--draft", live_draft_cmd)
        self.assertNotIn("--publish", live_draft_cmd)
        self.assertNotIn("--dry-run", live_draft_cmd)
        self.assertNotIn("--validate-public-release", live_draft_cmd)

        dry_draft_cmd = self.module.build_publish_command(draft_args, repo_root, dry_run=True)
        self.assertIn("--draft", dry_draft_cmd)
        self.assertIn("--dry-run", dry_draft_cmd)
        self.assertNotIn("--publish", dry_draft_cmd)
        self.assertNotIn("--validate-public-release", dry_draft_cmd)

        public_args = self.module.parse_args(
            [
                "--tag",
                "v0.34.18",
                "--bundle-dir",
                "/tmp/bundle",
                "--publish",
            ]
        )
        live_public_cmd = self.module.build_publish_command(public_args, repo_root, dry_run=False)
        self.assertIn("--publish", live_public_cmd)
        self.assertNotIn("--draft", live_public_cmd)

        dry_public_cmd = self.module.build_publish_command(public_args, repo_root, dry_run=True)
        self.assertIn("--dry-run", dry_public_cmd)
        self.assertIn("--validate-public-release", dry_public_cmd)
        self.assertNotIn("--draft", dry_public_cmd)
        self.assertNotIn("--publish", dry_public_cmd)


if __name__ == "__main__":
    unittest.main()
