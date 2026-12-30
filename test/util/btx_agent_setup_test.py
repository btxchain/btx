#!/usr/bin/env python3
"""Unit coverage for contrib/faststart/btx-agent-setup.py."""

from __future__ import annotations

import contextlib
import http.client
import importlib.util
import io
import json
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile


ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT_PATH = ROOT / "contrib" / "faststart" / "btx-agent-setup.py"


def load_module():
    spec = importlib.util.spec_from_file_location("btx_agent_setup", SCRIPT_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class BTXAgentSetupTest(unittest.TestCase):
    def setUp(self):
        self.module = load_module()
        # Foreign archives use shell fixtures here. Exercise the real signer
        # in the dedicated Mac cases, where signing is explicitly requested.
        self.codesign = self.module.adhoc_codesign_macos_binaries

        def sign_required(install_dir, *, required=()):
            if required:
                self.codesign(install_dir, required=required)

        signing = mock.patch.object(self.module, "adhoc_codesign_macos_binaries", side_effect=sign_required)
        signing.start()
        self.addCleanup(signing.stop)

    def test_detect_platform_id_maps_linux_x86_64(self):
        original_platform = self.module.sys.platform
        original_machine = self.module.platform.machine
        try:
            self.module.sys.platform = "linux"
            self.module.platform.machine = lambda: "x86_64"
            self.assertEqual(self.module.detect_platform_id(), "linux-x86_64")
        finally:
            self.module.sys.platform = original_platform
            self.module.platform.machine = original_machine

    def test_github_token_from_env_prefers_btx_github_token(self):
        with mock.patch.dict(
            self.module.os.environ,
            {
                "GH_TOKEN": "gh-token",
                "GITHUB_TOKEN": "github-token",
                "BTX_GITHUB_TOKEN": "btx-token",
            },
            clear=False,
        ):
            self.assertEqual(self.module.github_token_from_env(), "btx-token")

    def test_adhoc_codesign_targets_wrappers_and_real_payloads(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            install_dir = pathlib.Path(tmpdir) / "BTX"
            bin_dir = install_dir / "bin"
            libexec_dir = install_dir / "libexec"
            bin_dir.mkdir(parents=True)
            libexec_dir.mkdir(parents=True)

            wrapper = bin_dir / "btxd"
            real_binary = libexec_dir / "btxd.real"
            wrapper.write_text("#!/bin/sh\nexec ../libexec/btxd.real\n", encoding="utf-8")
            real_binary.write_bytes(b"\x7fELF")
            os.chmod(wrapper, 0o755)
            os.chmod(real_binary, 0o755)

            calls = []

            def fake_run(cmd, **kwargs):
                calls.append(cmd)
                return mock.Mock(returncode=0)

            original_platform = self.module.sys.platform
            try:
                with mock.patch.object(self.module.shutil, "which", return_value="/usr/bin/codesign"), \
                     mock.patch.object(self.module.subprocess, "run", side_effect=fake_run):
                    self.module.sys.platform = "darwin"
                    self.codesign(install_dir)
            finally:
                self.module.sys.platform = original_platform

            signed_paths = [pathlib.Path(cmd[-1]) for cmd in calls]
            self.assertIn(wrapper, signed_paths)
            self.assertIn(real_binary, signed_paths)

    def _build_fake_archive(self, root: pathlib.Path, *, extra_files: dict[str, str] | None = None) -> pathlib.Path:
        package_root = root / "package"
        bin_dir = package_root / "btx-29.2" / "bin"
        bin_dir.mkdir(parents=True)
        for name in ("btxd", "btx-cli"):
            launcher = bin_dir / name
            launcher.write_text("#!/bin/sh\n", encoding="utf-8")
            launcher.chmod(0o755)
        for relpath, text in (extra_files or {}).items():
            path = package_root / "btx-29.2" / relpath
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")

        archive_path = root / "btx-29.2-x86_64-linux-gnu.tar.gz"
        with tarfile.open(archive_path, "w:gz") as archive:
            archive.add(package_root / "btx-29.2", arcname="btx-29.2")
        return archive_path

    def _write_manifest(
        self,
        root: pathlib.Path,
        archive_path: pathlib.Path,
        *,
        include_snapshot_manifest: bool = True,
        include_signature: bool = False,
        platform_id: str = "linux-x86_64",
    ) -> pathlib.Path:
        system, arch = platform_id.split("-", 1)
        manifest = {
            "release_tag": "v29.2",
            "checksum_file": "SHA256SUMS",
            "assets": [
                {
                    "name": archive_path.name,
                    "sha256": self.module.sha256_file(archive_path),
                    "size_bytes": archive_path.stat().st_size,
                    "source": "archive",
                },
            ],
            "platform_assets": {
                platform_id: {
                    "platform_id": platform_id,
                    "os": system,
                    "arch": arch,
                    "asset_name": archive_path.name,
                    "archive_format": "tar.gz",
                    "kind": "primary_binary_archive",
                }
            },
        }
        if include_snapshot_manifest:
            snapshot_manifest = root / "snapshot.manifest.json"
            snapshot_manifest.write_text(
                json.dumps({"chain": "main", "url": "https://example.invalid/snapshot.dat"}),
                encoding="utf-8",
            )
            manifest["snapshot_manifest"] = snapshot_manifest.name
            manifest["assets"].append(
                {
                    "name": snapshot_manifest.name,
                    "sha256": self.module.sha256_file(snapshot_manifest),
                    "size_bytes": snapshot_manifest.stat().st_size,
                    "source": "snapshot_manifest",
                }
            )
        if include_signature:
            signature_path = root / "SHA256SUMS.asc"
            signature_path.write_text("signature\n", encoding="utf-8")
            manifest["signature_file"] = signature_path.name

        manifest_path = root / "btx-release-manifest.json"
        manifest_path.write_text(json.dumps(manifest) + "\n", encoding="utf-8")
        checksum_lines = [
            f"{self.module.sha256_file(manifest_path)}  {manifest_path.name}",
            f"{self.module.sha256_file(archive_path)}  {archive_path.name}",
        ]
        if include_snapshot_manifest:
            snapshot_manifest = root / "snapshot.manifest.json"
            checksum_lines.append(
                f"{self.module.sha256_file(snapshot_manifest)}  {snapshot_manifest.name}"
            )
        (root / "SHA256SUMS").write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")
        return manifest_path

    def _run_macos_replacement(self, failed_signing_path, *, platform_id="macos-arm64", wrapped_cli=True):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            archive_path = root / "btx-fixture-macos-arm64.tar.gz"
            launch = b"#!/bin/sh\nexec \"$(dirname \"$0\")/../libexec/%s.real\" \"$@\"\n"
            program = b"#!/bin/sh\nexec true\n"
            contents = {
                "bin/btxd": launch % b"btxd",
                "bin/btx-cli": launch % b"btx-cli" if wrapped_cli else program,
                "libexec/btxd.real": program,
                "libexec/optional-helper": program,
            }
            if wrapped_cli:
                contents["libexec/btx-cli.real"] = program
            with tarfile.open(archive_path, "w:gz") as archive:
                for name, data in contents.items():
                    member = tarfile.TarInfo(f"btx-fixture/{name}")
                    member.mode = 0o755
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
            manifest = self._write_manifest(root, archive_path, include_snapshot_manifest=False,
                                            platform_id=platform_id)
            install = root / "install"
            old = install / "btxd"
            install.mkdir()
            old.write_text("#!/bin/sh\necho original-release\n", encoding="utf-8")
            old.chmod(0o755)

            attempts = []

            def run_signer(cmd, **kwargs):
                self.assertEqual(cmd[0], "/usr/bin/codesign")
                path = pathlib.Path(cmd[-1])
                attempts.append(path.name)
                if path.name == failed_signing_path:
                    raise subprocess.CalledProcessError(1, cmd, stderr="fixture signing failed")
                return mock.Mock(returncode=0)

            error = None
            output = io.StringIO()
            with mock.patch.object(self.module.sys, "platform", "darwin"), \
                 mock.patch.object(self.module.shutil, "which", return_value="/usr/bin/codesign"), \
                 mock.patch.object(self.module.subprocess, "run", side_effect=run_signer), \
                 mock.patch.object(self.module, "adhoc_codesign_macos_binaries", side_effect=self.codesign), \
                 contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                try:
                    self.assertEqual(self.module.main([
                        "--release-manifest", str(manifest), "--platform", platform_id,
                        "--install-dir", str(install), "--force", "--json",
                    ]), 0)
                except (RuntimeError, ValueError, subprocess.CalledProcessError) as exc:
                    error = exc

            self.assertIn("btxd.real", attempts)
            self.assertIn("btx-cli", attempts)
            required_failure = failed_signing_path in {"btxd.real", "btx-cli.real"} or (
                failed_signing_path == "btx-cli" and not wrapped_cli
            )
            if platform_id.startswith("macos-") and required_failure:
                self.assertTrue(old.is_file(), f"installer removed the original after {failed_signing_path} failed")
                self.assertEqual(subprocess.check_output([str(old)], text=True).strip(), "original-release")
                self.assertIsNotNone(error, "installer reported success after required signing failed")
                self.assertIn(failed_signing_path, str(error))
                self.assertEqual(output.getvalue(), "")
            else:
                self.assertIsNone(error)
                result = json.loads(output.getvalue())
                self.assertFalse(old.exists())
                self.assertEqual(subprocess.run([result["btx_cli"]], check=False).returncode, 0)
                self.assertEqual(subprocess.run([result["btxd"]], check=False).returncode, 0)

    def test_force_install_preserves_previous_when_macos_signing_fails(self):
        for name in ("btxd.real", "btx-cli.real", "btx-cli"):
            with self.subTest(bad=name):
                self._run_macos_replacement(name, wrapped_cli=name != "btx-cli")

    def test_force_install_macos_signing_preserves_healthy_and_optional_cases(self):
        for name in (None, "optional-helper"):
            with self.subTest(optional_error=name):
                self._run_macos_replacement(name)

    def test_force_install_foreign_archive_keeps_best_effort_signing(self):
        self._run_macos_replacement("btx-cli", platform_id="linux-x86_64", wrapped_cli=False)

    def _fake_urlopen(self, payloads, recorded_requests):
        class Response(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                self.close()
                return False

        def fake_urlopen(request):
            if isinstance(request, str):
                url = request
                headers = {}
            else:
                url = request.full_url
                headers = {key.lower(): value for key, value in request.header_items()}
            recorded_requests.append((url, headers))
            if url not in payloads:
                raise AssertionError(f"unexpected urlopen request: {url}")
            return Response(payloads[url])

        return fake_urlopen

    def test_extract_accepts_hard_link_to_earlier_regular_member(self):
        # The packager hard-links libexec/btx-guardd to btx-guardd.real (Linux and macOS). As in
        # the published archives, btx-guardd is stored first and btx-guardd.real is the link entry.
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            libexec = root / "src" / "btx-0.34.17" / "libexec"
            libexec.mkdir(parents=True)
            (libexec / "btx-guardd").write_bytes(b"guard")
            os.link(libexec / "btx-guardd", libexec / "btx-guardd.real")
            archive_path = root / "btx-0.34.17-x86_64-linux-gnu.tar.gz"
            with tarfile.open(archive_path, "w:gz") as archive:
                archive.add(libexec / "btx-guardd", arcname="btx-0.34.17/libexec/btx-guardd")
                archive.add(libexec / "btx-guardd.real", arcname="btx-0.34.17/libexec/btx-guardd.real")
            with tarfile.open(archive_path) as archive:
                self.assertTrue(archive.getmember("btx-0.34.17/libexec/btx-guardd.real").islnk())
            install_dir = root / "install"
            self.module.extract_archive(archive_path, install_dir)
            for name in ("btx-guardd", "btx-guardd.real"):
                self.assertEqual((install_dir / "btx-0.34.17" / "libexec" / name).read_bytes(), b"guard")

    def test_extract_refuses_other_link_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for kind, linkname in ((tarfile.LNKTYPE, "btx/missing"), (tarfile.SYMTYPE, "btx/target")):
                archive_path = root / f"links-{kind!r}.tar.gz"
                with tarfile.open(archive_path, "w:gz") as archive:
                    target = tarfile.TarInfo("btx/target")
                    target.size = 1
                    archive.addfile(target, io.BytesIO(b"x"))
                    link = tarfile.TarInfo("btx/link")
                    link.type = kind
                    link.linkname = linkname
                    archive.addfile(link)
                with self.assertRaisesRegex(ValueError, "unsupported link entry"):
                    self.module.extract_archive(archive_path, root / f"out-{kind!r}")

    def test_install_from_local_release_manifest(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            archive_path = self._build_fake_archive(root)
            manifest_path = self._write_manifest(root, archive_path)
            snapshot_manifest = root / "snapshot.manifest.json"

            install_dir = root / "install"
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                exit_code = self.module.main(
                    [
                        "--release-manifest",
                        str(manifest_path),
                        "--platform",
                        "linux-x86_64",
                        "--install-dir",
                        str(install_dir),
                        "--json",
                    ]
                )

            self.assertEqual(exit_code, 0)
            summary = json.loads(output.getvalue())
            self.assertEqual(summary["archive_asset"], archive_path.name)
            self.assertTrue(pathlib.Path(summary["btxd"]).is_file())
            self.assertTrue(pathlib.Path(summary["btx_cli"]).is_file())
            self.assertEqual(
                pathlib.Path(summary["cache_dir"]),
                install_dir.parent / f"{install_dir.name}-agent-setup-cache",
            )
            self.assertEqual(
                pathlib.Path(summary["snapshot_manifest"]).read_text(encoding="utf-8"),
                snapshot_manifest.read_text(encoding="utf-8"),
            )

    def test_main_preserves_overlapping_data_on_forced_install(self):
        layouts = ["nested", "equal", "case-alias"]
        if os.name != "nt":
            layouts.extend(["alias", "outward-link"])
        for layout in layouts:
            with self.subTest(layout=layout), tempfile.TemporaryDirectory() as tmpdir:
                root = pathlib.Path(tmpdir)
                manifest = self._write_manifest(root, self._build_fake_archive(root))
                install = root / "install"
                datadir = install / "node-data"
                if layout == "equal":
                    datadir = install
                if layout == "outward-link":
                    datadir = root / "node-data"
                install.mkdir(parents=True)
                datadir.mkdir(exist_ok=True)
                marker_file = datadir / "state.txt"
                marker_file.write_text("persistent fixture state", encoding="utf-8")
                old = install / "previous.txt"
                old.write_text("old binaries", encoding="utf-8")
                if layout in ("alias", "outward-link"):
                    link = (install if layout == "outward-link" else root) / "data-link"
                    link.symlink_to(datadir, target_is_directory=True)
                    datadir = link
                if layout == "case-alias":
                    alternate = root / "INSTALL"
                    if not alternate.is_dir():
                        continue
                    datadir = alternate / "node-data"
                cache = root / "cache"
                stderr = io.StringIO()
                with mock.patch.object(self.module, "run_logged_subprocess") as boot, \
                     contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
                    try:
                        self.module.main([
                            "--release-manifest", str(manifest), "--platform", "linux-x86_64",
                            "--install-dir", str(install), "--datadir", str(datadir),
                            "--cache-dir", str(cache), "--force", "--preset", "service",
                            "--no-start-daemon",
                        ])
                    except SystemExit as error:
                        self.assertEqual(error.code, 2)
                    else:
                        self.fail(f"overlap was accepted: old install={old.exists()}, data={marker_file.exists()}, selected path={datadir.exists()}")
                self.assertIn("--datadir must be outside --install-dir", stderr.getvalue())
                self.assertEqual(marker_file.read_text(encoding="utf-8"), "persistent fixture state")
                self.assertEqual(old.read_text(encoding="utf-8"), "old binaries")
                self.assertTrue(datadir.is_dir())
                self.assertFalse(cache.exists())
                boot.assert_not_called()

    def test_main_forced_install_with_separate_data(self):
        for install_inside_data in (False, True):
            with self.subTest(install_inside_data=install_inside_data), tempfile.TemporaryDirectory() as tmpdir:
                root = pathlib.Path(tmpdir)
                archive = self._build_fake_archive(root)
                manifest = self._write_manifest(root, archive)
                datadir = root / "node-data"
                install = (datadir if install_inside_data else root) / "install"
                install.mkdir(parents=True)
                old = install / "previous.txt"
                old.write_text("old binaries", encoding="utf-8")
                datadir.mkdir(exist_ok=True)
                marker_file = datadir / "state.txt"
                marker_file.write_text("persistent fixture state", encoding="utf-8")
                with mock.patch.object(self.module, "run_logged_subprocess") as boot, \
                     contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(self.module.main([
                        "--release-manifest", str(manifest), "--platform", "linux-x86_64",
                        "--install-dir", str(install), "--datadir", str(datadir),
                        "--force", "--preset", "service", "--no-start-daemon",
                    ]), 0)
                self.assertFalse(old.exists())
                self.assertTrue((install / "btx-29.2/bin/btxd").is_file())
                self.assertEqual(marker_file.read_text(encoding="utf-8"), "persistent fixture state")
                boot.assert_called_once()

    def test_cache_dir_help_mentions_sibling_default(self):
        parser = self.module.build_parser()
        cache_action = next(action for action in parser._actions if action.dest == "cache_dir")
        self.assertIn("sibling path next to install_dir", cache_action.help)

    def test_preset_requires_snapshot_manifest(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            archive_path = self._build_fake_archive(root)
            manifest_path = self._write_manifest(root, archive_path, include_snapshot_manifest=False)

            with self.assertRaises(KeyError):
                self.module.main(
                    [
                        "--release-manifest",
                        str(manifest_path),
                        "--platform",
                        "linux-x86_64",
                        "--install-dir",
                        str(root / "install"),
                        "--preset",
                        "service",
                    ]
                )

    def test_preset_invokes_faststart_with_forwarded_options(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            archive_path = self._build_fake_archive(root)
            manifest_path = self._write_manifest(root, archive_path)
            install_dir = root / "install"
            datadir = root / "datadir"
            shared_registry = root / "shared" / "matmul_service_challenges.dat"
            recorded: list[tuple[list[str], dict[str, object]]] = []

            original_run = self.module.subprocess.run
            try:
                def fake_run(cmd, check, **kwargs):
                    recorded.append((list(cmd), {"check": check, **kwargs}))
                    class Result:
                        returncode = 0
                        stdout = "boot progress\n"
                        stderr = "bootstrap warning\n"
                    return Result()

                self.module.subprocess.run = fake_run
                output = io.StringIO()
                errors = io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                    exit_code = self.module.main(
                        [
                            "--release-manifest",
                            str(manifest_path),
                            "--platform",
                            "linux-x86_64",
                            "--install-dir",
                            str(install_dir),
                            "--preset",
                            "service",
                            "--chain",
                            "testnet4",
                            "--datadir",
                            str(datadir),
                            "--matmul-service-challenge-file",
                            str(shared_registry),
                            "--follow",
                            "--keep-snapshot",
                            "--no-start-daemon",
                            "--daemon-arg=-dbcache=2048",
                            "--daemon-arg=-listen=0",
                            "--cli-arg=-rpcwait",
                            "--json",
                        ]
                    )
            finally:
                self.module.subprocess.run = original_run

            self.assertEqual(exit_code, 0)
            self.assertEqual(len(recorded), 1)
            command, run_kwargs = recorded[0]
            self.assertTrue(run_kwargs["check"])
            self.assertTrue(run_kwargs["capture_output"])
            self.assertTrue(run_kwargs["text"])
            self.assertIn("btx-faststart.py", command[1])
            self.assertIn("service", command)
            self.assertIn("--chain=testnet4", command)
            self.assertIn(f"--datadir={datadir}", command)
            self.assertIn(f"--matmul-service-challenge-file={shared_registry}", command)
            self.assertIn("--follow", command)
            self.assertIn("--keep-snapshot", command)
            self.assertIn("--no-start-daemon", command)
            self.assertIn("--daemon-arg=-dbcache=2048", command)
            self.assertIn("--daemon-arg=-listen=0", command)
            self.assertIn("--cli-arg=-rpcwait", command)
            summary = json.loads(output.getvalue())
            self.assertEqual(summary["faststart_command"], command)
            self.assertEqual(summary["preset"], "service")
            self.assertEqual(summary["datadir"], str(datadir))
            self.assertEqual(summary["faststart_conf"], str(datadir / "faststart" / "faststart.conf"))
            self.assertEqual(errors.getvalue(), "boot progress\nbootstrap warning\n")

    def test_preset_finds_faststart_beside_binaries_and_on_path(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            script_only = root / "script-only"
            script_only.mkdir()
            install = root / "install"
            bin_dir = install / "btx-29.2" / "bin"
            bin_dir.mkdir(parents=True)
            btxd = bin_dir / "btxd"
            btxd.write_text("#!/bin/sh\n", encoding="utf-8")
            beside_bin = bin_dir / "btx-faststart.py"
            beside_bin.write_text("# beside bin\n", encoding="utf-8")
            original_dir = self.module.SCRIPT_DIR
            try:
                self.module.SCRIPT_DIR = script_only
                self.assertEqual(self.module.find_faststart_script(install, btxd), beside_bin)

                beside_bin.unlink()
                packaged = install / "btx-29.2" / "contrib" / "faststart" / "btx-faststart.py"
                packaged.parent.mkdir(parents=True)
                packaged.write_text("# packaged\n", encoding="utf-8")
                self.assertEqual(self.module.find_faststart_script(install, btxd), packaged)

                packaged.unlink()
                on_path = root / "path" / "btx-faststart.py"
                on_path.parent.mkdir()
                on_path.write_text("# path\n", encoding="utf-8")
                with mock.patch.object(self.module.shutil, "which", return_value=str(on_path)):
                    self.assertEqual(self.module.find_faststart_script(install, btxd), on_path)

                with mock.patch.object(self.module.shutil, "which", return_value=None):
                    with self.assertRaises(FileNotFoundError):
                        self.module.find_faststart_script(install, btxd)
            finally:
                self.module.SCRIPT_DIR = original_dir

    def test_script_only_preset_uses_installed_faststart_and_snapshot_base(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            archive_path = self._build_fake_archive(
                root,
                extra_files={"bin/btx-faststart.py": "# installed faststart\n"},
            )
            manifest_path = self._write_manifest(root, archive_path)
            install_dir = root / "install"
            datadir = root / "datadir"
            script_only = root / "script-only"
            script_only.mkdir()
            recorded: list[list[str]] = []
            original_dir = self.module.SCRIPT_DIR
            original_run = self.module.subprocess.run
            try:
                self.module.SCRIPT_DIR = script_only

                def fake_run(cmd, check, **kwargs):
                    recorded.append(list(cmd))
                    class Result:
                        returncode = 0
                        stdout = ""
                        stderr = ""
                    return Result()

                self.module.subprocess.run = fake_run
                with contextlib.redirect_stdout(io.StringIO()):
                    exit_code = self.module.main(
                        [
                            "--release-manifest",
                            str(manifest_path),
                            "--allow-unsigned-release",
                            "--platform",
                            "linux-x86_64",
                            "--install-dir",
                            str(install_dir),
                            "--preset",
                            "service",
                            "--chain",
                            "regtest",
                            "--datadir",
                            str(datadir),
                            "--no-start-daemon",
                        ]
                    )
            finally:
                self.module.SCRIPT_DIR = original_dir
                self.module.subprocess.run = original_run

            self.assertEqual(exit_code, 0)
            self.assertEqual(len(recorded), 1)
            command = recorded[0]
            self.assertTrue(command[1].endswith("bin/btx-faststart.py"))
            self.assertTrue(pathlib.Path(command[1]).is_file())
            self.assertNotEqual(pathlib.Path(command[1]).parent, script_only)
            self.assertTrue(any(arg.startswith("--snapshot-asset-base=") for arg in command))

    def test_preset_bootstraps_from_verified_snapshot_manifest(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            archive_path = self._build_fake_archive(root)
            manifest_path = self._write_manifest(root, archive_path)
            checksum_path = root / "SHA256SUMS"
            snapshot_manifest_path = root / "snapshot.manifest.json"
            api_prefix = "https://api.github.com/repos/example/btx"
            manifest_url = (
                "https://github.com/example/btx/releases/download/v29.2/"
                f"{manifest_path.name}"
            )
            release_url = f"{api_prefix}/releases/tags/v29.2"
            asset_urls = {
                manifest_path.name: f"{api_prefix}/releases/assets/11",
                checksum_path.name: f"{api_prefix}/releases/assets/12",
                archive_path.name: f"{api_prefix}/releases/assets/13",
                snapshot_manifest_path.name: f"{api_prefix}/releases/assets/14",
            }
            payloads = {
                release_url: json.dumps(
                    {
                        "assets": [
                            {"name": asset_name, "url": asset_url}
                            for asset_name, asset_url in asset_urls.items()
                        ]
                    }
                ).encode("utf-8"),
                asset_urls[manifest_path.name]: manifest_path.read_bytes(),
                asset_urls[checksum_path.name]: checksum_path.read_bytes(),
                asset_urls[archive_path.name]: archive_path.read_bytes(),
                asset_urls[snapshot_manifest_path.name]: snapshot_manifest_path.read_bytes(),
            }
            recorded_requests: list[tuple[str, dict[str, str]]] = []
            recorded_runs: list[list[str]] = []
            original_urlopen = self.module.urllib.request.urlopen
            original_run = self.module.subprocess.run

            try:
                self.module.urllib.request.urlopen = self._fake_urlopen(payloads, recorded_requests)

                def fake_run(cmd, check, **kwargs):
                    recorded_runs.append(list(cmd))
                    class Result:
                        returncode = 0
                        stdout = ""
                        stderr = ""
                    return Result()

                self.module.subprocess.run = fake_run
                with mock.patch.dict(self.module.os.environ, {"GITHUB_TOKEN": "test-token"}, clear=False):
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output):
                        exit_code = self.module.main(
                            [
                                "--release-manifest",
                                manifest_url,
                                "--platform",
                                "linux-x86_64",
                                "--install-dir",
                                str(root / "install"),
                                "--preset",
                                "service",
                                "--datadir",
                                str(root / "datadir"),
                                "--allow-unsigned-release",
                                "--json",
                            ]
                        )
            finally:
                self.module.urllib.request.urlopen = original_urlopen
                self.module.subprocess.run = original_run

            self.assertEqual(exit_code, 0)
            command = recorded_runs[0]
            manifest_args = [arg for arg in command if arg.startswith("--snapshot-manifest=")]
            self.assertEqual(len(manifest_args), 1)
            manifest_used = manifest_args[0].split("=", 1)[1]
            self.assertFalse(manifest_used.startswith("http://") or manifest_used.startswith("https://"))
            used_path = pathlib.Path(manifest_used)
            self.assertTrue(used_path.is_file())
            self.assertEqual(used_path.name, "snapshot.manifest.json")
            self.assertEqual(used_path.read_bytes(), snapshot_manifest_path.read_bytes())

    def test_bad_snapshot_manifest_preserves_previous_install(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            archive_path = self._build_fake_archive(root)
            manifest_path = self._write_manifest(root, archive_path)
            companion = root / "snapshot.manifest.json"
            expected = companion.read_bytes()
            companion.write_bytes(b'{"chain":"wrong-fixture-chain"}\n')
            install_dir = root / "install"
            install_dir.mkdir()
            old_launcher = install_dir / "btxd"
            old_launcher.write_bytes(b"previous launcher\n")
            args = [
                "--release-manifest", str(manifest_path),
                "--platform", "linux-x86_64",
                "--install-dir", str(install_dir),
                "--datadir", str(root / "regtest-data"),
                "--force", "--preset", "service", "--json",
            ]

            with mock.patch.object(self.module, "run_logged_subprocess") as bootstrap:
                with self.assertRaisesRegex(ValueError, "SHA256 mismatch for snapshot"):
                    self.module.main(args)
                bootstrap.assert_not_called()
                self.assertEqual(old_launcher.read_bytes(), b"previous launcher\n")

                companion.write_bytes(expected)
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(self.module.main(args), 0)
                bootstrap.assert_called_once()
                command = bootstrap.call_args.args[0]
                manifest_arg = next(arg for arg in command if arg.startswith("--snapshot-manifest="))
                self.assertEqual(pathlib.Path(manifest_arg.split("=", 1)[1]).read_bytes(), expected)
                self.assertFalse(old_launcher.exists())
                self.assertTrue((install_dir / "btx-29.2/bin/btxd").is_file())

    def test_miner_json_summary_includes_direct_helper_commands(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            archive_path = self._build_fake_archive(root)
            manifest_path = self._write_manifest(root, archive_path)
            install_dir = root / "install"
            datadir = root / "datadir"

            original_run = self.module.subprocess.run
            try:
                def fake_run(cmd, check, **kwargs):
                    class Result:
                        returncode = 0
                        stdout = ""
                        stderr = ""
                    return Result()

                self.module.subprocess.run = fake_run
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    exit_code = self.module.main(
                        [
                            "--release-manifest",
                            str(manifest_path),
                            "--platform",
                            "linux-x86_64",
                            "--install-dir",
                            str(install_dir),
                            "--preset",
                            "miner",
                            "--chain",
                            "regtest",
                            "--datadir",
                            str(datadir),
                            "--json",
                        ]
                    )
            finally:
                self.module.subprocess.run = original_run

            self.assertEqual(exit_code, 0)
            summary = json.loads(output.getvalue())
            self.assertEqual(summary["preset"], "miner")
            self.assertEqual(summary["faststart_conf"], str(datadir / "faststart" / "faststart.conf"))
            self.assertEqual(summary["mining_results_dir"], str(datadir / "mining-ops"))
            self.assertEqual(
                summary["start_live_mining_command"],
                [
                    str(ROOT / "contrib" / "mining" / "start-live-mining.sh"),
                    f"--datadir={datadir}",
                    f"--conf={datadir / 'faststart' / 'faststart.conf'}",
                    "--chain=regtest",
                    str(f"--cli={pathlib.Path(summary['btx_cli'])}"),
                    str(f"--daemon={pathlib.Path(summary['btxd'])}"),
                    "--wallet=miner",
                    f"--results-dir={datadir / 'mining-ops'}",
                ],
            )
            self.assertEqual(
                summary["stop_live_mining_command"],
                [
                    str(ROOT / "contrib" / "mining" / "stop-live-mining.sh"),
                    f"--results-dir={datadir / 'mining-ops'}",
                ],
            )

    def test_start_mining_runs_supervisor_after_bootstrap(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            archive_path = self._build_fake_archive(root)
            manifest_path = self._write_manifest(root, archive_path)
            install_dir = root / "install"
            datadir = root / "datadir"
            results_dir = root / "operator" / "mining"
            recorded: list[tuple[list[str], dict[str, object]]] = []

            original_run = self.module.subprocess.run
            try:
                def fake_run(cmd, check, **kwargs):
                    recorded.append((list(cmd), {"check": check, **kwargs}))
                    class Result:
                        returncode = 0
                        stdout = (
                            '{"blocks": 319, "headers": 319, "initialblockdownload": false}'
                            if cmd[-1] == "getblockchaininfo"
                            else "command output\n"
                        )
                        stderr = ""
                    return Result()

                self.module.subprocess.run = fake_run
                output = io.StringIO()
                errors = io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                    exit_code = self.module.main(
                        [
                            "--release-manifest",
                            str(manifest_path),
                            "--platform",
                            "linux-x86_64",
                            "--install-dir",
                            str(install_dir),
                            "--preset",
                            "miner",
                            "--chain",
                            "regtest",
                            "--datadir",
                            str(datadir),
                            "--start-mining",
                            "--mining-wallet",
                            "worker",
                            "--mining-results-dir",
                            str(results_dir),
                            "--mining-arg=--rpcport=19000",
                            "--mining-arg=--no-default-bootstrap-peers",
                            "--json",
                        ]
                    )
            finally:
                self.module.subprocess.run = original_run

            self.assertEqual(exit_code, 0)
            self.assertEqual(len(recorded), 3)
            faststart_command, faststart_kwargs = recorded[0]
            mining_sync_command, mining_sync_kwargs = recorded[1]
            mining_command, mining_kwargs = recorded[2]
            self.assertIn("btx-faststart.py", faststart_command[1])
            self.assertTrue(faststart_kwargs["capture_output"])
            self.assertEqual(
                mining_sync_command,
                [
                    str(pathlib.Path(install_dir / "btx-29.2" / "bin" / "btx-cli")),
                    f"-datadir={datadir}",
                    f"-conf={datadir / 'faststart' / 'faststart.conf'}",
                    "-chain=regtest",
                    "-rpcclienttimeout=30",
                    "-rpcport=19000",
                    "getblockchaininfo",
                ],
            )
            self.assertTrue(mining_sync_kwargs["capture_output"])
            self.assertEqual(
                mining_command,
                [
                    str(ROOT / "contrib" / "mining" / "start-live-mining.sh"),
                    f"--datadir={datadir}",
                    f"--conf={datadir / 'faststart' / 'faststart.conf'}",
                    "--chain=regtest",
                    f"--cli={pathlib.Path(install_dir / 'btx-29.2' / 'bin' / 'btx-cli')}",
                    f"--daemon={pathlib.Path(install_dir / 'btx-29.2' / 'bin' / 'btxd')}",
                    "--wallet=worker",
                    f"--results-dir={results_dir}",
                    "--rpcport=19000",
                    "--no-default-bootstrap-peers",
                ],
            )
            self.assertTrue(mining_kwargs["capture_output"])
            summary = json.loads(output.getvalue())
            self.assertTrue(summary["mining_started"])
            self.assertTrue(summary["mining_sync_ready"])
            self.assertEqual(summary["start_live_mining_command"], mining_command)
            self.assertEqual(summary["mining_results_dir"], str(results_dir))
            self.assertEqual(errors.getvalue(), "command output\ncommand output\n")

    def test_standalone_miner_uses_installed_supervisor_pair(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            archive_path = self._build_fake_archive(
                root,
                extra_files={
                    "contrib/faststart/btx-faststart.py": "# installed faststart\n",
                    "contrib/mining/start-live-mining.sh": "#!/bin/sh\n",
                    "contrib/mining/stop-live-mining.sh": "#!/bin/sh\n",
                },
            )
            manifest_path = self._write_manifest(root, archive_path)
            standalone = root / "standalone"
            standalone.mkdir()
            install_dir = root / "install"
            installed = install_dir / "btx-29.2"
            calls = []
            output = io.StringIO()

            def launch(command, *, json_mode):
                script = pathlib.Path(command[1] if command[0] == sys.executable else command[0])
                self.assertTrue(script.is_file(), f"missing handoff script: {script.name}")
                calls.append(script)

            def wait_for_sync(command):
                self.assertEqual(pathlib.Path(command[0]), installed / "bin/btx-cli")
                calls.append("sync")

            with mock.patch.object(self.module, "SCRIPT_DIR", standalone), \
                    mock.patch.object(self.module, "run_logged_subprocess", side_effect=launch), \
                    mock.patch.object(self.module, "wait_for_mining_sync", side_effect=wait_for_sync), \
                    contextlib.redirect_stdout(output):
                self.assertEqual(self.module.main([
                    "--release-manifest", str(manifest_path),
                    "--platform", "linux-x86_64",
                    "--install-dir", str(install_dir),
                    "--datadir", str(root / "node"),
                    "--chain", "regtest",
                    "--preset", "miner",
                    "--start-mining",
                    "--json",
                ]), 0)
            mining_dir = installed / "contrib/mining"
            self.assertEqual(calls, [installed / "contrib/faststart/btx-faststart.py",
                                     "sync", mining_dir / "start-live-mining.sh"])
            summary = json.loads(output.getvalue())
            self.assertEqual(pathlib.Path(summary["stop_live_mining_command"][0]),
                             mining_dir / "stop-live-mining.sh")

    def test_standalone_incomplete_mining_pair_preserves_bootstrap_only(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            archive_path = self._build_fake_archive(
                root,
                extra_files={
                    "contrib/faststart/btx-faststart.py": "# installed faststart\n",
                    "contrib/mining/start-live-mining.sh": "#!/bin/sh\n",
                },
            )
            manifest_path = self._write_manifest(root, archive_path)
            args = [
                "--release-manifest", str(manifest_path),
                "--platform", "linux-x86_64",
                "--datadir", str(root / "node"),
                "--chain", "regtest",
                "--preset", "miner",
                "--json",
            ]
            output = io.StringIO()
            with mock.patch.object(self.module, "SCRIPT_DIR", root / "standalone"), \
                    mock.patch.object(self.module, "run_logged_subprocess") as launch, \
                    mock.patch.object(self.module, "wait_for_mining_sync") as sync, \
                    contextlib.redirect_stdout(output):
                with self.assertRaisesRegex(FileNotFoundError, "Could not find a matching"):
                    self.module.main([*args, "--install-dir", str(root / "requested"), "--start-mining"])
                launch.assert_not_called()
                sync.assert_not_called()
                self.assertEqual(self.module.main([*args, "--install-dir", str(root / "bootstrap")]), 0)
                launch.assert_called_once()
                sync.assert_not_called()
            summary = json.loads(output.getvalue())
            self.assertNotIn("start_live_mining_command", summary)
            self.assertNotIn("stop_live_mining_command", summary)

    def test_start_mining_rejects_incompatible_modes(self):
        cases = (
            ["--start-mining"],
            ["--preset=service", "--start-mining"],
            ["--preset=miner", "--start-mining", "--no-start-daemon"],
            ["--preset=miner", "--start-mining", "--follow"],
            ["--preset=service", "--mining-arg=--rpcport=19000"],
            ["--preset=service", "--mining-wallet=worker"],
            ["--preset=miner", "--mining-wallet="],
            ["--preset=miner", "--mining-results-dir="],
            ["--preset=miner", "--mining-arg=--results-dir=/tmp/mining"],
            ["--preset=miner", "--mining-arg=--wallet=worker"],
            ["--preset=miner", "--mining-arg=--help"],
            ["--preset=miner", "--mining-arg=-h"],
            ["--preset=miner", "--mining-arg=--foreground"],
            ["--preset=miner", "--mining-arg=--rpcpassword=secret"],
            ["--preset=miner", "--mining-arg=--address=external"],
            ["--preset=miner", "--mining-arg=--rpcport"],
            ["--preset=miner", "--mining-arg=--no-default-bootstrap-peers=1"],
            ["--preset=miner", "--mining-arg=--unknown=value"],
        )
        for argv in cases:
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as raised:
                    self.module.main(list(argv))
                self.assertEqual(raised.exception.code, 2)

    def test_start_mining_resolves_detached_process_paths(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            archive_path = self._build_fake_archive(root)
            manifest_path = self._write_manifest(root, archive_path)
            recorded: list[list[str]] = []

            def fake_run(cmd, check, **kwargs):
                recorded.append(list(cmd))
                return mock.Mock(
                    returncode=0,
                    stdout=(
                        '{"blocks": 319, "headers": 319, "initialblockdownload": false}'
                        if cmd[-1] == "getblockchaininfo"
                        else ""
                    ),
                    stderr="",
                )

            original_cwd = pathlib.Path.cwd()
            try:
                os.chdir(root)
                absolute_root = pathlib.Path.cwd()
                with mock.patch.object(
                    self.module.subprocess,
                    "run",
                    side_effect=fake_run,
                ), contextlib.redirect_stdout(io.StringIO()):
                    exit_code = self.module.main(
                        [
                            "--release-manifest",
                            str(manifest_path),
                            "--platform=linux-x86_64",
                            "--install-dir=install",
                            "--preset=miner",
                            "--datadir=data",
                            "--start-mining",
                            "--mining-results-dir=results",
                            "--mining-arg=--node-pidfile=node.pid",
                            "--json",
                        ]
                    )
            finally:
                os.chdir(original_cwd)

            self.assertEqual(exit_code, 0)
            self.assertEqual(len(recorded), 3)
            mining_command = recorded[2]
            self.assertIn(f"--datadir={absolute_root / 'data'}", mining_command)
            self.assertIn(f"--conf={absolute_root / 'data' / 'faststart' / 'faststart.conf'}", mining_command)
            self.assertIn(f"--cli={absolute_root / 'install' / 'btx-29.2' / 'bin' / 'btx-cli'}", mining_command)
            self.assertIn(f"--daemon={absolute_root / 'install' / 'btx-29.2' / 'bin' / 'btxd'}", mining_command)
            self.assertIn(f"--results-dir={absolute_root / 'results'}", mining_command)
            self.assertIn(f"--node-pidfile={absolute_root / 'node.pid'}", mining_command)

    def test_wait_for_mining_sync_fails_closed_on_moving_tip(self):
        unsynced = mock.Mock(
            returncode=0,
            stdout='{"blocks": 302, "headers": 319, "initialblockdownload": false}',
            stderr="",
        )
        with mock.patch.object(self.module.subprocess, "run", return_value=unsynced):
            with self.assertRaisesRegex(
                TimeoutError,
                r"blocks=302 headers=319 initialblockdownload=False",
            ):
                self.module.wait_for_mining_sync(["btx-cli"], timeout_secs=0)

    def test_remote_release_requires_signature_unless_overridden(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            archive_path = self._build_fake_archive(root)
            manifest_path = self._write_manifest(root, archive_path)
            manifest_uri = manifest_path.as_uri()

            with self.assertRaisesRegex(KeyError, "signature_file"):
                self.module.main(
                    [
                        "--release-manifest",
                        manifest_uri,
                        "--platform",
                        "linux-x86_64",
                        "--install-dir",
                        str(root / "install"),
                    ]
                )

            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                exit_code = self.module.main(
                    [
                        "--release-manifest",
                        manifest_uri,
                        "--platform",
                        "linux-x86_64",
                        "--install-dir",
                        str(root / "install-unsigned"),
                        "--allow-unsigned-release",
                        "--json",
                    ]
                )

            self.assertEqual(exit_code, 0)
            summary = json.loads(output.getvalue())
            self.assertEqual(summary["archive_asset"], archive_path.name)

    def test_remote_release_verifies_signature_when_present(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            archive_path = self._build_fake_archive(root)
            manifest_path = self._write_manifest(root, archive_path, include_signature=True)
            manifest_uri = manifest_path.as_uri()
            verified: list[tuple[str, str, str]] = []

            original_verify = self.module.verify_checksum_signature
            try:
                def fake_verify(checksum_path, signature_path, gpg_bin):
                    verified.append((checksum_path.name, signature_path.name, gpg_bin))

                self.module.verify_checksum_signature = fake_verify
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    exit_code = self.module.main(
                        [
                            "--release-manifest",
                            manifest_uri,
                            "--platform",
                            "linux-x86_64",
                            "--install-dir",
                            str(root / "install"),
                            "--json",
                        ]
                    )
            finally:
                self.module.verify_checksum_signature = original_verify

            self.assertEqual(exit_code, 0)
            self.assertEqual(verified, [("SHA256SUMS", "SHA256SUMS.asc", "gpg")])

    def test_manifest_file_name_accepts_only_one_component(self):
        for name in ("SHA256SUMS", "SHA256SUMS.asc", "v0.34.17", "btx-0.34.17-x86_64-linux-gnu.tar.gz"):
            self.assertEqual(self.module.manifest_file_name(name, "checksum_file"), name)
        # "D:" and "C:x" name a drive on Windows; "%", "?" and "#" would change the asset URL.
        for name in ("", ".", "..", " SHA256SUMS", "a/b", "a\\b", "/abs", "x\x00", "D:", "C:x",
                     "%2e%2e%2fx", "x?y", "x#y", None, 7):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "checksum_file must be a bare"):
                self.module.manifest_file_name(name, "checksum_file")

    def test_manifest_file_names_cannot_leave_the_cache(self):
        # checksum_file, signature_file and release_tag are read from the manifest before
        # SHA256SUMS and its signature are checked, so whoever serves the manifest picks them.
        # Each must be a bare name; nothing may be written outside the cache or ~/.local/btx.
        def set_platform_asset(manifest, value):
            manifest["platform_assets"]["linux-x86_64"]["asset_name"] = value

        cases = (
            ("checksum_file", "../../outside/SHA256SUMS"),
            ("checksum_file", "ABSOLUTE"),
            ("checksum_file", ".."),
            ("checksum_file", ["SHA256SUMS"]),
            ("signature_file", "../../outside/SHA256SUMS.asc"),
            ("release_tag", "../../../outside"),
            ("asset_name", "../../outside/btx.tar.gz"),
            ("snapshot_manifest", "../../outside/snapshot.manifest.json"),
        )
        for field, value in cases:
            with self.subTest(field=field, value=value), tempfile.TemporaryDirectory() as tmpdir:
                root = pathlib.Path(tmpdir)
                release = root / "srv" / "a" / "release"
                release.mkdir(parents=True)
                archive_path = self._build_fake_archive(release)
                manifest_path = self._write_manifest(release, archive_path, include_signature=True)
                # The traversal names resolve to root/srv/outside on the server side, so on the
                # unfixed code the downloads succeed and land in root/home/outside.
                served = root / "srv" / "outside"
                served.mkdir()
                for name in ("SHA256SUMS", "SHA256SUMS.asc"):
                    (served / name).write_bytes((release / name).read_bytes())
                (served / "btx.tar.gz").write_bytes(archive_path.read_bytes())
                (served / "snapshot.manifest.json").write_bytes((release / "snapshot.manifest.json").read_bytes())
                if value == "ABSOLUTE":
                    value = str(root / "home" / "outside" / "SHA256SUMS")

                served_for_value = release / "snapshot.manifest.json" if field == "snapshot_manifest" else archive_path
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                if field == "asset_name":
                    set_platform_asset(manifest, value)
                    manifest["assets"].append({"name": value, "sha256": self.module.sha256_file(archive_path)})
                else:
                    manifest[field] = value
                manifest_path.write_text(json.dumps(manifest) + "\n", encoding="utf-8")
                sums = [
                    f"{self.module.sha256_file(manifest_path)}  {manifest_path.name}",
                    f"{self.module.sha256_file(archive_path)}  {archive_path.name}",
                    f"{self.module.sha256_file(release / 'snapshot.manifest.json')}  snapshot.manifest.json",
                    f"{self.module.sha256_file(served_for_value)}  {value}",
                ]
                for target in (release / "SHA256SUMS", served / "SHA256SUMS"):
                    target.write_text("\n".join(sums) + "\n", encoding="utf-8")

                home = root / "home"
                cache_dir = home / "cache" / "c"
                argv = [
                    "--release-manifest",
                    manifest_path.as_uri(),
                    "--platform",
                    "linux-x86_64",
                    "--cache-dir",
                    str(cache_dir),
                    "--json",
                ]
                if field != "release_tag":
                    argv += ["--install-dir", str(home / "install")]
                with mock.patch.object(self.module, "verify_checksum_signature"), \
                        mock.patch.object(self.module.Path, "home", return_value=home), \
                        contextlib.redirect_stdout(io.StringIO()):
                    with self.assertRaisesRegex(ValueError, f"{field} must be a bare file name"):
                        self.module.main(argv)

                self.assertFalse((home / "outside").exists())
                self.assertFalse((root / "outside").exists())
                self.assertFalse((home / "install").exists())

    def test_repo_release_uses_github_api_asset_downloads_with_token(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            archive_path = self._build_fake_archive(root)
            manifest_path = self._write_manifest(root, archive_path)
            checksum_path = root / "SHA256SUMS"
            snapshot_manifest_path = root / "snapshot.manifest.json"
            api_prefix = "https://api.github.com/repos/example/btx"
            release_url = f"{api_prefix}/releases/tags/v29.2"
            asset_urls = {
                manifest_path.name: f"{api_prefix}/releases/assets/1",
                checksum_path.name: f"{api_prefix}/releases/assets/2",
                archive_path.name: f"{api_prefix}/releases/assets/3",
                snapshot_manifest_path.name: f"{api_prefix}/releases/assets/4",
            }
            payloads = {
                release_url: json.dumps(
                    {
                        "assets": [
                            {"name": asset_name, "url": asset_url}
                            for asset_name, asset_url in asset_urls.items()
                        ]
                    }
                ).encode("utf-8"),
                asset_urls[manifest_path.name]: manifest_path.read_bytes(),
                asset_urls[checksum_path.name]: checksum_path.read_bytes(),
                asset_urls[archive_path.name]: archive_path.read_bytes(),
                asset_urls[snapshot_manifest_path.name]: snapshot_manifest_path.read_bytes(),
            }
            recorded_requests: list[tuple[str, dict[str, str]]] = []
            original_urlopen = self.module.urllib.request.urlopen

            try:
                self.module.urllib.request.urlopen = self._fake_urlopen(payloads, recorded_requests)
                with mock.patch.dict(self.module.os.environ, {"GH_TOKEN": "test-token"}, clear=False):
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output):
                        exit_code = self.module.main(
                            [
                                "--repo",
                                "example/btx",
                                "--release-tag",
                                "v29.2",
                                "--platform",
                                "linux-x86_64",
                                "--install-dir",
                                str(root / "install"),
                                "--allow-unsigned-release",
                                "--json",
                            ]
                        )
            finally:
                self.module.urllib.request.urlopen = original_urlopen

            self.assertEqual(exit_code, 0)
            summary = json.loads(output.getvalue())
            self.assertEqual(summary["archive_asset"], archive_path.name)
            self.assertTrue(pathlib.Path(summary["btxd"]).is_file())
            self.assertTrue(pathlib.Path(summary["snapshot_manifest"]).is_file())
            self.assertEqual(recorded_requests[0][0], release_url)
            self.assertEqual(
                recorded_requests[0][1].get("authorization"),
                "Bearer test-token",
            )
            self.assertEqual(
                recorded_requests[0][1].get("accept"),
                self.module.GITHUB_JSON_ACCEPT,
            )
            asset_requests = [entry for entry in recorded_requests[1:] if "/releases/assets/" in entry[0]]
            self.assertTrue(asset_requests)
            self.assertTrue(all(url.startswith(api_prefix) for url, _ in recorded_requests))
            for _, headers in asset_requests:
                self.assertEqual(headers.get("authorization"), "Bearer test-token")
                self.assertEqual(headers.get("accept"), self.module.GITHUB_BINARY_ACCEPT)
                self.assertEqual(headers.get("user-agent"), "btx-agent-setup.py")
                self.assertEqual(headers.get("x-github-api-version"), "2022-11-28")

    def test_manifest_download_url_infers_github_release_reference_for_private_assets(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            archive_path = self._build_fake_archive(root)
            manifest_path = self._write_manifest(root, archive_path)
            checksum_path = root / "SHA256SUMS"
            snapshot_manifest_path = root / "snapshot.manifest.json"
            api_prefix = "https://api.github.com/repos/example/btx"
            manifest_url = (
                "https://github.com/example/btx/releases/download/v29.2/"
                f"{manifest_path.name}"
            )
            release_url = f"{api_prefix}/releases/tags/v29.2"
            asset_urls = {
                manifest_path.name: f"{api_prefix}/releases/assets/11",
                checksum_path.name: f"{api_prefix}/releases/assets/12",
                archive_path.name: f"{api_prefix}/releases/assets/13",
                snapshot_manifest_path.name: f"{api_prefix}/releases/assets/14",
            }
            payloads = {
                release_url: json.dumps(
                    {
                        "assets": [
                            {"name": asset_name, "url": asset_url}
                            for asset_name, asset_url in asset_urls.items()
                        ]
                    }
                ).encode("utf-8"),
                asset_urls[manifest_path.name]: manifest_path.read_bytes(),
                asset_urls[checksum_path.name]: checksum_path.read_bytes(),
                asset_urls[archive_path.name]: archive_path.read_bytes(),
                asset_urls[snapshot_manifest_path.name]: snapshot_manifest_path.read_bytes(),
            }
            recorded_requests: list[tuple[str, dict[str, str]]] = []
            original_urlopen = self.module.urllib.request.urlopen

            try:
                self.module.urllib.request.urlopen = self._fake_urlopen(payloads, recorded_requests)
                with mock.patch.dict(self.module.os.environ, {"GITHUB_TOKEN": "test-token"}, clear=False):
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output):
                        exit_code = self.module.main(
                            [
                                "--release-manifest",
                                manifest_url,
                                "--platform",
                                "linux-x86_64",
                                "--install-dir",
                                str(root / "install"),
                                "--allow-unsigned-release",
                                "--json",
                            ]
                        )
            finally:
                self.module.urllib.request.urlopen = original_urlopen

            self.assertEqual(exit_code, 0)
            self.assertEqual(recorded_requests[0][0], release_url)
            self.assertTrue(all(url.startswith(api_prefix) for url, _ in recorded_requests))

    def test_github_token_is_not_sent_to_a_mirror(self):
        # --repo/--release-tag make the script list the GitHub release with the
        # token. A name the listing does not have falls back to the
        # --release-manifest host. That host gets the files, not the token.
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            archive_path = self._build_fake_archive(root)
            manifest_path = self._write_manifest(root, archive_path)
            checksum_path = root / "SHA256SUMS"
            snapshot_manifest_path = root / "snapshot.manifest.json"
            release_url = "https://api.github.com/repos/example/btx/releases/tags/v29.2"
            mirror = "https://mirror.example.net/btx/v29.2"
            payloads = {
                release_url: json.dumps({"assets": []}).encode("utf-8"),
                f"{mirror}/{manifest_path.name}": manifest_path.read_bytes(),
                f"{mirror}/{checksum_path.name}": checksum_path.read_bytes(),
                f"{mirror}/{archive_path.name}": archive_path.read_bytes(),
                f"{mirror}/{snapshot_manifest_path.name}": snapshot_manifest_path.read_bytes(),
            }
            recorded_requests: list[tuple[str, dict[str, str]]] = []
            original_urlopen = self.module.urllib.request.urlopen

            try:
                self.module.urllib.request.urlopen = self._fake_urlopen(payloads, recorded_requests)
                with mock.patch.dict(self.module.os.environ, {"GH_TOKEN": "test-token"}, clear=False):
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output):
                        exit_code = self.module.main(
                            [
                                "--repo",
                                "example/btx",
                                "--release-tag",
                                "v29.2",
                                "--release-manifest",
                                f"{mirror}/{manifest_path.name}",
                                "--platform",
                                "linux-x86_64",
                                "--install-dir",
                                str(root / "install"),
                                "--allow-unsigned-release",
                                "--json",
                            ]
                        )
            finally:
                self.module.urllib.request.urlopen = original_urlopen

            self.assertEqual(exit_code, 0)
            self.assertEqual(recorded_requests[0][0], release_url)
            self.assertEqual(recorded_requests[0][1].get("authorization"), "Bearer test-token")
            mirror_requests = [entry for entry in recorded_requests if entry[0].startswith(mirror + "/")]
            self.assertEqual(len(mirror_requests), 5)  # manifest read, then manifest, SHA256SUMS, archive, snapshot
            for url, headers in mirror_requests:
                self.assertNotIn("authorization", headers, url)

    def test_headers_for_source_keeps_the_token_on_github_hosts(self):
        headers = self.module.github_download_headers("secret-token")
        for url in (
            "https://api.github.com/repos/example/btx/releases/assets/1",
            "https://github.com/example/btx/releases/download/v1/SHA256SUMS",
            "https://github.com:443/example/btx/releases/download/v1/SHA256SUMS",
        ):
            self.assertEqual(self.module.headers_for_source(url, headers), headers, url)
        for url in (
            "http://api.github.com/repos/example/btx/releases/assets/1",
            "https://mirror.example.net/btx/SHA256SUMS",
            "https://github.com.example.net/btx/SHA256SUMS",
            "https://github.com@example.net/btx/SHA256SUMS",
            "https://github.com:8443/example/btx/SHA256SUMS",
            "https://github.com:bad/example/btx/SHA256SUMS",
            "file:///tmp/SHA256SUMS",
            "/tmp/SHA256SUMS",
        ):
            self.assertIsNone(self.module.headers_for_source(url, headers), url)
        self.assertIsNone(self.module.headers_for_source("https://github.com/x", None))

    def test_redirect_to_another_host_drops_authorization(self):
        handler = self.module._StripAuthOnHostChange()
        request = self.module.urllib.request.Request(
            "https://api.github.com/repos/example/btx/releases/assets/2",
            headers={"Authorization": "Bearer test-token"},
        )
        redirected = handler.redirect_request(
            request,
            None,
            302,
            "Found",
            {},
            "https://objects.githubusercontent.com/example/snapshot.dat",
        )
        self.assertIsNotNone(redirected)
        self.assertIsNone(redirected.get_header("Authorization"))

        same_host = handler.redirect_request(
            request,
            None,
            302,
            "Found",
            {},
            "https://api.github.com/repos/example/btx/releases/assets/3",
        )
        self.assertEqual(same_host.get_header("Authorization"), "Bearer test-token")

        downgraded_scheme = handler.redirect_request(
            request,
            None,
            302,
            "Found",
            {},
            "http://api.github.com/repos/example/btx/releases/assets/3",
        )
        self.assertIsNotNone(downgraded_scheme)
        self.assertIsNone(downgraded_scheme.get_header("Authorization"))

        changed_port = handler.redirect_request(
            request,
            None,
            302,
            "Found",
            {},
            "https://api.github.com:8443/repos/example/btx/releases/assets/3",
        )
        self.assertIsNotNone(changed_port)
        self.assertIsNone(changed_port.get_header("Authorization"))

    def test_github_download_headers_include_binary_asset_headers(self):
        headers = self.module.github_download_headers("secret-token")
        self.assertEqual(headers["Authorization"], "Bearer secret-token")
        self.assertEqual(headers["User-Agent"], "btx-agent-setup.py")
        self.assertEqual(headers["Accept"], self.module.GITHUB_BINARY_ACCEPT)
        self.assertEqual(headers["X-GitHub-Api-Version"], "2022-11-28")

    def test_download_and_verify_asset_rejects_checksum_mismatch(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            source = root / "source.txt"
            source.write_text("hello\n", encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "SHA256 mismatch"):
                self.module.download_and_verify_asset(
                    str(source),
                    root / "copied.txt",
                    "00" * 32,
                )

    def test_download_and_verify_asset_requires_checksum(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            source = root / "source.txt"
            source.write_text("hello\n", encoding="utf-8")
            destination = root / "copied.txt"

            for missing in (None, ""):
                with self.subTest(missing=missing):
                    with self.assertRaisesRegex(ValueError, "SHA256 is required"):
                        self.module.download_and_verify_asset(
                            str(source),
                            destination,
                            missing,
                        )
                    self.assertFalse(destination.exists())

    def test_main_refuses_manifest_missing_from_sha256sums(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            archive_path = self._build_fake_archive(root)
            manifest_path = self._write_manifest(root, archive_path)
            checksum_path = root / "SHA256SUMS"
            remaining = [
                line
                for line in checksum_path.read_text(encoding="utf-8").splitlines()
                if not line.endswith(f"  {manifest_path.name}")
            ]
            checksum_path.write_text("\n".join(remaining) + "\n", encoding="utf-8")

            with self.assertRaisesRegex(KeyError, f"{manifest_path.name} is missing from SHA256SUMS"):
                self.module.main(
                    [
                        "--release-manifest",
                        str(manifest_path),
                        "--platform",
                        "linux-x86_64",
                        "--install-dir",
                        str(root / "install"),
                    ]
                )
            self.assertFalse((root / "install").exists())

    def test_failed_asset_refresh_preserves_verified_cache(self):
        module = self.module
        for failure in ("interrupted read", "digest mismatch"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmpdir:
                root = pathlib.Path(tmpdir)
                source = root / "verified-release.tar.gz"
                source.write_bytes(b"original verified archive")
                original = source.read_bytes()
                expected = module.sha256_file(source)
                destination = root / "cache" / "verified-release.tar.gz"
                module.download_and_verify_asset(str(source), destination, expected)

                if failure == "interrupted read":
                    response = mock.MagicMock()
                    response.__enter__.return_value = response
                    response.read.side_effect = [b"partial", OSError("connection interrupted")]
                    with mock.patch.object(module, "open_url", return_value=response):
                        with self.assertRaisesRegex(OSError, "connection interrupted"):
                            module.download_and_verify_asset("https://example.invalid/archive", destination, expected)
                else:
                    source.write_bytes(b"unexpected archive")
                    with self.assertRaisesRegex(ValueError, "SHA256 mismatch"):
                        module.download_and_verify_asset(str(source), destination, expected)

                self.assertEqual(destination.read_bytes(), original)
                self.assertEqual(list(destination.parent.iterdir()), [destination])

                source.write_bytes(b"replacement verified archive")
                self.assertEqual(module.download_and_verify_asset(str(source), destination, module.sha256_file(source)),
                                 destination)
                self.assertEqual(destination.read_bytes(), source.read_bytes())
                self.assertEqual(list(destination.parent.iterdir()), [destination])

    def test_github_asset_download_falls_back_to_curl_on_remote_disconnect(self):
        token = "ghp_argv_must_not_show_this"
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            destination = root / "archive.tar.gz"
            recorded: list[list[str]] = []
            stdin: list[str] = []
            original_urlopen = self.module.urllib.request.urlopen
            original_which = self.module.shutil.which
            original_run = self.module.subprocess.run

            try:
                def fake_urlopen(request):
                    raise http.client.RemoteDisconnected("closed")

                def fake_which(name):
                    if name == "curl":
                        return "/usr/bin/curl"
                    return original_which(name)

                def fake_run(cmd, check, **kwargs):
                    recorded.append(list(cmd))
                    stdin.append(kwargs.get("input"))
                    temp_path = pathlib.Path(cmd[cmd.index("--output") + 1])
                    temp_path.write_bytes(b"archive-bytes")
                    class Result:
                        returncode = 0
                    return Result()

                self.module.urllib.request.urlopen = fake_urlopen
                self.module.shutil.which = fake_which
                self.module.subprocess.run = fake_run
                output = self.module.download_to_path(
                    "https://api.github.com/repos/example/btx/releases/assets/123",
                    destination,
                    headers={"Authorization": f"Bearer {token}", "Accept": "application/octet-stream"},
                )
            finally:
                self.module.urllib.request.urlopen = original_urlopen
                self.module.shutil.which = original_which
                self.module.subprocess.run = original_run

            self.assertEqual(output, destination)
            self.assertEqual(destination.read_bytes(), b"archive-bytes")
            self.assertEqual(recorded[0][0], "/usr/bin/curl")
            self.assertIn("--location", recorded[0])
            # The token reaches curl on stdin, never on its command line.
            self.assertFalse(any(token in arg for arg in recorded[0]), "token found in curl argv")
            self.assertEqual(recorded[0][recorded[0].index("--config") + 1], "-")
            self.assertIn(f'header = "Authorization: Bearer {token}"\n', stdin[0])
            self.assertIn('header = "Accept: application/octet-stream"\n', stdin[0])

    def test_curl_fallback_rejects_header_line_breaks(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            destination = pathlib.Path(tmpdir) / "archive.tar.gz"
            with mock.patch.object(self.module.shutil, "which", return_value="/usr/bin/curl"), \
                    mock.patch.object(self.module.subprocess, "run") as run:
                with self.assertRaisesRegex(ValueError, "unsafe for curl config"):
                    self.module.download_with_curl(
                        "https://api.github.com/repos/example/btx/releases/assets/123",
                        destination,
                        {"Authorization": "Bearer token\nurl = \"https://example.invalid\""},
                    )
            run.assert_not_called()
            self.assertEqual(list(pathlib.Path(tmpdir).iterdir()), [])

    def test_load_json_source_falls_back_to_curl_for_github_asset_api(self):
        recorded: list[list[str]] = []
        original_urlopen = self.module.urllib.request.urlopen
        original_which = self.module.shutil.which
        original_run = self.module.subprocess.run

        try:
            def fake_urlopen(request):
                raise http.client.RemoteDisconnected("closed")

            def fake_which(name):
                if name == "curl":
                    return "/usr/bin/curl"
                return original_which(name)

            def fake_run(cmd, check, **kwargs):
                recorded.append(list(cmd))
                temp_path = pathlib.Path(cmd[cmd.index("--output") + 1])
                temp_path.write_text('{"release_tag":"v29.2"}', encoding="utf-8")
                class Result:
                    returncode = 0
                return Result()

            self.module.urllib.request.urlopen = fake_urlopen
            self.module.shutil.which = fake_which
            self.module.subprocess.run = fake_run
            payload = self.module.load_json_source(
                "https://api.github.com/repos/example/btx/releases/assets/999",
                headers=self.module.github_download_headers("token"),
            )
        finally:
            self.module.urllib.request.urlopen = original_urlopen
            self.module.shutil.which = original_which
            self.module.subprocess.run = original_run

        self.assertEqual(payload["release_tag"], "v29.2")
        self.assertEqual(recorded[0][0], "/usr/bin/curl")

    def test_load_json_source_falls_back_to_curl_for_github_release_api(self):
        recorded: list[list[str]] = []
        original_urlopen = self.module.urllib.request.urlopen
        original_which = self.module.shutil.which
        original_run = self.module.subprocess.run

        try:
            def fake_urlopen(request):
                raise http.client.RemoteDisconnected("closed")

            def fake_which(name):
                if name == "curl":
                    return "/usr/bin/curl"
                return original_which(name)

            def fake_run(cmd, check, **kwargs):
                recorded.append(list(cmd))
                temp_path = pathlib.Path(cmd[cmd.index("--output") + 1])
                temp_path.write_text('{"assets":[]}', encoding="utf-8")
                class Result:
                    returncode = 0
                return Result()

            self.module.urllib.request.urlopen = fake_urlopen
            self.module.shutil.which = fake_which
            self.module.subprocess.run = fake_run
            payload = self.module.load_json_source(
                "https://api.github.com/repos/example/btx/releases/tags/v29.2",
                headers=self.module.github_api_headers("token", accept=self.module.GITHUB_JSON_ACCEPT),
            )
        finally:
            self.module.urllib.request.urlopen = original_urlopen
            self.module.shutil.which = original_which
            self.module.subprocess.run = original_run

        self.assertEqual(payload["assets"], [])
        self.assertEqual(recorded[0][0], "/usr/bin/curl")

    def test_extract_archive_supports_zip_and_rejects_unknown_formats(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            package_root = root / "zip-package" / "btx-29.2" / "bin"
            package_root.mkdir(parents=True)
            (package_root / "btxd.exe").write_text("binary", encoding="utf-8")
            archive_path = root / "btx-29.2-win64.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.write(package_root / "btxd.exe", arcname="btx-29.2/bin/btxd.exe")

            install_dir = root / "install"
            self.module.extract_archive(archive_path, install_dir)
            self.assertTrue((install_dir / "btx-29.2" / "bin" / "btxd.exe").is_file())

            invalid_archive = root / "btx-29.2.unknown"
            invalid_archive.write_text("not an archive\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unsupported archive format"):
                self.module.extract_archive(invalid_archive, root / "invalid")

    def test_extract_archive_rejects_special_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            archive_path = root / "special.tar.gz"
            with tarfile.open(archive_path, "w:gz") as archive:
                fifo = tarfile.TarInfo("btx/fifo")
                fifo.type = tarfile.FIFOTYPE
                archive.addfile(fifo)
            with self.assertRaisesRegex(ValueError, "unsupported special entry"):
                self.module.extract_archive(archive_path, root / "out")

            zip_path = root / "special.zip"
            with zipfile.ZipFile(zip_path, "w") as archive:
                info = zipfile.ZipInfo("btx/link")
                info.create_system = 3
                info.external_attr = 0o120777 << 16
                archive.writestr(info, "target")
            with self.assertRaisesRegex(ValueError, "unsupported special entry"):
                self.module.extract_archive(zip_path, root / "zip-out")

    def test_extract_archive_rejects_path_traversal(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            archive_path = root / "unsafe.tar.gz"
            payload = root / "payload.txt"
            payload.write_text("payload\n", encoding="utf-8")
            with tarfile.open(archive_path, "w:gz") as archive:
                archive.add(payload, arcname="../escape.txt")

            with self.assertRaisesRegex(ValueError, "unsafe path"):
                self.module.extract_archive(archive_path, root / "install")

    def test_install_archive_requires_force_to_replace_existing_directory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            archive_path = self._build_fake_archive(root)
            install_dir = root / "install"
            install_dir.mkdir()
            stale_file = install_dir / "stale.txt"
            stale_file.write_text("old\n", encoding="utf-8")

            with self.assertRaisesRegex(FileExistsError, "Install directory is not empty"):
                self.module.install_archive(archive_path, install_dir, force=False)

            self.module.install_archive(archive_path, install_dir, force=True)
            self.assertFalse(stale_file.exists())
            self.assertTrue(any(path.name == "btxd" for path in install_dir.rglob("btxd")))

    def test_failed_force_replacement_preserves_existing_install(self):
        for failure in ("extract", "promote"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmpdir:
                root = pathlib.Path(tmpdir)
                archive_path = self._build_fake_archive(root)
                install_dir = root / "install"
                install_dir.mkdir()
                old_launcher = install_dir / "btxd"
                old_launcher.write_text("previous launcher\n", encoding="utf-8")

                def fail_extraction(_archive, staging):
                    staging.mkdir(exist_ok=True)
                    (staging / "partial").touch()
                    raise OSError("replacement write failed")

                real_replace = pathlib.Path.replace

                def fail_promotion(source, destination):
                    if destination == install_dir and source.name != "previous":
                        raise OSError("replacement rename failed")
                    return real_replace(source, destination)

                fault = (
                    mock.patch.object(self.module, "extract_archive", side_effect=fail_extraction)
                    if failure == "extract"
                    else mock.patch.object(pathlib.Path, "replace", fail_promotion)
                )
                with fault, self.assertRaisesRegex(OSError, "replacement .* failed"):
                    self.module.install_archive(archive_path, install_dir, force=True)
                self.assertEqual(old_launcher.read_text(encoding="utf-8"), "previous launcher\n")
                self.assertEqual(list(root.glob("install.*")), [])

                self.module.install_archive(archive_path, install_dir, force=True)
                self.assertFalse(old_launcher.exists())
                self.assertTrue((install_dir / "btx-29.2/bin/btxd").is_file())
                self.assertEqual(list(root.glob("install.*")), [])


    @unittest.skipUnless(os.name == "posix", "Unix executable permissions")
    def test_non_executable_launcher_preserves_existing_install(self):
        for name in ("btxd", "btx-cli"):
            with self.subTest(launcher=name), tempfile.TemporaryDirectory() as tmpdir:
                root = pathlib.Path(tmpdir)
                archive = self._build_fake_archive(root)
                install_dir = root / "install"
                daemon, cli = self.module.install_archive(archive, install_dir, force=False)
                for launcher in (daemon, cli):
                    launcher.write_text("#!/bin/sh\necho previous-launcher\n", encoding="utf-8")
                package = root / "package" / "btx-29.2"
                (package / "bin" / name).chmod(0o644)
                with tarfile.open(archive, "w:gz") as output:
                    output.add(package, arcname=package.name)

                error = None
                try:
                    self.module.install_archive(archive, install_dir, force=True)
                except PermissionError as exc:
                    error = str(exc)
                executable = {p.name: os.access(p, os.X_OK) for p in (daemon, cli)}
                self.assertIsNotNone(error, f"replacement accepted with launcher modes: {executable}")
                self.assertIn(name, error)
                for launcher in (daemon, cli):
                    result = subprocess.run([str(launcher)], text=True, capture_output=True, check=True)
                    self.assertEqual(result.stdout.strip(), "previous-launcher")
                self.assertEqual(list(root.glob("install.*")), [])

    def test_windows_zip_launchers_do_not_need_unix_mode_bits(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            archive = root / "btx-windows.zip"
            with zipfile.ZipFile(archive, "w") as output:
                for name in ("btxd.exe", "btx-cli.exe"):
                    member = zipfile.ZipInfo(f"bin/{name}")
                    member.create_system = 3
                    member.external_attr = 0o100644 << 16
                    output.writestr(member, name)
            daemon, cli = self.module.install_archive(archive, root / "install", force=False)
            for launcher in (daemon, cli):
                self.assertEqual(launcher.read_text(encoding="utf-8"), launcher.name)

    def test_missing_required_launcher_preserves_existing_install(self):
        for missing in ("btxd", "btx-cli"):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as tmpdir:
                root = pathlib.Path(tmpdir)
                complete = self._build_fake_archive(root)
                install_dir = root / "install"
                self.module.install_archive(complete, install_dir, force=False)
                old_bin = install_dir / "btx-29.2" / "bin"
                for launcher in ("btxd", "btx-cli"):
                    (old_bin / launcher).write_text(f"previous-{launcher}\n", encoding="utf-8")

                incomplete = root / "incomplete.tar.gz"
                package = root / "package" / "btx-29.2"
                (package / "bin" / missing).unlink()
                with tarfile.open(incomplete, "w:gz") as archive:
                    archive.add(package, arcname=package.name)

                with self.assertRaisesRegex(FileNotFoundError, f"could not find any of {missing},"):
                    self.module.install_archive(incomplete, install_dir, force=True)
                for launcher in ("btxd", "btx-cli"):
                    self.assertEqual(
                        (old_bin / launcher).read_text(encoding="utf-8"),
                        f"previous-{launcher}\n",
                    )
                self.assertEqual(list(root.glob("install.*")), [])

                daemon, cli = self.module.install_archive(complete, install_dir, force=True)
                self.assertEqual((daemon, cli), (old_bin / "btxd", old_bin / "btx-cli"))
                self.assertTrue(daemon.is_file())
                self.assertTrue(cli.is_file())


if __name__ == "__main__":
    unittest.main()
