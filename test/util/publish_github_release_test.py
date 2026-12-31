#!/usr/bin/env python3
"""Unit coverage for scripts/release/publish_github_release.py."""

from __future__ import annotations

import contextlib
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
SCRIPT_PATH = ROOT / "scripts" / "release" / "publish_github_release.py"


def load_module():
    spec = importlib.util.spec_from_file_location("publish_github_release", SCRIPT_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class PublishGitHubReleaseTest(unittest.TestCase):
    def setUp(self):
        self.module = load_module()

    def _build_bundle(
        self,
        root: pathlib.Path,
        *,
        include_signature: bool = False,
        manifest_overrides: dict[str, object] | None = None,
    ) -> pathlib.Path:
        bundle_dir = root / "bundle"
        bundle_dir.mkdir()
        manifest_path = bundle_dir / "btx-release-manifest.json"
        manifest = {"checksum_file": "SHA256SUMS", "signature_file": "SHA256SUMS.asc" if include_signature else None}
        if manifest_overrides:
            manifest.update(manifest_overrides)
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        (bundle_dir / "SHA256SUMS").write_text(
            f"{self.module.sha256_file(manifest_path)}  {manifest_path.name}\n",
            encoding="utf-8",
        )
        if include_signature:
            (bundle_dir / "SHA256SUMS.asc").write_text("signed\n", encoding="utf-8")
        return bundle_dir

    def test_token_file_takes_precedence(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            token_file = root / "github.token"
            token_file.write_text("file-token\n", encoding="utf-8")
            os.environ["BTX_GITHUB_TOKEN"] = "env-token"
            try:
                args = self.module.parse_args(
                    [
                        "--repo",
                        "example/btx",
                        "--tag",
                        "v29.2",
                        "--bundle-dir",
                        str(self._build_bundle(root)),
                        "--token-file",
                        str(token_file),
                    ]
                )
                self.assertEqual(self.module.read_token(args), "file-token")
            finally:
                os.environ.pop("BTX_GITHUB_TOKEN", None)

    def test_main_dry_run_prints_release_plan(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_dir = self._build_bundle(pathlib.Path(tmpdir))
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                exit_code = self.module.main(
                    [
                        "--repo",
                        "example/btx",
                        "--tag",
                        "v29.2",
                        "--bundle-dir",
                        str(bundle_dir),
                        "--dry-run",
                    ]
                )

            self.assertEqual(exit_code, 0)
            payload = json.loads(output.getvalue())
            self.assertEqual(payload["repo"], "example/btx")
            self.assertEqual(payload["tag"], "v29.2")
            self.assertEqual(
                payload["assets"],
                ["SHA256SUMS", "btx-release-manifest.json"],
            )

    def test_main_updates_existing_release_and_reuploads_assets(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_dir = self._build_bundle(pathlib.Path(tmpdir))
            deleted_assets: list[int] = []
            uploaded_assets: list[str] = []

            self.module.read_token = lambda args: "test-token"
            self.module.get_release = lambda repo, tag, token: {
                "id": 41,
                "html_url": "https://github.example/releases/v29.2",
                "upload_url": "https://uploads.example/assets{?name,label}",
                "assets": [
                    {"id": 7, "name": "SHA256SUMS"},
                    {"id": 8, "name": "btx-release-manifest.json"},
                ],
            }
            self.module.update_release = lambda repo, release_id, token, payload: {
                "id": release_id,
                "html_url": "https://github.example/releases/v29.2",
                "upload_url": "https://uploads.example/assets{?name,label}",
                "assets": [
                    {"id": 7, "name": "SHA256SUMS"},
                    {"id": 8, "name": "btx-release-manifest.json"},
                ],
            }
            self.module.delete_asset = lambda repo, asset_id, token: deleted_assets.append(asset_id)
            self.module.upload_asset = lambda repo, release, asset, token: uploaded_assets.append(asset.name)

            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                exit_code = self.module.main(
                    [
                        "--repo",
                        "example/btx",
                        "--tag",
                        "v29.2",
                        "--bundle-dir",
                        str(bundle_dir),
                        "--publish",
                    ]
                )

            self.assertEqual(exit_code, 0)
            self.assertEqual(deleted_assets, [7, 8])
            self.assertEqual(
                uploaded_assets,
                ["SHA256SUMS", "btx-release-manifest.json"],
            )
            self.assertEqual(
                output.getvalue().strip(),
                "https://github.example/releases/v29.2",
            )

    def test_ensure_bundle_requires_checksum_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_dir = pathlib.Path(tmpdir)
            bundle_dir.mkdir(exist_ok=True)
            (bundle_dir / "btx-release-manifest.json").write_text("{}", encoding="utf-8")

            with self.assertRaisesRegex(FileNotFoundError, "missing SHA256SUMS"):
                self.module.ensure_bundle(bundle_dir)

    def test_ensure_bundle_requires_release_manifest(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_dir = pathlib.Path(tmpdir)
            bundle_dir.mkdir(exist_ok=True)
            checksum_path = bundle_dir / "SHA256SUMS"
            checksum_path.write_text("", encoding="utf-8")

            with self.assertRaisesRegex(FileNotFoundError, "missing btx-release-manifest.json"):
                self.module.ensure_bundle(bundle_dir)

    def test_ensure_bundle_rejects_unlisted_files(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_dir = self._build_bundle(pathlib.Path(tmpdir))
            (bundle_dir / "extra.txt").write_text("extra\n", encoding="utf-8")

            with self.assertRaisesRegex(RuntimeError, "not listed in SHA256SUMS"):
                self.module.ensure_bundle(bundle_dir)

    def test_ensure_bundle_rejects_missing_manifest_asset_reference(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_dir = self._build_bundle(
                pathlib.Path(tmpdir),
                manifest_overrides={"assets": [{"name": "missing-asset.tar.gz"}]},
            )

            with self.assertRaisesRegex(FileNotFoundError, "references asset not present"):
                self.module.ensure_bundle(bundle_dir)

    def test_ensure_bundle_rejects_stale_manifest_asset_digest(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_dir = self._build_bundle(
                pathlib.Path(tmpdir),
                manifest_overrides={"assets": [{"name": "snapshot.dat", "sha256": "0" * 64}]},
            )
            asset = bundle_dir / "snapshot.dat"
            asset.write_bytes(b"current snapshot")
            with (bundle_dir / "SHA256SUMS").open("a", encoding="utf-8") as checksums:
                checksums.write(f"{self.module.sha256_file(asset)}  {asset.name}\n")

            with self.assertRaisesRegex(ValueError, "Checksum mismatch.*snapshot.dat"):
                self.module.ensure_bundle(bundle_dir)

    def test_ensure_bundle_rejects_missing_platform_asset_reference(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_dir = self._build_bundle(
                pathlib.Path(tmpdir),
                manifest_overrides={
                    "platform_assets": {
                        "linux-x86_64": {"asset_name": "missing-archive.tar.gz"}
                    }
                },
            )

            with self.assertRaisesRegex(FileNotFoundError, "platform_assets\\['linux-x86_64'\\] points to missing asset"):
                self.module.ensure_bundle(bundle_dir)

    def test_ensure_bundle_rejects_checksum_mismatch(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_dir = self._build_bundle(pathlib.Path(tmpdir))
            (bundle_dir / "btx-release-manifest.json").write_text("{\"tampered\":true}\n", encoding="utf-8")

            with self.assertRaisesRegex(RuntimeError, "SHA256SUMS mismatch"):
                self.module.ensure_bundle(bundle_dir)

    def test_ensure_bundle_refuses_ungated_dummy_platform_archive(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            bundle_dir = root / "bundle"
            bundle_dir.mkdir()
            archive = bundle_dir / "btx-29.2-x86_64-linux-gnu.tar.gz"
            archive.write_bytes(b"not-a-tarball")
            manifest_path = bundle_dir / "btx-release-manifest.json"
            manifest = {
                "checksum_file": "SHA256SUMS",
                "platform_assets": {
                    "linux-x86_64": {"asset_name": archive.name},
                },
            }
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            (bundle_dir / "SHA256SUMS").write_text(
                f"{self.module.sha256_file(manifest_path)}  {manifest_path.name}\n"
                f"{self.module.sha256_file(archive)}  {archive.name}\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(RuntimeError, "ZMQ/release gate failed"):
                self.module.ensure_bundle(bundle_dir)

    def test_ensure_bundle_rejects_symlinks(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_dir = self._build_bundle(pathlib.Path(tmpdir))
            (bundle_dir / "linked-manifest.json").symlink_to("btx-release-manifest.json")
            with self.assertRaisesRegex(RuntimeError, "must not contain symbolic links"):
                self.module.ensure_bundle(bundle_dir)

    def test_signature_file_rejects_path_traversal(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_dir = self._build_bundle(
                pathlib.Path(tmpdir),
                manifest_overrides={"signature_file": "../SHA256SUMS.asc"},
            )
            with self.assertRaisesRegex(ValueError, "must be exactly SHA256SUMS.asc"):
                self.module.main(
                    [
                        "--repo", "example/btx",
                        "--tag", "v29.2",
                        "--bundle-dir", str(bundle_dir),
                        "--dry-run",
                    ]
                )

    def test_main_rejects_publish_and_draft_together(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_dir = self._build_bundle(pathlib.Path(tmpdir))
            with self.assertRaisesRegex(ValueError, "mutually exclusive"):
                self.module.main(
                    [
                        "--repo",
                        "example/btx",
                        "--tag",
                        "v29.2",
                        "--bundle-dir",
                        str(bundle_dir),
                        "--publish",
                        "--draft",
                    ]
                )

    def test_main_requires_token_for_publish(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_dir = self._build_bundle(pathlib.Path(tmpdir))
            original_read_token = self.module.read_token
            try:
                self.module.read_token = lambda args: None
                with self.assertRaisesRegex(RuntimeError, "No GitHub token found"):
                    self.module.main(
                        [
                            "--repo",
                            "example/btx",
                            "--tag",
                            "v29.2",
                            "--bundle-dir",
                            str(bundle_dir),
                            "--publish",
                        ]
                    )
            finally:
                self.module.read_token = original_read_token

    def test_main_creates_release_and_propagates_payload_fields(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            bundle_dir = self._build_bundle(root)
            body_file = root / "release-notes.md"
            body_file.write_text("# Release notes\n", encoding="utf-8")
            created_payloads: list[dict[str, object]] = []
            uploaded_assets: list[str] = []

            self.module.read_token = lambda args: "test-token"
            self.module.get_release = lambda repo, tag, token: None

            def fake_create(repo, tag, token, payload):
                created_payloads.append(payload)
                return {
                    "id": 52,
                    "html_url": "https://github.example/releases/v29.2",
                    "upload_url": "https://uploads.example/assets{?name,label}",
                    "assets": [],
                }

            self.module.create_release = fake_create
            self.module.upload_asset = lambda repo, release, asset, token: uploaded_assets.append(asset.name)

            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                exit_code = self.module.main(
                    [
                        "--repo",
                        "example/btx",
                        "--tag",
                        "v29.2",
                        "--bundle-dir",
                        str(bundle_dir),
                        "--body-file",
                        str(body_file),
                        "--target-branch",
                        "release/29.x",
                        "--prerelease",
                        "--publish",
                    ]
                )

            self.assertEqual(exit_code, 0)
            self.assertEqual(len(created_payloads), 1)
            self.assertEqual(created_payloads[0]["target_commitish"], "release/29.x")
            self.assertEqual(created_payloads[0]["prerelease"], True)
            self.assertEqual(created_payloads[0]["draft"], False)
            self.assertEqual(created_payloads[0]["body"], "# Release notes\n")
            self.assertEqual(uploaded_assets, ["SHA256SUMS", "btx-release-manifest.json"])

    def test_main_verifies_declared_checksum_signature_before_publish(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_dir = self._build_bundle(pathlib.Path(tmpdir), include_signature=True)
            verified: list[tuple[str, str, str]] = []
            uploaded_assets: list[str] = []

            self.module.read_token = lambda args: "test-token"
            self.module.get_release = lambda repo, tag, token: None
            self.module.create_release = lambda repo, tag, token, payload: {
                "id": 52,
                "html_url": "https://github.example/releases/v29.2",
                "upload_url": "https://uploads.example/assets{?name,label}",
                "assets": [],
            }
            self.module.upload_asset = lambda repo, release, asset, token: uploaded_assets.append(asset.name)
            self.module.verify_checksum_signature = (
                lambda checksum_path, signature_path, gpg_bin: verified.append(
                    (checksum_path.name, signature_path.name, gpg_bin)
                )
            )

            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                exit_code = self.module.main(
                    [
                        "--repo",
                        "example/btx",
                        "--tag",
                        "v29.2",
                        "--bundle-dir",
                        str(bundle_dir),
                        "--gpg",
                        "fake-gpg",
                        "--publish",
                    ]
                )

            self.assertEqual(exit_code, 0)
            self.assertEqual(verified, [("SHA256SUMS", "SHA256SUMS.asc", "fake-gpg")])
            self.assertEqual(uploaded_assets, ["SHA256SUMS", "SHA256SUMS.asc", "btx-release-manifest.json"])
            self.assertEqual(output.getvalue().strip(), "https://github.example/releases/v29.2")

    def test_main_rejects_missing_declared_checksum_signature(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_dir = self._build_bundle(pathlib.Path(tmpdir), include_signature=False, manifest_overrides={"signature_file": "SHA256SUMS.asc"})
            self.module.read_token = lambda args: "test-token"

            with self.assertRaisesRegex(FileNotFoundError, "missing declared signature file"):
                self.module.main(
                    [
                        "--repo",
                        "example/btx",
                        "--tag",
                        "v29.2",
                        "--bundle-dir",
                        str(bundle_dir),
                        "--publish",
                    ]
                )

    def test_public_release_dry_run_requires_provenance_and_expected_signer(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_dir = self._build_bundle(pathlib.Path(tmpdir))
            with self.assertRaisesRegex(ValueError, "source repository mismatch"):
                self.module.main(
                    [
                        "--repo",
                        "btxchain/btx",
                        "--tag",
                        "v0.33.0",
                        "--bundle-dir",
                        str(bundle_dir),
                        "--target-commit",
                        "11" * 20,
                        "--expected-signing-fingerprint",
                        "22" * 20,
                        "--validate-public-release",
                        "--dry-run",
                    ]
                )

    def test_public_release_dry_run_pins_source_commit_tag_and_signer(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            source_commit = "11" * 20
            signer = "22" * 20
            bundle_dir = self._build_bundle(
                pathlib.Path(tmpdir),
                include_signature=True,
                manifest_overrides={
                    "release_tag": "v0.33.0",
                    "source_repository": "btxchain/btx",
                    "source_commit": source_commit,
                },
            )
            self.module.verify_checksum_signature = (
                lambda checksum_path, signature_path, gpg_bin: {signer.upper()}
            )
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                exit_code = self.module.main(
                    [
                        "--repo",
                        "btxchain/btx",
                        "--tag",
                        "v0.33.0",
                        "--bundle-dir",
                        str(bundle_dir),
                        "--target-commit",
                        source_commit,
                        "--expected-signing-fingerprint",
                        signer,
                        "--validate-public-release",
                        "--dry-run",
                    ]
                )

            self.assertEqual(exit_code, 0)
            payload = json.loads(output.getvalue())
            self.assertEqual(payload["target_commit"], source_commit)
            self.assertEqual(payload["verified_signing_fingerprints"], [signer.upper()])

    def test_release_tag_mismatch_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_dir = self._build_bundle(
                pathlib.Path(tmpdir),
                manifest_overrides={"release_tag": "v0.32.12"},
            )
            with self.assertRaisesRegex(ValueError, "Release tag mismatch"):
                self.module.main(
                    [
                        "--repo",
                        "example/btx",
                        "--tag",
                        "v0.33.0",
                        "--bundle-dir",
                        str(bundle_dir),
                        "--dry-run",
                    ]
                )

    def test_public_publish_requires_exact_commit_in_target_repository(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            source_commit = "11" * 20
            signer = "22" * 20
            bundle_dir = self._build_bundle(
                pathlib.Path(tmpdir),
                include_signature=True,
                manifest_overrides={
                    "release_tag": "v0.33.0",
                    "source_repository": "btxchain/btx",
                    "source_commit": source_commit,
                },
            )
            checked: list[tuple[str, str, str]] = []
            self.module.verify_checksum_signature = (
                lambda checksum_path, signature_path, gpg_bin: {signer.upper()}
            )
            self.module.read_token = lambda args: "test-token"
            self.module.require_repository_commit = (
                lambda repo, commit, token: checked.append((repo, commit, token))
            )
            self.module.resolve_repository_commit = lambda repo, ref, token: None
            draft = {
                "id": 41,
                "draft": True,
                "html_url": "https://github.example/releases/v0.33.0",
                "upload_url": "https://uploads.example/assets{?name,label}",
                "assets": [],
            }
            assets = [
                {"name": path.name, "size": path.stat().st_size,
                 "digest": f"sha256:{self.module.sha256_file(path)}"}
                for path in sorted(bundle_dir.iterdir())
                if path.is_file()
            ]
            self.module.get_release = mock.Mock(return_value=draft)
            self.module.read_staged_draft = mock.Mock(return_value={**draft, "assets": assets})
            self.module.update_release = lambda repo, release_id, token, payload: {
                "id": release_id,
                "html_url": "https://github.example/releases/v0.33.0",
                "upload_url": "https://uploads.example/assets{?name,label}",
                "assets": [],
            }
            self.module.upload_asset = lambda repo, release, asset, token: None

            self.module.main(
                [
                    "--repo",
                    "btxchain/btx",
                    "--tag",
                    "v0.33.0",
                    "--bundle-dir",
                    str(bundle_dir),
                    "--target-commit",
                    source_commit,
                    "--expected-signing-fingerprint",
                    signer,
                    "--publish",
                ]
            )
            self.assertEqual(checked, [("btxchain/btx", source_commit, "test-token")])

    def test_public_publish_reads_back_unpublished_draft_and_reuses_it_on_retry(self):
        for had_draft in (False, True):
            with self.subTest(had_draft=had_draft), tempfile.TemporaryDirectory() as tmpdir:
                module = self.module
                source = "11" * 20
                signer = "22" * 20
                tag = "v0.33.0"
                bundle = self._build_bundle(
                    pathlib.Path(tmpdir), include_signature=True,
                    manifest_overrides={"release_tag": tag, "source_repository": "btxchain/btx",
                                        "source_commit": source},
                )
                draft = {"id": 41, "tag_name": tag, "draft": True,
                         "html_url": "https://github.example/draft", "assets": []}
                if had_draft:
                    draft["assets"].append({"id": 7, "name": "SHA256SUMS"})
                assets = [{"name": p.name, "size": p.stat().st_size,
                           "digest": f"sha256:{module.sha256_file(p)}"}
                          for p in sorted(bundle.iterdir())]
                calls = []

                def read_api(cmd, *, token):
                    url = cmd[-1]
                    calls.append(url.split("/repos/btxchain/btx/", 1)[-1])
                    if url.endswith(f"/releases/tags/{tag}"):
                        return module.subprocess.CompletedProcess(cmd, 0, stdout="{}\n404", stderr="")
                    if url.endswith("/releases?per_page=100&page=1"):
                        page = [{"id": n, "draft": False, "tag_name": f"irrelevant-{n}"}
                                for n in range(100, 200)] if had_draft else []
                        return module.subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(page), stderr="")
                    if had_draft and url.endswith("/releases?per_page=100&page=2"):
                        return module.subprocess.CompletedProcess(cmd, 0, stdout=json.dumps([draft]), stderr="")
                    if url.endswith("/releases/41"):
                        return module.subprocess.CompletedProcess(cmd, 0,
                            stdout=json.dumps({**draft, "assets": assets}), stderr="")
                    self.fail(f"Unexpected fixture request {url}")

                create = mock.Mock(return_value=draft)
                update = mock.Mock(return_value=draft)
                delete = mock.Mock()
                upload = mock.Mock()
                with mock.patch.multiple(
                    module, read_token=mock.Mock(return_value="fixture-token"),
                    verify_checksum_signature=mock.Mock(return_value={signer}),
                    require_repository_commit=mock.Mock(), resolve_repository_commit=mock.Mock(return_value=source),
                    run_curl=read_api, create_release=create, update_release=update, delete_asset=delete,
                    upload_asset=upload,
                ), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(module.main([
                        "--repo", "btxchain/btx", "--tag", tag, "--bundle-dir", str(bundle),
                        "--target-commit", source, "--expected-signing-fingerprint", signer, "--publish",
                    ]), 0)

                self.assertEqual(create.call_count, 0 if had_draft else 1)
                self.assertEqual([call.args[3]["draft"] for call in update.call_args_list],
                                 [True, False] if had_draft else [False])
                self.assertEqual([call.args[1] for call in update.call_args_list],
                                 [41, 41] if had_draft else [41])
                self.assertEqual([call.args[1] for call in delete.call_args_list], [7] if had_draft else [])
                self.assertEqual([call.args[2].name for call in upload.call_args_list],
                                 [asset["name"] for asset in assets])
                listing = ["releases?per_page=100&page=1"]
                if had_draft:
                    listing.append("releases?per_page=100&page=2")
                self.assertEqual(calls, [f"releases/tags/{tag}", *listing, "releases/41"])

    def test_public_publish_checks_staged_asset_readback(self):
        for problem in (None, "wrong digest", "missing digest", "wrong size", "missing asset", "changed local asset"):
            with self.subTest(problem=problem), tempfile.TemporaryDirectory() as tmpdir:
                module = self.module
                source = "11" * 20
                signer = "22" * 20
                bundle = self._build_bundle(
                    pathlib.Path(tmpdir), include_signature=True,
                    manifest_overrides={"release_tag": "v0.33.0", "source_repository": "btxchain/btx",
                                        "source_commit": source},
                )
                draft = {"id": 41, "draft": True, "html_url": "https://github.example/release", "assets": []}
                assets = [{"name": p.name, "size": p.stat().st_size,
                           "digest": f"sha256:{module.sha256_file(p)}"} for p in sorted(bundle.iterdir())]
                if problem == "wrong digest":
                    assets[0]["digest"] = "sha256:" + "ff" * 32
                elif problem == "missing digest":
                    del assets[0]["digest"]
                elif problem == "wrong size":
                    assets[0]["size"] += 1
                elif problem == "missing asset":
                    assets.pop(0)

                def upload(_repo, _draft, path, _token):
                    if problem == "changed local asset" and path.name == "btx-release-manifest.json":
                        content = path.read_bytes()
                        path.write_bytes(bytes([content[0] ^ 1]) + content[1:])
                        asset = next(item for item in assets if item["name"] == path.name)
                        asset["digest"] = f"sha256:{module.sha256_file(path)}"

                update = mock.Mock(return_value=draft)
                with mock.patch.multiple(
                    module, read_token=mock.Mock(return_value="fixture-token"),
                    verify_checksum_signature=mock.Mock(return_value={signer}),
                    require_repository_commit=mock.Mock(), resolve_repository_commit=mock.Mock(return_value=source),
                    get_release=mock.Mock(return_value=draft),
                    read_staged_draft=mock.Mock(return_value={**draft, "assets": assets}),
                    update_release=update, upload_asset=mock.Mock(side_effect=upload),
                ), contextlib.redirect_stdout(io.StringIO()):
                    args = ["--repo", "btxchain/btx", "--tag", "v0.33.0", "--bundle-dir", str(bundle),
                            "--target-commit", source, "--expected-signing-fingerprint", signer, "--publish"]
                    if problem:
                        with self.assertRaisesRegex(RuntimeError, "Uploaded release asset verification failed"):
                            module.main(args)
                    else:
                        self.assertEqual(module.main(args), 0)

                self.assertEqual([call.args[3]["draft"] for call in update.call_args_list],
                                 [True] if problem else [True, False])

    def test_public_publish_rejects_existing_tag_on_different_commit(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            source_commit = "11" * 20
            signer = "22" * 20
            bundle_dir = self._build_bundle(
                pathlib.Path(tmpdir),
                include_signature=True,
                manifest_overrides={
                    "release_tag": "v0.33.0",
                    "source_repository": "btxchain/btx",
                    "source_commit": source_commit,
                },
            )
            self.module.verify_checksum_signature = lambda *args: {signer.upper()}
            self.module.read_token = lambda args: "test-token"
            self.module.require_repository_commit = lambda *args: None
            self.module.resolve_repository_commit = lambda *args: "33" * 20

            with self.assertRaisesRegex(RuntimeError, "Existing tag v0.33.0 resolves"):
                self.module.main(
                    [
                        "--repo", "btxchain/btx",
                        "--tag", "v0.33.0",
                        "--bundle-dir", str(bundle_dir),
                        "--target-commit", source_commit,
                        "--expected-signing-fingerprint", signer,
                        "--publish",
                    ]
                )

    def test_public_publish_refuses_replacing_published_release_without_recovery(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            source_commit = "11" * 20
            signer = "22" * 20
            bundle_dir = self._build_bundle(
                pathlib.Path(tmpdir),
                include_signature=True,
                manifest_overrides={
                    "release_tag": "v0.33.0",
                    "source_repository": "btxchain/btx",
                    "source_commit": source_commit,
                },
            )
            self.module.verify_checksum_signature = lambda *args: {signer.upper()}
            self.module.read_token = lambda args: "test-token"
            self.module.require_repository_commit = lambda *args: None
            self.module.resolve_repository_commit = lambda *args: source_commit
            self.module.get_release = lambda *args: {
                "id": 41,
                "draft": False,
                "html_url": "https://github.example/releases/v0.33.0",
                "upload_url": "https://uploads.example/assets{?name,label}",
                "assets": [],
            }

            with self.assertRaisesRegex(RuntimeError, "already-public release"):
                self.module.main(
                    [
                        "--repo", "btxchain/btx",
                        "--tag", "v0.33.0",
                        "--bundle-dir", str(bundle_dir),
                        "--target-commit", source_commit,
                        "--expected-signing-fingerprint", signer,
                        "--publish",
                    ]
                )

    def test_get_release_returns_none_for_404(self):
        original_run = self.module.subprocess.run
        try:
            def fake_run(cmd, capture_output, text, **kwargs):
                class Result:
                    returncode = 0
                    stdout = "{}\n404"
                    stderr = ""
                return Result()

            self.module.subprocess.run = fake_run
            with mock.patch.object(self.module, "curl_json", return_value=[]) as list_releases:
                self.assertIsNone(self.module.get_release("example/btx", "v29.2", "token"))
            list_releases.assert_called_once_with(
                "GET", "https://api.github.com/repos/example/btx/releases?per_page=100&page=1",
                token="token",
            )
        finally:
            self.module.subprocess.run = original_run

    def test_matching_multiple_drafts_is_refused(self):
        drafts = [{"id": n, "tag_name": "v29.2", "draft": True} for n in (41, 42)]
        with mock.patch.object(self.module, "curl_json", return_value=drafts):
            with self.assertRaisesRegex(RuntimeError, "Multiple draft releases use tag v29.2"):
                self.module.find_draft_release("example/btx", "v29.2", "token")

    def test_staged_read_rejects_a_different_or_already_published_release(self):
        for result in ({"id": 42, "draft": True}, {"id": 41, "draft": False}):
            with self.subTest(result=result), mock.patch.object(self.module, "curl_json", return_value=result):
                with self.assertRaisesRegex(RuntimeError, "no longer the staged draft"):
                    self.module.read_staged_draft("example/btx", 41, "token")

    def test_get_release_raises_on_unexpected_http_status(self):
        original_run = self.module.subprocess.run
        try:
            def fake_run(cmd, capture_output, text, **kwargs):
                class Result:
                    returncode = 0
                    stdout = "{\"message\":\"boom\"}\n500"
                    stderr = ""
                return Result()

            self.module.subprocess.run = fake_run
            with self.assertRaisesRegex(RuntimeError, "Unexpected HTTP 500"):
                self.module.get_release("example/btx", "v29.2", "token")
        finally:
            self.module.subprocess.run = original_run

    def test_curl_json_raises_on_subprocess_failure(self):
        original_run = self.module.subprocess.run
        try:
            def fake_run(cmd, capture_output, text, **kwargs):
                class Result:
                    returncode = 1
                    stdout = ""
                    stderr = "curl failed"
                return Result()

            self.module.subprocess.run = fake_run
            with self.assertRaisesRegex(RuntimeError, "curl failed"):
                self.module.curl_json("POST", "https://api.github.com/example", token="token", payload={"x": 1})
        finally:
            self.module.subprocess.run = original_run

    def test_run_curl_keeps_bearer_token_out_of_process_arguments(self):
        captured: dict[str, object] = {}
        original_run = self.module.subprocess.run
        try:
            def fake_run(cmd, capture_output, text, **kwargs):
                captured["cmd"] = cmd
                captured["input"] = kwargs.get("input")
                class Result:
                    returncode = 0
                    stdout = "{}"
                    stderr = ""
                return Result()

            self.module.subprocess.run = fake_run
            self.module.run_curl(["curl", "https://api.github.com/example"], token="secret-token")
            self.assertNotIn("secret-token", " ".join(captured["cmd"]))
            self.assertIn("Authorization: Bearer secret-token", captured["input"])
        finally:
            self.module.subprocess.run = original_run

    def test_curl_binary_raises_on_subprocess_failure(self):
        original_run = self.module.subprocess.run
        try:
            def fake_run(cmd, capture_output, text, **kwargs):
                class Result:
                    returncode = 1
                    stdout = ""
                    stderr = "upload failed"
                return Result()

            self.module.subprocess.run = fake_run
            with tempfile.TemporaryDirectory() as tmpdir:
                payload = pathlib.Path(tmpdir) / "asset.bin"
                payload.write_bytes(b"asset")
                with self.assertRaisesRegex(RuntimeError, "upload failed"):
                    self.module.curl_binary(
                        "POST",
                        "https://uploads.example/assets?name=asset.bin",
                        payload,
                        token="token",
                        content_type="application/octet-stream",
                    )
        finally:
            self.module.subprocess.run = original_run

    def test_delete_asset_raises_on_subprocess_failure(self):
        original_run = self.module.subprocess.run
        try:
            def fake_run(cmd, capture_output, text, **kwargs):
                class Result:
                    returncode = 1
                    stdout = ""
                    stderr = "delete failed"
                return Result()

            self.module.subprocess.run = fake_run
            with self.assertRaisesRegex(RuntimeError, "delete failed"):
                self.module.delete_asset("example/btx", 7, "token")
        finally:
            self.module.subprocess.run = original_run

    def test_curl_helpers_pass_api_version_as_header_flag(self):
        expected_version_header = f"X-GitHub-Api-Version: {self.module.API_VERSION}"
        expected_accept_header = "Accept: application/vnd.github+json"
        cases = (
            (
                "get_release",
                lambda: self.module.get_release("example/btx", "v29.2", "token"),
                '{"id": 1}\n200',
            ),
            (
                "resolve_repository_commit",
                lambda: self.module.resolve_repository_commit("example/btx", "v29.2", "token"),
                '{"sha": "' + ("a" * 40) + '"}\n200',
            ),
            (
                "delete_asset",
                lambda: self.module.delete_asset("example/btx", 7, "token"),
                "",
            ),
            (
                "curl_json",
                lambda: self.module.curl_json("GET", "https://api.github.com/example", token="token"),
                '{"ok": true}',
            ),
            (
                "curl_binary",
                lambda: self.module.curl_binary(
                    "POST",
                    "https://uploads.example/assets?name=asset.bin",
                    pathlib.Path("/tmp/does-not-need-to-exist.bin"),
                    token="token",
                    content_type="application/octet-stream",
                ),
                "",
            ),
        )
        for name, invoke, stdout_payload in cases:
            with self.subTest(helper=name):
                captured: list[list[str]] = []

                def fake_run(cmd, capture_output, text, **kwargs):
                    captured.append(list(cmd))

                    class Result:
                        returncode = 0
                        stdout = stdout_payload
                        stderr = ""

                    return Result()

                with mock.patch.object(self.module.subprocess, "run", side_effect=fake_run):
                    invoke()

                self.assertEqual(len(captured), 1)
                cmd = captured[0]
                for header in (expected_accept_header, expected_version_header):
                    self.assertIn(header, cmd)
                    idx = cmd.index(header)
                    self.assertGreater(idx, 0)
                    self.assertEqual(
                        cmd[idx - 1],
                        "-H",
                        f"{name} missing -H before {header!r}: {cmd}",
                    )


if __name__ == "__main__":
    unittest.main()
