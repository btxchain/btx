#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Prepare and optionally publish a native-built BTX CLI release bundle.

This command is the non-Guix companion to cut_release.py. It packages one or
more locally-built platform binaries into the canonical BTX operator archives,
stages them into a release bundle, validates the bundle against the GitHub
publisher contract, and optionally publishes the result.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile


PLATFORM_SEPARATOR = ";"
PLATFORM_ID_ALIASES = {
    "linux-x86_64-cpu": "linux-x86_64",
    "linux-x86_64-cuda": "linux-x86_64-cuda12",
    "macos-arm64-metal": "macos-arm64",
}


def canonical_platform_id(platform_id: str) -> str:
    return PLATFORM_ID_ALIASES.get(platform_id, platform_id)


def repo_root_from_script() -> Path:
    return Path(__file__).resolve().parents[2]


def derive_version_from_tag(tag: str) -> str:
    return tag[1:] if tag.startswith("v") else tag


def default_smoke_install_dir(bundle_dir: Path, platform_id: str) -> Path:
    return bundle_dir.parent / f"{bundle_dir.name}-smoke-{platform_id}"


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default="btxchain/btx", help="GitHub repository in owner/name form.")
    parser.add_argument("--tag", required=True, help="Release tag to stage or publish, for example v0.33.0.")
    parser.add_argument("--release-name", help="Human-readable release title. Defaults to the tag name.")
    parser.add_argument(
        "--source-commit",
        help="Exact 40-character Git commit used to build the release assets.",
    )
    parser.add_argument(
        "--source-repository",
        help="GitHub repository in owner/name form containing --source-commit.",
    )
    parser.add_argument(
        "--expected-signing-fingerprint",
        help=(
            "Expected 40-character OpenPGP fingerprint for SHA256SUMS. "
            "Required when publishing a non-draft release."
        ),
    )
    parser.add_argument(
        "--repo-root",
        default=str(repo_root_from_script()),
        help="Repository root containing contrib/, scripts/, and docs/.",
    )
    parser.add_argument(
        "--bundle-dir",
        required=True,
        help="Fresh output directory where the final release bundle will be staged. Relative to the caller.",
    )
    parser.add_argument(
        "--platform-spec",
        action="append",
        default=[],
        help=(
            "Platform packaging spec in the form "
            "'<platform-id>;<path-to-btxd>;<path-to-btx-cli>'. "
            "Repeat once per included platform."
        ),
    )
    parser.add_argument(
        "--source-root",
        help="Optional source root used to stage helper scripts/docs into platform archives (defaults to repo-root).",
    )
    parser.add_argument("--snapshot", help="Optional snapshot.dat to publish with the release bundle.")
    parser.add_argument("--snapshot-manifest", help="Optional snapshot.manifest.json to publish with the release bundle.")
    parser.add_argument(
        "--release-source",
        action="append",
        default=[],
        help="Additional file or directory to include in the final release bundle.",
    )
    parser.add_argument(
        "--checksum-signature",
        help="Optional externally-produced SHA256SUMS.asc to stage in the bundle.",
    )
    parser.add_argument(
        "--sign-with",
        help="Optional GPG key name used to sign SHA256SUMS inside the bundle.",
    )
    parser.add_argument(
        "--gpg-passphrase-env",
        help=(
            "Optional environment variable name whose value should be piped to gpg via "
            "--pinentry-mode loopback when --sign-with is used."
        ),
    )
    parser.add_argument("--gpg", default="gpg", help="GPG binary used by the release helpers.")
    parser.add_argument("--body-file", help="Optional markdown file used as the GitHub Release body.")
    parser.add_argument("--token", help="Explicit GitHub API token passed to publish_github_release.py.")
    parser.add_argument("--token-file", help="Path to a file containing the GitHub API token.")
    parser.add_argument("--publish", action="store_true", help="Publish the bundle to GitHub Releases after staging and validation.")
    parser.add_argument("--prerelease", action="store_true", help="Mark the GitHub Release as a prerelease when publishing.")
    parser.add_argument("--draft", action="store_true", help="Keep the GitHub Release in draft state when publishing.")
    parser.add_argument("--windows-python-runtime", type=Path,
                        help="Prepared matching x64 embeddable Python and dependencies for the Windows archive.")
    parser.add_argument("--windows-openmp-runtime", type=Path,
                        help="Explicit redistributable x64 LLVM OpenMP runtime and licence for the Windows archive.")
    parser.add_argument("--smoke-platform", help="Optional platform id to smoke-install from the staged bundle with btx-agent-setup.py before publish.")
    parser.add_argument("--smoke-install-dir", help="Optional install directory used by the btx-agent-setup smoke install.")
    return parser.parse_args(argv)


def run_checked(command: list[str], *, cwd: Path | None = None) -> None:
    subprocess.run(command, cwd=str(cwd) if cwd else None, check=True)


def packaged_archive_paths(
    repo_root: Path,
    archive_dir: Path,
    version: str,
    platform_ids: list[str],
) -> list[Path]:
    script = Path(__file__).with_name("package_release_archive.py")
    if not script.is_file():
        script = repo_root / "scripts" / "release" / "package_release_archive.py"
    spec = importlib.util.spec_from_file_location("package_release_archive", script)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load {script}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return [
        archive_dir / module.archive_filename(version, platform_id, None)
        for platform_id in platform_ids
    ]


def build_verify_archives_command(repo_root: Path, archives: list[Path]) -> list[str]:
    if not archives:
        raise ValueError(
            "verify_release_btxd: no primary archives to gate; refusing to cut an empty ship set"
        )
    command = [
        sys.executable,
        str(repo_root / "scripts" / "release" / "verify_release_btxd.py"),
    ]
    for archive in archives:
        command.extend(["--archive", str(archive)])
    return command


def parse_platform_spec(raw_spec: str) -> dict[str, Path | str]:
    parts = raw_spec.split(PLATFORM_SEPARATOR)
    if len(parts) not in (3, 4):
        raise ValueError(
            f"Invalid --platform-spec {raw_spec!r}; expected "
            f"'<platform-id>{PLATFORM_SEPARATOR}<path-to-btxd>{PLATFORM_SEPARATOR}<path-to-btx-cli>' "
            f"or '<platform-id>{PLATFORM_SEPARATOR}<path-to-btxd>{PLATFORM_SEPARATOR}<path-to-btx-cli>{PLATFORM_SEPARATOR}<path-to-btx-util>'"
        )
    platform_id, btxd_raw, btx_cli_raw = (part.strip() for part in parts[:3])
    if not platform_id or not btxd_raw or not btx_cli_raw:
        raise ValueError(f"Invalid --platform-spec {raw_spec!r}; no field may be empty")
    platform_id = canonical_platform_id(platform_id)
    btxd = Path(btxd_raw).expanduser().resolve()
    btx_cli = Path(btx_cli_raw).expanduser().resolve()
    if not btxd.is_file():
        raise FileNotFoundError(f"Missing btxd for platform {platform_id}: {btxd}")
    if not btx_cli.is_file():
        raise FileNotFoundError(f"Missing btx-cli for platform {platform_id}: {btx_cli}")
    spec: dict[str, Path | str] = {"platform_id": platform_id, "btxd": btxd, "btx_cli": btx_cli}
    if len(parts) == 4:
        btx_util_raw = parts[3].strip()
        if not btx_util_raw:
            raise ValueError(f"Invalid --platform-spec {raw_spec!r}; btx-util field may not be empty")
        btx_util = Path(btx_util_raw).expanduser().resolve()
        if not btx_util.is_file():
            raise FileNotFoundError(f"Missing btx-util for platform {platform_id}: {btx_util}")
        spec["btx_util"] = btx_util
    return spec


def resolve_platform_specs(raw_specs: list[str]) -> list[dict[str, Path | str]]:
    if not raw_specs:
        raise ValueError("At least one --platform-spec is required")
    specs = [parse_platform_spec(raw_spec) for raw_spec in raw_specs]
    platform_ids = [str(spec["platform_id"]) for spec in specs]
    duplicates = sorted(platform_id for platform_id in set(platform_ids) if platform_ids.count(platform_id) > 1)
    if duplicates:
        raise ValueError("Duplicate platform ids in --platform-spec: " + ", ".join(duplicates))
    return specs


def build_package_command(
    repo_root: Path,
    output_dir: Path,
    *,
    version: str,
    source_root: Path,
    spec: dict[str, Path | str],
    windows_python_runtime: Path | None = None,
    windows_openmp_runtime: Path | None = None,
) -> list[str]:
    command = [
        sys.executable,
        str(repo_root / "scripts" / "release" / "package_release_archive.py"),
        "--output-dir",
        str(output_dir),
        "--version",
        version,
        "--platform-id",
        str(spec["platform_id"]),
        "--btxd",
        str(spec["btxd"]),
        "--btx-cli",
        str(spec["btx_cli"]),
        "--source-root",
        str(source_root),
    ]
    if "btx_util" in spec:
        command.extend(["--btx-util", str(spec["btx_util"])])
    if spec["platform_id"] == "windows-x86_64":
        if windows_python_runtime is not None:
            command.extend(["--windows-python-runtime", str(windows_python_runtime.expanduser().resolve())])
        if windows_openmp_runtime is not None:
            command.extend(["--windows-openmp-runtime", str(windows_openmp_runtime.expanduser().resolve())])
    return command


def build_collect_command(
    args: argparse.Namespace,
    repo_root: Path,
    archive_dir: Path,
    platform_ids: list[str],
) -> list[str]:
    command = [
        sys.executable,
        str(repo_root / "scripts" / "release" / "collect_release_assets.py"),
        "--output-dir",
        args.bundle_dir,
        "--release-tag",
        args.tag,
        "--release-name",
        args.release_name or args.tag,
        "--gpg",
        args.gpg,
        "--source",
        str(archive_dir),
    ]
    if args.source_commit:
        command.extend(["--source-commit", args.source_commit])
    if args.source_repository:
        command.extend(["--source-repository", args.source_repository])
    if args.snapshot:
        command.extend(["--snapshot", str(Path(args.snapshot).expanduser().resolve())])
    if args.snapshot_manifest:
        command.extend(["--snapshot-manifest", str(Path(args.snapshot_manifest).expanduser().resolve())])
    if args.checksum_signature:
        command.extend(["--checksum-signature", str(Path(args.checksum_signature).expanduser().resolve())])
    if args.sign_with:
        command.extend(["--sign-with", args.sign_with])
    if args.gpg_passphrase_env:
        command.extend(["--gpg-passphrase-env", args.gpg_passphrase_env])
    for platform_id in platform_ids:
        command.extend(["--required-platform", platform_id])
    for extra_source in args.release_source:
        command.extend(["--source", str(Path(extra_source).expanduser().resolve())])
    return command


def build_publish_command(
    args: argparse.Namespace,
    repo_root: Path,
    *,
    dry_run: bool,
) -> list[str]:
    command = [
        sys.executable,
        str(repo_root / "scripts" / "release" / "publish_github_release.py"),
        "--repo",
        args.repo,
        "--tag",
        args.tag,
        "--bundle-dir",
        args.bundle_dir,
        "--gpg",
        args.gpg,
    ]
    if args.source_commit:
        command.extend(["--target-commit", args.source_commit])
    if args.expected_signing_fingerprint:
        command.extend(["--expected-signing-fingerprint", args.expected_signing_fingerprint])
    if args.release_name:
        command.extend(["--release-name", args.release_name])
    if args.body_file:
        command.extend(["--body-file", str(Path(args.body_file).expanduser().resolve())])
    if args.token:
        command.extend(["--token", args.token])
    if args.token_file:
        command.extend(["--token-file", str(Path(args.token_file).expanduser().resolve())])
    if args.prerelease:
        command.append("--prerelease")
    if args.draft:
        command.append("--draft")
    elif args.publish and not dry_run:
        command.append("--publish")
    if dry_run:
        command.append("--dry-run")
        if args.publish and not args.draft:
            command.append("--validate-public-release")
    return command


def build_smoke_install_command(args: argparse.Namespace, repo_root: Path) -> list[str] | None:
    if not args.smoke_platform:
        return None
    smoke_platform = canonical_platform_id(args.smoke_platform)
    bundle_dir = Path(args.bundle_dir).resolve()
    install_dir = (
        Path(args.smoke_install_dir).resolve()
        if args.smoke_install_dir
        else default_smoke_install_dir(bundle_dir, smoke_platform)
    )
    return [
        sys.executable,
        str(repo_root / "contrib" / "faststart" / "btx-agent-setup.py"),
        "--release-manifest",
        str(bundle_dir / "btx-release-manifest.json"),
        "--platform",
        smoke_platform,
        "--install-dir",
        str(install_dir),
        "--force",
        "--gpg",
        args.gpg,
        "--json",
    ]


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    repo_root = Path(args.repo_root).resolve()
    source_root = Path(args.source_root).resolve() if args.source_root else repo_root
    bundle_dir = Path(args.bundle_dir).resolve()
    args.bundle_dir = str(bundle_dir)
    platform_specs = resolve_platform_specs(list(args.platform_spec))
    platform_ids = [str(spec["platform_id"]) for spec in platform_specs]

    if (args.snapshot is None) != (args.snapshot_manifest is None):
        raise ValueError("snapshot.dat and snapshot.manifest.json must be provided together")

    with tempfile.TemporaryDirectory(prefix="btx-local-release-archives-") as archive_temp:
        archive_dir = Path(archive_temp)
        for spec in platform_specs:
            run_checked(
                build_package_command(
                    repo_root,
                    archive_dir,
                    version=derive_version_from_tag(args.tag),
                    source_root=source_root,
                    spec=spec,
                    windows_python_runtime=args.windows_python_runtime,
                    windows_openmp_runtime=args.windows_openmp_runtime,
                ),
                cwd=repo_root,
            )

        run_checked(
            build_verify_archives_command(
                repo_root,
                packaged_archive_paths(
                    repo_root,
                    archive_dir,
                    derive_version_from_tag(args.tag),
                    platform_ids,
                ),
            ),
            cwd=repo_root,
        )
        run_checked(build_collect_command(args, repo_root, archive_dir, platform_ids), cwd=repo_root)

    run_checked(build_publish_command(args, repo_root, dry_run=True), cwd=repo_root)

    smoke_install_command = build_smoke_install_command(args, repo_root)
    if smoke_install_command is not None:
        run_checked(smoke_install_command, cwd=repo_root)

    published = False
    if args.publish:
        run_checked(build_publish_command(args, repo_root, dry_run=False), cwd=repo_root)
        published = True

    summary = {
        "repo_root": str(repo_root),
        "source_root": str(source_root),
        "bundle_dir": str(bundle_dir),
        "release_tag": args.tag,
        "release_name": args.release_name or args.tag,
        "platform_ids": platform_ids,
        "snapshot": str(Path(args.snapshot).resolve()) if args.snapshot else None,
        "snapshot_manifest": str(Path(args.snapshot_manifest).resolve()) if args.snapshot_manifest else None,
        "smoke_platform": args.smoke_platform,
        "smoke_install_dir": (
            str(Path(args.smoke_install_dir).resolve())
            if args.smoke_install_dir
            else (
                str(default_smoke_install_dir(bundle_dir, args.smoke_platform))
                if args.smoke_platform
                else None
            )
        ),
        "published": published,
    }
    json.dump(summary, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
