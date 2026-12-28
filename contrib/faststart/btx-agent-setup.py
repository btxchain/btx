#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Install a published BTX release bundle and optionally bootstrap a node.

This script is the "download a binary and go" companion to btx-faststart.py:

- fetch `btx-release-manifest.json` from a published release (or local path),
- select the matching binary archive for the current platform,
- verify and extract it,
- optionally invoke `btx-faststart.py` with the installed binaries,
- optionally hand a miner preset off to the live-mining supervisor.
"""

from __future__ import annotations

import argparse
import http.client
import hashlib
import json
import os
from pathlib import Path
import platform
import posixpath
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from typing import Any


SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_RELEASE_MANIFEST_NAME = "btx-release-manifest.json"
DEFAULT_CHECKSUM_FILE_NAME = "SHA256SUMS"
GITHUB_TOKEN_ENV_VARS = ("BTX_GITHUB_TOKEN", "GITHUB_TOKEN", "GH_TOKEN")
GITHUB_API_BASE = "https://api.github.com"
GITHUB_JSON_ACCEPT = "application/vnd.github+json"
GITHUB_BINARY_ACCEPT = "application/octet-stream"
MINING_SYNC_WAIT_SECS = 300


def detect_platform_id() -> str:
    system = sys.platform
    machine = platform.machine().lower()

    if system.startswith("linux"):
        if machine in {"x86_64", "amd64"}:
            return "linux-x86_64"
        if machine in {"aarch64", "arm64"}:
            return "linux-arm64"
    if system == "darwin":
        if machine in {"x86_64", "amd64"}:
            return "macos-x86_64"
        if machine in {"arm64", "aarch64"}:
            return "macos-arm64"
    if system in {"win32", "cygwin", "msys"}:
        if machine in {"x86_64", "amd64"}:
            return "windows-x86_64"

    raise RuntimeError(f"Unsupported platform for automatic BTX install: sys.platform={system} machine={machine}")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_url(source: str) -> bool:
    return "://" in source


def github_token_from_env() -> str | None:
    for name in GITHUB_TOKEN_ENV_VARS:
        value = os.environ.get(name)
        if value:
            return value.strip()
    return None


def github_api_headers(token: str, *, accept: str) -> dict[str, str]:
    return {
        "Accept": accept,
        "Authorization": f"Bearer {token}",
        "User-Agent": "btx-agent-setup.py",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def github_download_headers(token: str) -> dict[str, str]:
    return github_api_headers(token, accept=GITHUB_BINARY_ACCEPT)


GITHUB_TOKEN_HOSTS = frozenset({"api.github.com", "github.com"})


def headers_for_source(source: str, headers: dict[str, str] | None) -> dict[str, str] | None:
    """Return headers only for an https URL on GitHub itself.

    The GitHub headers carry the token. --release-manifest and --asset-base-url
    may name another host (a mirror), and a name that the GitHub release does
    not list falls back to that host, so the token must not follow it there.
    """
    if not headers:
        return headers
    parsed = urllib.parse.urlparse(source)
    try:
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme == "https" and parsed.hostname in GITHUB_TOKEN_HOSTS and port in (None, 443):
        return headers
    return None


class _StripAuthOnHostChange(urllib.request.HTTPRedirectHandler):
    """A GitHub token stays on the host that was asked. A redirect to another host drops it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is None:
            return None
        old = urllib.parse.urlparse(req.full_url)
        new = urllib.parse.urlparse(newurl)
        old_origin = (old.scheme.lower(), old.hostname, old.port)
        new_origin = (new.scheme.lower(), new.hostname, new.port)
        if old_origin != new_origin or new.scheme.lower() != "https":
            redirected.remove_header("Authorization")
        return redirected


# Keep urlopen as the call site so existing tests can replace it. The opener
# still drops Authorization when a redirect leaves the host that was asked.
urllib.request.install_opener(urllib.request.build_opener(_StripAuthOnHostChange))


def open_url(source: str, *, headers: dict[str, str] | None = None):
    headers = headers_for_source(source, headers)
    if headers:
        return urllib.request.urlopen(urllib.request.Request(source, headers=headers))
    return urllib.request.urlopen(source)


def load_json_source(source: str, *, headers: dict[str, str] | None = None) -> dict[str, Any]:
    if is_url(source):
        if headers and is_github_api_url(source):
            with tempfile.TemporaryDirectory(prefix="btx-agent-setup-json.") as tmpdir:
                downloaded = download_to_path(source, Path(tmpdir) / "payload.json", headers=headers)
                return json.loads(downloaded.read_text(encoding="utf-8"))
        try:
            with open_url(source, headers=headers) as handle:
                return json.load(handle)
        except (http.client.RemoteDisconnected, urllib.error.URLError, TimeoutError):
            if headers and is_github_api_url(source):
                with tempfile.TemporaryDirectory(prefix="btx-agent-setup-json.") as tmpdir:
                    downloaded = download_to_path(source, Path(tmpdir) / "payload.json", headers=headers)
                    return json.loads(downloaded.read_text(encoding="utf-8"))
            raise
    path = Path(source)
    return json.loads(path.read_text(encoding="utf-8"))


def default_release_manifest_source(
    repo: str | None,
    release_tag: str | None,
    manifest_name: str,
) -> str:
    if not repo or not release_tag:
        raise ValueError("either --release-manifest or both --repo and --release-tag are required")
    return f"https://github.com/{repo}/releases/download/{release_tag}/{manifest_name}"


def default_asset_base(source: str) -> str:
    if is_url(source):
        return source.rsplit("/", 1)[0]
    return str(Path(source).resolve().parent)


def manifest_file_name(value: Any, field: str) -> str:
    """Return a name from the release manifest that is safe to join to a directory.

    checksum_file, signature_file and release_tag are read before SHA256SUMS
    and its signature are checked, so whoever serves the manifest picks them.
    The archive and snapshot manifest names come from the manifest after the
    checksum check, but an unsigned release has SHA256SUMS from the same host.
    An absolute name, a ".." component or a Windows drive ("D:") would put
    the download outside the cache, or the install outside ~/.local/btx, so
    only a single plain path component is accepted. "%", "?" and "#" are
    refused as well, because the name is also appended to the asset URL.
    """
    if (
        not isinstance(value, str)
        or value in {"", ".", ".."}
        or value.strip() != value
        or any(ch in value for ch in ("/", "\\", ":", "\x00", "%", "?", "#"))
    ):
        raise ValueError(f"release manifest {field} must be a bare file name: {value!r}")
    return value


def resolve_asset_source(asset_base: str, asset_name: str) -> str:
    if is_url(asset_base):
        return asset_base.rstrip("/") + "/" + asset_name
    return str((Path(asset_base) / asset_name).resolve())


def parse_github_release_reference(
    *,
    repo: str | None,
    release_tag: str | None,
    source: str,
) -> tuple[str, str] | None:
    if repo and release_tag:
        return repo, release_tag
    if not is_url(source):
        return None
    parsed = urllib.parse.urlparse(source)
    if parsed.scheme != "https" or parsed.netloc != "github.com":
        return None
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) < 6 or parts[2:4] != ["releases", "download"]:
        return None
    owner, repo_name = parts[0], parts[1]
    return f"{owner}/{repo_name}", parts[4]


def github_release_asset_urls(repo: str, release_tag: str, token: str) -> dict[str, str]:
    release = load_json_source(
        f"{GITHUB_API_BASE}/repos/{repo}/releases/tags/{urllib.parse.quote(release_tag, safe='')}",
        headers=github_api_headers(token, accept=GITHUB_JSON_ACCEPT),
    )
    assets = release.get("assets", [])
    if not isinstance(assets, list):
        raise TypeError("GitHub release assets must be an array")
    resolved: dict[str, str] = {}
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        name = asset.get("name")
        url = asset.get("url")
        if isinstance(name, str) and isinstance(url, str) and url:
            resolved[name] = url
    return resolved


def is_github_release_asset_api_url(source: str) -> bool:
    return source.startswith(f"{GITHUB_API_BASE}/repos/") and "/releases/assets/" in source


def is_github_api_url(source: str) -> bool:
    return source.startswith(f"{GITHUB_API_BASE}/")


def curl_header_config(headers: dict[str, str]) -> str:
    # Headers go to curl on stdin so the token never appears in its command
    # line, where other local users can read it.
    lines = []
    for header_name, header_value in headers.items():
        header = f"{header_name}: {header_value}"
        if any(character in header for character in ("\r", "\n", "\x00", '"', "\\")):
            raise ValueError("HTTP header contains characters unsafe for curl config input")
        lines.append(f'header = "{header}"\n')
    return "".join(lines)


def download_with_curl(source: str, destination: Path, headers: dict[str, str]) -> Path:
    curl_bin = shutil.which("curl")
    if curl_bin is None:
        raise RuntimeError(
            "curl is required to download GitHub API resources when the Python HTTP client cannot"
        )
    destination.parent.mkdir(parents=True, exist_ok=True)
    temp_destination = destination.with_suffix(destination.suffix + ".part")
    config = curl_header_config(headers)
    command = [
        curl_bin,
        "--config",
        "-",
        "--fail",
        "--location",
        "--silent",
        "--show-error",
        "--output",
        str(temp_destination),
        source,
    ]
    try:
        subprocess.run(command, check=True, input=config, text=True)
        temp_destination.replace(destination)
    finally:
        temp_destination.unlink(missing_ok=True)
    return destination


def download_to_path(source: str, destination: Path, *, headers: dict[str, str] | None = None) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    if is_url(source):
        try:
            with open_url(source, headers=headers) as response, destination.open("wb") as handle:
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    handle.write(chunk)
        except (http.client.RemoteDisconnected, urllib.error.URLError, TimeoutError):
            if headers and is_github_api_url(source):
                return download_with_curl(source, destination, headers)
            raise
    else:
        shutil.copy2(Path(source), destination)
    return destination


def download_and_verify_asset(
    source: str,
    destination: Path,
    expected_sha256: str | None,
    *,
    headers: dict[str, str] | None = None,
) -> Path:
    if not expected_sha256:
        raise ValueError(f"SHA256 is required for {destination.name}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".btx-download-", dir=destination.parent) as staging_dir:
        staged = Path(staging_dir) / destination.name
        download_to_path(source, staged, headers=headers)
        actual = sha256_file(staged)
        if actual.lower() != expected_sha256.lower():
            raise ValueError(
                f"SHA256 mismatch for {destination.name}: expected {expected_sha256}, got {actual}"
            )
        staged.replace(destination)
    return destination


def parse_checksum_file(path: Path) -> dict[str, str]:
    checksums: dict[str, str] = {}
    for line_number, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"Invalid checksum line {line_number} in {path}")
        digest, asset_name = parts
        digest = digest.lower()
        asset_name = asset_name.lstrip("*")
        if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
            raise ValueError(f"Invalid SHA256 digest on line {line_number} in {path}")
        if asset_name in checksums and checksums[asset_name] != digest:
            raise ValueError(f"Conflicting checksum entries for {asset_name} in {path}")
        checksums[asset_name] = digest
    return checksums


def verify_checksum_signature(checksum_path: Path, signature_path: Path, gpg_bin: str) -> None:
    result = subprocess.run(
        [gpg_bin, "--verify", str(signature_path), str(checksum_path)],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        message = result.stderr.strip() or result.stdout.strip() or "gpg --verify failed"
        raise RuntimeError(f"Checksum signature verification failed for {signature_path.name}: {message}")


def verified_asset_sha256(
    asset_name: str,
    asset_metadata: dict[str, Any] | None,
    checksums: dict[str, str],
) -> str:
    checksum_sha256 = checksums.get(asset_name)
    if checksum_sha256 is None:
        raise KeyError(f"{asset_name} is missing from SHA256SUMS")
    manifest_sha256 = None
    if isinstance(asset_metadata, dict):
        raw_manifest_sha256 = asset_metadata.get("sha256")
        if isinstance(raw_manifest_sha256, str) and raw_manifest_sha256:
            manifest_sha256 = raw_manifest_sha256.lower()
    if manifest_sha256 is not None and manifest_sha256 != checksum_sha256:
        raise ValueError(
            f"Checksum mismatch between release manifest and SHA256SUMS for {asset_name}: "
            f"{manifest_sha256} != {checksum_sha256}"
        )
    return checksum_sha256


def asset_index(manifest: dict[str, Any]) -> dict[str, dict[str, Any]]:
    assets = manifest.get("assets", [])
    if not isinstance(assets, list):
        raise TypeError("release manifest assets must be an array")
    return {
        asset["name"]: asset
        for asset in assets
        if isinstance(asset, dict) and isinstance(asset.get("name"), str)
    }


def resolve_platform_asset(manifest: dict[str, Any], platform_id: str) -> dict[str, Any]:
    platform_assets = manifest.get("platform_assets")
    if not isinstance(platform_assets, dict):
        raise KeyError("release manifest does not contain platform_assets")
    asset = platform_assets.get(platform_id)
    if not isinstance(asset, dict):
        raise KeyError(f"release manifest does not contain a platform asset for {platform_id}")
    return asset


def ensure_safe_extract_path(destination_root: Path, member_name: str) -> None:
    member_path = Path(member_name)
    if member_path.is_absolute() or ".." in member_path.parts:
        raise ValueError(f"archive contains unsafe path: {member_name}")
    resolved_root = destination_root.resolve()
    resolved_target = (destination_root / member_path).resolve()
    if resolved_target != resolved_root and resolved_root not in resolved_target.parents:
        raise ValueError(f"archive contains unsafe path: {member_name}")


def extract_archive(archive_path: Path, install_dir: Path) -> None:
    install_dir.mkdir(parents=True, exist_ok=True)
    suffix = archive_path.name.lower()
    if suffix.endswith((".tar.gz", ".tgz", ".tar.xz", ".tar.bz2")):
        with tarfile.open(archive_path, "r:*") as archive:
            regular = set()
            for member in archive.getmembers():
                ensure_safe_extract_path(install_dir, member.name)
                if member.issym():
                    raise ValueError(f"archive contains unsupported link entry: {member.name}")
                if member.islnk():
                    # The packager hard-links libexec/btx-guardd to btx-guardd.real (Linux and macOS).
                    # Accept a hard link only when it names a regular file earlier in the archive.
                    if posixpath.normpath(member.linkname) not in regular:
                        raise ValueError(f"archive contains unsupported link entry: {member.name}")
                    ensure_safe_extract_path(install_dir, member.linkname)
                elif member.isfile():
                    regular.add(posixpath.normpath(member.name))
                elif not member.isdir():
                    raise ValueError(f"archive contains unsupported special entry: {member.name}")
            archive.extractall(install_dir)
        return
    if suffix.endswith(".zip"):
        with zipfile.ZipFile(archive_path) as archive:
            for member in archive.infolist():
                ensure_safe_extract_path(install_dir, member.filename)
                mode = (member.external_attr >> 16) & 0o170000
                if member.is_dir() or mode in (0, 0o040000, 0o100000):
                    continue
                raise ValueError(f"archive contains unsupported special entry: {member.filename}")
            archive.extractall(install_dir)
        return
    raise ValueError(f"unsupported archive format: {archive_path.name}")


def adhoc_codesign_macos_binaries(
    install_dir: Path, *, required: tuple[Path, ...] = (),
) -> None:
    """On macOS, ad-hoc sign extracted binaries to prevent SIGKILL on launch.

    The published BTX release archives for darwin contain unsigned Mach-O
    binaries. Modern macOS (Gatekeeper / amfid) rejects unsigned third-party
    executables with SIGKILL on launch — typically with no useful error
    surfaced to the caller, just an exit code 137 (signal 9).

    Ad-hoc signing (``codesign --sign -``) attaches a self-signed signature
    that satisfies macOS's "must have *some* signature" check without needing
    a Developer ID certificate. This is a workaround until the release pipeline
    signs the binaries with a real Developer ID certificate (and ideally
    notarizes the bundle).

    Only runs on darwin; no-op on other platforms. If ``codesign`` is not on
    PATH, prints a warning and continues so the rest of the install still
    proceeds; the binaries may then need manual signing before they will run.
    """
    if sys.platform != "darwin":
        return

    codesign = shutil.which("codesign")
    if not codesign:
        print(
            "warning: codesign not found on PATH; macOS may SIGKILL the "
            "extracted unsigned binaries on launch. Install Xcode Command "
            "Line Tools (`xcode-select --install`) and re-run, or sign "
            "manually with `codesign --force --deep --sign - <binary>`.",
            file=sys.stderr,
        )
        return

    candidate_dirs = [
        path
        for path in install_dir.rglob("*")
        if path.is_dir() and path.name in {"bin", "libexec"}
    ]
    signed_count = 0
    failed: list[str] = []
    failed_required: list[str] = []
    candidates = set(required)
    for candidate_dir in sorted(candidate_dirs):
        candidates.update(candidate_dir.iterdir())
    for entry in sorted(candidates):
        if not entry.is_file() or not os.access(entry, os.X_OK):
            continue
        try:
            subprocess.run(
                [codesign, "--force", "--deep", "--sign", "-", str(entry)],
                check=True,
                capture_output=True,
                text=True,
            )
            signed_count += 1
        except subprocess.CalledProcessError as exc:
            problem = f"{entry.name}: {(exc.stderr or '').strip() or exc}"
            failed.append(problem)
            if entry in required:
                failed_required.append(problem)

    if signed_count:
        suffix = f" ({len(failed)} failures)" if failed else ""
        print(
            f"darwin: ad-hoc signed {signed_count} extracted binaries{suffix}",
            file=sys.stderr,
        )
    for failure in failed:
        print(f"warning: codesign failed for {failure}", file=sys.stderr)
    if failed_required:
        raise RuntimeError(f"could not sign required macOS binaries: {'; '.join(failed_required)}")


def install_archive(
    archive_path: Path, install_dir: Path, *, force: bool, prepare_macos: bool = False,
) -> tuple[Path, Path]:
    parent_dir = install_dir.parent
    parent_dir.mkdir(parents=True, exist_ok=True)
    def check_destination() -> bool:
        if install_dir.is_symlink():
            raise ValueError(f"Install path must not be a symlink: {install_dir}")
        if not install_dir.exists():
            return False
        if not install_dir.is_dir():
            raise NotADirectoryError(f"Install path is not a directory: {install_dir}")
        if any(install_dir.iterdir()) and not force:
            raise FileExistsError(
                f"Install directory is not empty: {install_dir} (pass --force to replace it)"
            )
        return True

    check_destination()
    workspace = Path(tempfile.mkdtemp(prefix=install_dir.name + ".", dir=str(parent_dir)))
    staged = workspace / "replacement"
    previous = workspace / "previous"
    try:
        extract_archive(archive_path, staged)
        daemon = find_binary(staged, ("btxd", "btxd.exe")).relative_to(staged)
        cli = find_binary(staged, ("btx-cli", "btx-cli.exe")).relative_to(staged)
        for launcher in (daemon, cli):
            if os.name == "posix" and launcher.suffix != ".exe" and not os.access(staged / launcher, os.X_OK):
                raise PermissionError(f"Staged launcher is not executable: {launcher}")
        if prepare_macos and sys.platform == "darwin":
            required = []
            for launcher in (daemon, cli):
                real = staged / launcher.parent.parent / "libexec" / f"{launcher.name}.real"
                if launcher.parent.name == "bin" and real.is_file() and os.access(real, os.X_OK):
                    required.append(real)
                else:
                    required.append(staged / launcher)
            adhoc_codesign_macos_binaries(staged, required=tuple(required))
        if check_destination():
            install_dir.replace(previous)
        staged.replace(install_dir)
    except BaseException:
        # If restoration fails, leave the previous installation in the workspace.
        if previous.exists():
            previous.replace(install_dir)
        shutil.rmtree(workspace, ignore_errors=True)
        raise
    shutil.rmtree(workspace)
    return install_dir / daemon, install_dir / cli


def find_binary(install_dir: Path, names: tuple[str, ...]) -> Path:
    for name in names:
        matches = sorted(path for path in install_dir.rglob(name) if path.is_file())
        if matches:
            return matches[0]
    raise FileNotFoundError(f"could not find any of {', '.join(names)} under {install_dir}")


def absolute_path(value: str | Path) -> Path:
    """Make an operator path cwd-independent without resolving symlinks."""
    return Path(os.path.abspath(Path(value).expanduser()))


def path_is_within(path: Path, parent: Path) -> bool:
    if path.is_relative_to(parent):
        return True
    # Compare existing ancestors by filesystem identity. Their spelling can
    # differ on a case-insensitive volume even after resolving symlinks.
    try:
        parent_state = parent.stat()
    except (FileNotFoundError, NotADirectoryError):
        return False
    for candidate in (path, *path.parents):
        try:
            if os.path.samestat(candidate.stat(), parent_state):
                return True
        except (FileNotFoundError, NotADirectoryError):
            continue
    return False


def find_faststart_script(install_dir: Path, btxd_path: Path) -> Path:
    """Find btx-faststart.py for --preset.

    A copy next to this setup script is used when it is present. Otherwise
    the script is taken from beside the installed binaries (including
    contrib/faststart shipped in the release tree) or from PATH. A
    script-only copy of this installer can bootstrap from the archive or
    from PATH without a sibling btx-faststart.py.
    """
    beside_script = SCRIPT_DIR / "btx-faststart.py"
    if beside_script.is_file():
        return beside_script

    candidates = [
        btxd_path.parent / "btx-faststart.py",
        btxd_path.parent.parent / "contrib" / "faststart" / "btx-faststart.py",
        install_dir / "contrib" / "faststart" / "btx-faststart.py",
    ]
    seen: set[Path] = set()
    for candidate in candidates:
        try:
            key = candidate.resolve()
        except OSError:
            key = candidate
        if key in seen:
            continue
        seen.add(key)
        if candidate.is_file():
            return candidate

    if install_dir.is_dir():
        packaged = sorted(path for path in install_dir.rglob("btx-faststart.py") if path.is_file())
        if packaged:
            return packaged[0]

    on_path = shutil.which("btx-faststart.py")
    if on_path:
        return Path(on_path)

    raise FileNotFoundError(
        "could not find btx-faststart.py beside this script, on PATH, or next to the installed binaries"
    )


def find_mining_helper_dir(install_dir: Path, btxd_path: Path) -> Path | None:
    """Prefer a start/stop pair bundled with the selected daemon."""
    for directory in (
        btxd_path.parent.parent / "contrib" / "mining",
        install_dir / "contrib" / "mining",
        SCRIPT_DIR.parent / "mining",
    ):
        if (directory / "start-live-mining.sh").is_file() and (directory / "stop-live-mining.sh").is_file():
            return directory
    return None


def run_logged_subprocess(cmd: list[str], *, json_mode: bool) -> None:
    if not json_mode:
        subprocess.run(cmd, check=True)
        return

    try:
        result = subprocess.run(cmd, check=True, capture_output=True, text=True)
    except subprocess.CalledProcessError as exc:
        if exc.stdout:
            print(exc.stdout, end="", file=sys.stderr)
        if exc.stderr:
            print(exc.stderr, end="", file=sys.stderr)
        raise

    if result.stdout:
        print(result.stdout, end="", file=sys.stderr)
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr)


def wait_for_mining_sync(
    cli_cmd: list[str],
    *,
    timeout_secs: int = MINING_SYNC_WAIT_SECS,
    poll_secs: float = 1.0,
) -> None:
    """Wait until the bootstrapped daemon has caught up before mining starts."""
    deadline = time.monotonic() + timeout_secs
    while True:
        result = subprocess.run(
            [*cli_cmd, "getblockchaininfo"],
            check=True,
            capture_output=True,
            text=True,
        )
        chain_info = json.loads(result.stdout)
        blocks = int(chain_info["blocks"])
        headers = int(chain_info["headers"])
        initial_block_download = bool(chain_info["initialblockdownload"])
        if blocks >= headers and not initial_block_download:
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(
                "timed out waiting for mining readiness "
                f"(blocks={blocks} headers={headers} initialblockdownload={initial_block_download})"
            )
        time.sleep(min(poll_secs, remaining))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--release-manifest",
        help="Path or URL to btx-release-manifest.json. If omitted, derive it from --repo/--release-tag.",
    )
    parser.add_argument("--repo", help="GitHub repository in owner/name form.")
    parser.add_argument("--release-tag", help="Release tag used in the GitHub Releases download URL.")
    parser.add_argument(
        "--manifest-name",
        default=DEFAULT_RELEASE_MANIFEST_NAME,
        help=f"Release manifest asset name (default: {DEFAULT_RELEASE_MANIFEST_NAME}).",
    )
    parser.add_argument(
        "--asset-base-url",
        help="Override the base URL or directory used to resolve asset names from the release manifest.",
    )
    parser.add_argument("--platform", help="Override detected platform id, for example linux-x86_64 or linux-x86_64-cuda12.")
    parser.add_argument(
        "--install-dir",
        help="Directory where the BTX archive will be extracted. Defaults to ~/.local/btx/<tag>/<platform>.",
    )
    parser.add_argument(
        "--cache-dir",
        help="Directory used to cache downloaded assets. Defaults to a sibling path next to install_dir.",
    )
    parser.add_argument(
        "--gpg",
        default="gpg",
        help="GPG binary used to verify SHA256SUMS.asc when present (default: gpg).",
    )
    parser.add_argument(
        "--allow-unsigned-release",
        action="store_true",
        help="Allow remote release manifests that do not advertise SHA256SUMS.asc.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Replace an existing non-empty install directory.",
    )
    parser.add_argument(
        "--preset",
        choices=("miner", "service"),
        help="If set, run btx-faststart.py after install with the chosen preset.",
    )
    parser.add_argument("--chain", default="main", help="BTX chain name for optional bootstrap.")
    parser.add_argument(
        "--datadir",
        default=str(Path.home() / ".btx"),
        help="BTX data directory for optional bootstrap (default: ~/.btx).",
    )
    parser.add_argument(
        "--matmul-service-challenge-file",
        help="Optional shared file path for service challenge redemption state during bootstrap.",
    )
    parser.add_argument("--follow", action="store_true", help="Keep watching getchainstates after bootstrap completes.")
    parser.add_argument(
        "--keep-snapshot",
        dest="keep_snapshot",
        action="store_true",
        default=True,
        help="Keep the downloaded snapshot after loadtxoutset (default).",
    )
    parser.add_argument(
        "--discard-snapshot",
        dest="keep_snapshot",
        action="store_false",
        help="Delete the downloaded snapshot after a confirmed loadtxoutset.",
    )
    parser.add_argument("--no-start-daemon", action="store_true", help="Pass through to btx-faststart.py.")
    parser.add_argument("--daemon-arg", action="append", default=[], help="Extra argument passed to btxd during bootstrap.")
    parser.add_argument("--cli-arg", action="append", default=[], help="Extra argument passed to btx-cli during bootstrap.")
    parser.add_argument(
        "--start-mining",
        action="store_true",
        help="After a successful --preset=miner bootstrap, start the live-mining supervisor.",
    )
    parser.add_argument(
        "--mining-wallet",
        default="miner",
        help="Wallet used by --start-mining (default: miner).",
    )
    parser.add_argument(
        "--mining-results-dir",
        help="Mining supervisor state/log directory (default: <datadir>/mining-ops).",
    )
    parser.add_argument(
        "--mining-arg",
        action="append",
        default=[],
        help="Approved extra argument passed to start-live-mining.sh; repeat as needed.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print a machine-readable JSON summary; bootstrap progress is written to stderr.",
    )
    return parser


def main(argv: list[str]) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.start_mining and args.preset != "miner":
        parser.error("--start-mining requires --preset=miner")
    if args.start_mining and args.no_start_daemon:
        parser.error("--start-mining cannot be combined with --no-start-daemon")
    if args.start_mining and args.follow:
        parser.error("--start-mining cannot be combined with --follow because bootstrap would not return")
    if (args.mining_wallet != "miner" or args.mining_results_dir or args.mining_arg) and args.preset != "miner":
        parser.error("--mining-wallet, --mining-results-dir, and --mining-arg require --preset=miner")
    if not args.mining_wallet:
        parser.error("--mining-wallet cannot be empty")
    if args.mining_results_dir is not None and not args.mining_results_dir:
        parser.error("--mining-results-dir cannot be empty")

    managed_mining_args = ("--datadir", "--conf", "--chain", "--cli", "--daemon", "--wallet", "--results-dir")
    value_mining_args = {
        "--backend",
        "--bootstrap-peers",
        "--gpu-inputs",
        "--max-backend-fallbacks",
        "--node-pidfile",
        "--require-backend",
        "--rpcport",
        "--should-mine-command",
        "--sleep",
    }
    flag_mining_args = {"--no-default-bootstrap-peers"}
    validated_mining_args: list[str] = []
    for mining_arg in args.mining_arg:
        if any(mining_arg == option or mining_arg.startswith(f"{option}=") for option in managed_mining_args):
            parser.error(
                f"--mining-arg cannot override installer-managed option {mining_arg.split('=', 1)[0]}"
            )
        option, separator, value = mining_arg.partition("=")
        if option in flag_mining_args and not separator:
            validated_mining_args.append(mining_arg)
            continue
        if option not in value_mining_args or not separator or not value:
            parser.error(f"--mining-arg does not permit {option or mining_arg}")
        if option == "--node-pidfile":
            value = str(absolute_path(value))
        validated_mining_args.append(f"{option}={value}")

    manifest_reference_source = args.release_manifest or default_release_manifest_source(
        args.repo,
        args.release_tag,
        args.manifest_name,
    )
    github_token = github_token_from_env()
    github_asset_urls: dict[str, str] = {}
    github_asset_headers: dict[str, str] | None = None
    github_release_reference = parse_github_release_reference(
        repo=args.repo,
        release_tag=args.release_tag,
        source=manifest_reference_source,
    )
    manifest_source = manifest_reference_source
    manifest_filename = Path(urllib.parse.urlparse(manifest_reference_source).path).name or args.manifest_name
    if github_token and github_release_reference is not None:
        github_asset_urls = github_release_asset_urls(
            github_release_reference[0],
            github_release_reference[1],
            github_token,
        )
        manifest_source = github_asset_urls.get(manifest_filename, manifest_source)
        github_asset_headers = github_download_headers(github_token)
    manifest = load_json_source(manifest_source, headers=github_asset_headers)
    platform_id = args.platform or detect_platform_id()
    release_tag = args.release_tag or manifest.get("release_tag") or "current"
    if not args.release_tag and manifest.get("release_tag"):
        manifest_file_name(release_tag, "release_tag")
    install_dir = absolute_path(
        Path(args.install_dir).expanduser()
        if args.install_dir
        else Path.home() / ".local" / "btx" / str(release_tag) / platform_id
    )
    datadir = absolute_path(args.datadir)
    if args.force and (path_is_within(datadir, install_dir)
                       or path_is_within(datadir.resolve(), install_dir.resolve())):
        parser.error("--datadir must be outside --install-dir when using --force")
    cache_dir = absolute_path(
        Path(args.cache_dir).expanduser()
        if args.cache_dir
        else install_dir.parent / f"{install_dir.name}-agent-setup-cache"
    )
    asset_base = args.asset_base_url or default_asset_base(manifest_reference_source)
    def resolved_asset_source(asset_name: str) -> str:
        return github_asset_urls.get(asset_name, resolve_asset_source(asset_base, asset_name))
    checksum_name = manifest_file_name(
        manifest.get("checksum_file") or DEFAULT_CHECKSUM_FILE_NAME,
        "checksum_file",
    )
    checksum_path = download_to_path(
        resolved_asset_source(checksum_name),
        cache_dir / checksum_name,
        headers=github_asset_headers,
    )
    checksums = parse_checksum_file(checksum_path)
    manifest_sha256 = checksums.get(manifest_filename)
    if not manifest_sha256:
        raise KeyError(f"{manifest_filename} is missing from SHA256SUMS")
    manifest_path = download_and_verify_asset(
        manifest_source,
        cache_dir / manifest_filename,
        manifest_sha256,
        headers=github_asset_headers,
    )
    signature_name = manifest.get("signature_file")
    if signature_name:
        manifest_file_name(signature_name, "signature_file")
        signature_path = download_to_path(
            resolved_asset_source(signature_name),
            cache_dir / signature_name,
            headers=github_asset_headers,
        )
        verify_checksum_signature(checksum_path, signature_path, args.gpg)
    elif is_url(manifest_reference_source) and not args.allow_unsigned_release:
        raise KeyError(
            "release manifest does not advertise signature_file; refusing unsigned remote release "
            "(pass --allow-unsigned-release to override)"
        )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    archive_info = resolve_platform_asset(manifest, platform_id)
    archive_name = manifest_file_name(archive_info["asset_name"], "asset_name")
    snapshot_manifest_name = manifest.get("snapshot_manifest")
    if snapshot_manifest_name:
        manifest_file_name(snapshot_manifest_name, "snapshot_manifest")
    if args.preset and not snapshot_manifest_name:
        raise KeyError("release manifest does not advertise snapshot_manifest; cannot bootstrap with --preset")

    assets = asset_index(manifest)
    archive_asset = assets.get(archive_name, {})
    archive_sha256 = verified_asset_sha256(archive_name, archive_asset, checksums)
    archive_source = resolved_asset_source(archive_name)
    archive_path = download_and_verify_asset(
        archive_source,
        cache_dir / archive_name,
        archive_sha256,
        headers=github_asset_headers,
    )
    snapshot_manifest_path: Path | None = None
    if snapshot_manifest_name:
        snapshot_manifest_asset = assets.get(snapshot_manifest_name, {})
        snapshot_manifest_path = download_and_verify_asset(
            resolved_asset_source(snapshot_manifest_name),
            cache_dir / snapshot_manifest_name,
            verified_asset_sha256(snapshot_manifest_name, snapshot_manifest_asset, checksums),
            headers=github_asset_headers,
        )

    macos_archive = platform_id.startswith("macos-")
    btxd_path, btx_cli_path = install_archive(
        archive_path, install_dir, force=args.force, prepare_macos=macos_archive,
    )
    if not macos_archive:
        adhoc_codesign_macos_binaries(install_dir)

    summary: dict[str, Any] = {
        "manifest_source": manifest_source,
        "asset_base": asset_base,
        "release_tag": release_tag,
        "platform_id": platform_id,
        "archive_asset": archive_name,
        "archive_format": archive_info.get("archive_format"),
        "install_dir": str(install_dir),
        "cache_dir": str(cache_dir),
        "btxd": str(btxd_path),
        "btx_cli": str(btx_cli_path),
        "snapshot_manifest": str(snapshot_manifest_path) if snapshot_manifest_path else None,
    }

    if args.preset:
        if snapshot_manifest_path is None:
            raise KeyError("verified snapshot manifest is required to bootstrap")
        faststart_conf = datadir / "faststart" / "faststart.conf"
        faststart_script = find_faststart_script(install_dir, btxd_path)
        faststart_cmd = [
            sys.executable,
            str(faststart_script),
            args.preset,
            f"--chain={args.chain}",
            f"--datadir={datadir}",
            f"--btxd={btxd_path}",
            f"--btx-cli={btx_cli_path}",
            f"--snapshot-manifest={snapshot_manifest_path}",
            f"--snapshot-asset-base={asset_base}",
        ]
        if args.matmul_service_challenge_file:
            faststart_cmd.append(
                f"--matmul-service-challenge-file={absolute_path(args.matmul_service_challenge_file)}"
            )
        if args.follow:
            faststart_cmd.append("--follow")
        if args.keep_snapshot:
            faststart_cmd.append("--keep-snapshot")
        else:
            faststart_cmd.append("--discard-snapshot")
        if args.no_start_daemon:
            faststart_cmd.append("--no-start-daemon")
        faststart_cmd.extend(f"--daemon-arg={value}" for value in args.daemon_arg)
        faststart_cmd.extend(f"--cli-arg={value}" for value in args.cli_arg)
        summary["preset"] = args.preset
        summary["datadir"] = str(datadir)
        summary["faststart_conf"] = str(faststart_conf)
        summary["faststart_command"] = faststart_cmd
        if args.preset == "miner":
            mining_helper_dir = find_mining_helper_dir(install_dir, btxd_path)
            if args.start_mining and mining_helper_dir is None:
                raise FileNotFoundError(
                    "Could not find a matching start-live-mining.sh and stop-live-mining.sh pair "
                    "in the installation or the installer checkout"
                )
            results_dir = absolute_path(
                Path(args.mining_results_dir).expanduser()
                if args.mining_results_dir
                else datadir / "mining-ops"
            )
            summary["mining_results_dir"] = str(results_dir)
            if mining_helper_dir is not None:
                summary["start_live_mining_command"] = [
                    str(mining_helper_dir / "start-live-mining.sh"),
                    f"--datadir={datadir}",
                    f"--conf={faststart_conf}",
                    f"--chain={args.chain}",
                    f"--cli={btx_cli_path}",
                    f"--daemon={btxd_path}",
                    f"--wallet={args.mining_wallet}",
                    f"--results-dir={results_dir}",
                    *validated_mining_args,
                ]
                summary["stop_live_mining_command"] = [
                    str(mining_helper_dir / "stop-live-mining.sh"),
                    f"--results-dir={results_dir}",
                ]
        run_logged_subprocess(faststart_cmd, json_mode=args.json)
        if args.start_mining:
            mining_sync_cmd = [
                str(btx_cli_path),
                f"-datadir={datadir}",
                f"-conf={faststart_conf}",
                f"-chain={args.chain}",
                "-rpcclienttimeout=30",
            ]
            mining_sync_cmd.extend(
                mining_arg.replace("--rpcport=", "-rpcport=", 1)
                for mining_arg in validated_mining_args
                if mining_arg.startswith("--rpcport=")
            )
            wait_for_mining_sync(mining_sync_cmd)
            summary["mining_sync_ready"] = True
            run_logged_subprocess(summary["start_live_mining_command"], json_mode=args.json)
            summary["mining_started"] = True

    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"installed {archive_name} to {install_dir}")
        print(f"btxd: {btxd_path}")
        print(f"btx-cli: {btx_cli_path}")
        if snapshot_manifest_path is not None:
            print(f"snapshot manifest: {snapshot_manifest_path}")
        if args.preset:
            print(f"bootstrapped preset: {args.preset}")
        if args.start_mining:
            print("started live mining supervisor")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
