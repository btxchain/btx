#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Bootstrap a BTX node from a published snapshot and watch chainstate sync.

This script is intentionally practical rather than magical: it can either take
an explicit snapshot URL, or resolve one from a small JSON manifest keyed by
chain name. The manifest model is meant to let release operators publish a
single "matching snapshot" pointer for each supported network without baking
download locations into the binary tree.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any
import urllib.parse
import urllib.request


SCRIPT_DIR = Path(__file__).resolve().parent
GITHUB_TOKEN_ENV_VARS = ("BTX_GITHUB_TOKEN", "GITHUB_TOKEN", "GH_TOKEN")
GITHUB_API_BASE = "https://api.github.com"
GITHUB_JSON_ACCEPT = "application/vnd.github+json"
GITHUB_BINARY_ACCEPT = "application/octet-stream"
DAEMON_STOP_WAIT_SECS = 60

PRESET_CONF = {
    "miner": [
        "server=1",
        "listen=1",
        "rpcbind=127.0.0.1",
        "rpcallowip=127.0.0.1",
        "dnsseed=1",
        "fixedseeds=1",
        "addnode=node.btx.dev:19335",
        "addnode=node.btxchain.org:19335",
        "addnode=node.btx.tools:19335",
        "# DNS/addnode is peer introduction, not attestation authority.",
        "# Do not load a signer WIF on a miner.",
        "prune=4096",
        "blockfilterindex=1",
        "# keep shielded commitment index on disk (faster restart; default).",
        "retainshieldedcommitmentindex=1",
        "# chain guard reports mining risk and self-heals peers; it does not stop work.",
        "miningchainguard=1",
        "miningminoutboundpeers=0",
        "miningminsyncedoutboundpeers=0",
        "miningmaxheaderlag=8",
    ],
    "service": [
        "server=1",
        "listen=1",
        "rpcbind=127.0.0.1",
        "rpcallowip=127.0.0.1",
        "dnsseed=1",
        "fixedseeds=1",
        "addnode=node.btx.dev:19335",
        "addnode=node.btxchain.org:19335",
        "addnode=node.btx.tools:19335",
        "prune=0",
        "txindex=1",
        "blockfilterindex=1",
        "# keep shielded commitment index on disk (faster restart; default).",
        "retainshieldedcommitmentindex=1",
    ],
}

MIRRORED_RPC_CONNECTION_ARGS = (
    "-rpcconnect",
    "-rpcport",
    "-rpcuser",
    "-rpcpassword",
    "-rpccookiefile",
)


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
        "User-Agent": "btx-faststart.py",
        "X-GitHub-Api-Version": "2022-11-28",
    }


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
    if headers:
        return urllib.request.urlopen(urllib.request.Request(source, headers=headers))
    return urllib.request.urlopen(source)


def parse_github_release_reference(source: str) -> tuple[str, str] | None:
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
            "curl is required to download GitHub release assets when the Python HTTP client cannot"
        )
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
        str(destination),
        source,
    ]
    subprocess.run(command, check=True, input=config, text=True)
    return destination


def github_release_headers(source: str) -> tuple[str, dict[str, str] | None]:
    token = github_token_from_env()
    release_reference = parse_github_release_reference(source)
    if token is None or release_reference is None:
        return source, None

    repo, release_tag = release_reference
    asset_name = Path(urllib.parse.urlparse(source).path).name
    resolved_url = github_release_asset_urls(repo, release_tag, token).get(asset_name, source)
    return resolved_url, github_api_headers(token, accept=GITHUB_BINARY_ACCEPT)


def load_json_source(source: str, *, headers: dict[str, str] | None = None) -> dict[str, Any]:
    if is_url(source):
        with open_url(source, headers=headers) as handle:
            return json.load(handle)

    path = Path(source)
    if not path.exists():
        raise FileNotFoundError(f"Snapshot manifest not found: {source}")
    return json.loads(path.read_text(encoding="utf-8"))


def resolve_manifest_entry(manifest: dict[str, Any], chain: str) -> dict[str, Any]:
    if manifest.get("chain") == chain and (
        manifest.get("url")
        or manifest.get("asset_url")
        or manifest.get("published_name")
        or manifest.get("filename")
    ):
        return manifest

    for key in ("snapshots", "chains", "entries"):
        if isinstance(manifest.get(key), dict):
            manifest = manifest[key]
            break
    entry = manifest.get(chain)
    if entry is None:
        raise KeyError(f"No snapshot entry found for chain '{chain}'")
    if not isinstance(entry, dict):
        raise TypeError(f"Snapshot manifest entry for '{chain}' must be a JSON object")
    return entry


def default_snapshot_manifest() -> Path:
    return SCRIPT_DIR / "snapshot-manifest.json"


def ensure_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)


def consensus_validation_lines(
    telemetry_pubkeys: list[str] | None = None,
    telemetry_threshold: int | None = None,
) -> list[str]:
    lines = [
        "# Default: this node ExactReplays. No attestor pin.",
        "# The network designates no canonical ExactReplay attestors.",
        "# Trusted-mirror is opt-in: --matmul-validation=trusted plus",
        "# --matmul-trusted-pubkey for attestors you independently trust",
        "# (prefer M≥2). Discover reachable attestors/archives via the",
        "# MATMUL_ATTESTATION_ARCHIVE / MATMUL_TRUSTED_MIRROR service flags.",
        "matmulvalidation=consensus",
    ]
    if telemetry_pubkeys:
        lines.append("# Optional telemetry pin (ExactReplay is unchanged).")
        for key in telemetry_pubkeys:
            lines.append(f"matmultrustedpubkey={key}")
        if telemetry_threshold is not None:
            lines.append(f"matmultrustedthreshold={telemetry_threshold}")
    return lines


def trusted_validation_lines(pubkeys: list[str], threshold: int) -> list[str]:
    lines = [
        "# Operator-supplied trusted-mirror pin (local trust).",
        "# The network designates no canonical ExactReplay attestors.",
        "matmulvalidation=trusted",
    ]
    for key in pubkeys:
        lines.append(f"matmultrustedpubkey={key}")
    lines.append(f"matmultrustedthreshold={threshold}")
    return lines


def write_preset_conf(
    workdir: Path,
    preset: str,
    chain: str,
    extra_lines: list[str] | None = None,
    *,
    matmul_validation: str = "consensus",
    trusted_pubkeys: list[str] | None = None,
    trusted_threshold: int | None = None,
) -> Path:
    conf_path = workdir / "faststart.conf"
    ensure_parent(conf_path)
    lines = [
        "# Generated by contrib/faststart/btx-faststart.py",
        f"# Preset: {preset}",
        "",
    ]
    if chain != "main":
        lines.append(f"[{chain}]")
    lines.extend(PRESET_CONF[preset])
    pubkeys = [key.strip() for key in (trusted_pubkeys or []) if key.strip()]
    if matmul_validation == "trusted":
        if not pubkeys:
            raise ValueError(
                "--matmul-validation=trusted requires at least one "
                "--matmul-trusted-pubkey (operator-chosen; this script ships "
                "no attestor set)."
            )
        threshold = trusted_threshold if trusted_threshold is not None else (2 if len(pubkeys) >= 2 else 1)
        lines.extend(trusted_validation_lines(pubkeys, threshold))
    else:
        lines.extend(consensus_validation_lines(pubkeys, trusted_threshold))
    if extra_lines:
        lines.extend(extra_lines)
    conf_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return conf_path


def chain_arg(chain: str) -> list[str]:
    return [] if chain == "main" else [f"-chain={chain}"]


def rpc_base_cmd(cli: str, datadir: Path, conf: Path, chain: str, extra_args: list[str]) -> list[str]:
    return [
        cli,
        f"-datadir={datadir}",
        f"-conf={conf}",
        *chain_arg(chain),
        "-rpcclienttimeout=0",
        *extra_args,
    ]


def daemon_cmd(daemon: str, datadir: Path, conf: Path, chain: str, extra_args: list[str]) -> list[str]:
    return [
        daemon,
        "-daemon",
        f"-datadir={datadir}",
        f"-conf={conf}",
        *chain_arg(chain),
        *extra_args,
    ]


def mirrored_cli_rpc_args(daemon_args: list[str]) -> list[str]:
    mirrored: list[str] = []
    for arg in daemon_args:
        for key in MIRRORED_RPC_CONNECTION_ARGS:
            if arg == key or arg.startswith(f"{key}="):
                mirrored.append(arg)
                break
    return mirrored


def run_quiet(cmd: list[str], *, stdout=None, stderr=None) -> None:
    subprocess.run(cmd, check=True, stdout=stdout, stderr=stderr, text=True)


def rpc_json(cmd: list[str], method: str, *params: str, timeout: float | None = None) -> dict[str, Any]:
    try:
        output = subprocess.check_output(
            [*cmd, method, *params], stderr=subprocess.STDOUT, text=True, timeout=timeout,
        )
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"{method} failed:\n{exc.output}") from exc
    return json.loads(output)


def verify_operator_trusted_pin(cli_cmd: list[str], pubkeys: list[str], threshold: int) -> None:
    """Confirm local RPC matches the operator-supplied pin (not a shipped set)."""
    status = rpc_json(cli_cmd, "getmatmultrustedstatus")
    have = {str(key).lower() for key in status.get("trusted_signer_pubkeys") or []}
    want = {key.lower() for key in pubkeys}
    if have != want:
        raise RuntimeError(
            "getmatmultrustedstatus.trusted_signer_pubkeys does not match the "
            f"operator-supplied pin {sorted(want)}; got {sorted(have)}. "
            "P2P seeds do not advertise keys — trusted-mirror is local trust."
        )
    have_threshold = int(status.get("threshold") or 0)
    if have_threshold != threshold:
        raise RuntimeError(
            "getmatmultrustedstatus.threshold does not match the operator-supplied "
            f"pin {threshold}; got {have_threshold}."
        )
    print(
        "operator attestor pin ok: configured="
        f"{status.get('configured')} threshold={have_threshold} "
        f"pubkeys={len(have)}"
    )


def rpc_is_ready(cli_cmd: list[str], timeout: float) -> bool:
    proc = subprocess.run(
        [*cli_cmd, "getblockcount"], stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, text=True, timeout=timeout,
    )
    return proc.returncode == 0


def wait_for_rpc_ready(cli_cmd: list[str], timeout_secs: int) -> None:
    deadline = time.monotonic() + timeout_secs
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            if rpc_is_ready(cli_cmd, remaining) and time.monotonic() < deadline:
                return
        except subprocess.TimeoutExpired:
            break
        time.sleep(min(1, max(0, deadline - time.monotonic())))
    raise TimeoutError("Timed out waiting for btxd RPC to become ready")


def stop_started_daemon(cli_cmd: list[str]) -> None:
    """Stop the btxd this script launched and tell the user how that ended."""

    def report(message: str) -> None:
        # A closed stderr must neither skip the stop nor hide the original error.
        with contextlib.suppress(OSError):
            print(message, file=sys.stderr)

    stop_cmd = [*cli_cmd, "stop"]
    deadline = time.monotonic() + DAEMON_STOP_WAIT_SECS
    try:
        report("stopping the btxd started by this script (press Ctrl-C to stop waiting)")
        while (remaining := deadline - time.monotonic()) > 0:
            result = subprocess.run(
                stop_cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=remaining,
            )
            if result.returncode == 0:
                report("btxd accepted the stop request and is shutting down")
                return
            # btxd refuses every RPC, stop included, until it has warmed up.
            time.sleep(min(1, max(0, deadline - time.monotonic())))
    except (OSError, subprocess.TimeoutExpired, KeyboardInterrupt):
        pass

    # Do not print an RPC password that was passed on the command line.
    hint = shlex.join(
        "-rpcpassword=<password>" if arg.lstrip("-").startswith("rpcpassword=") else arg
        for arg in stop_cmd
    )
    report(f"btxd did not confirm the stop and may still be running; stop it with: {hint}")


def reject_unsafe_snapshot_filename(filename: str) -> str:
    """Accept only a single path component.

    Absolute names and parent-directory components escape the faststart
    directory when joined, and they are rejected before download or replace.
    """
    if not isinstance(filename, str) or filename == "" or filename.strip() != filename:
        raise ValueError("Snapshot filename must be a non-empty bare name")
    if "/" in filename or "\\" in filename or "\x00" in filename or filename in {".", ".."}:
        raise ValueError(
            "Snapshot filename must not be absolute or contain parent-directory components: "
            f"{filename!r}"
        )
    path = Path(filename)
    if path.is_absolute() or path.parts != (filename,):
        raise ValueError(
            "Snapshot filename must not be absolute or contain parent-directory components: "
            f"{filename!r}"
        )
    return filename


def download_snapshot(url: str, destination: Path, expected_sha256: str | None, *, allow_missing_sha256: bool = False) -> Path:
    if not expected_sha256 and not allow_missing_sha256:
        raise ValueError(f"Snapshot SHA256 is required for {url}")
    reject_unsafe_snapshot_filename(destination.name)
    if any(part == ".." for part in destination.parts):
        raise ValueError(
            f"Snapshot destination must not contain parent-directory components: {destination}"
        )
    if expected_sha256 and not destination.is_symlink() and destination.is_file():
        try:
            cached_sha256 = sha256_file(destination)
        except OSError:
            cached_sha256 = None
        if cached_sha256 == expected_sha256.lower():
            print(f"reusing verified snapshot: {destination}")
            return destination

    print(f"downloading snapshot: {url}")
    ensure_parent(destination)
    tmp_fd, tmp_name = tempfile.mkstemp(prefix=destination.name + ".", suffix=".partial", dir=str(destination.parent))
    tmp_path = Path(tmp_name)
    os.close(tmp_fd)
    try:
        resolved_url, headers = github_release_headers(url)
        try:
            digest = hashlib.sha256()
            with open_url(resolved_url, headers=headers) as response, tmp_path.open("wb") as handle:
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    handle.write(chunk)
                    digest.update(chunk)
            actual_sha256 = digest.hexdigest()
        except (http.client.RemoteDisconnected, urllib.error.URLError, TimeoutError):
            if not headers or not is_github_release_asset_api_url(resolved_url):
                raise
            download_with_curl(resolved_url, tmp_path, headers)
            actual_sha256 = sha256_file(tmp_path)

        if expected_sha256 is not None and actual_sha256.lower() != expected_sha256.lower():
            raise ValueError(
                f"Snapshot SHA256 mismatch for {url}: expected {expected_sha256}, got {actual_sha256}"
            )
        tmp_path.replace(destination)
        print(f"snapshot saved to: {destination}")
        return destination
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def snapshot_from_args(args: argparse.Namespace) -> tuple[str, str | None, str, dict[str, Any]]:
    if args.snapshot_url:
        snapshot_url = args.snapshot_url
        snapshot_sha256 = args.snapshot_sha256
        snapshot_name = args.snapshot_name or Path(urllib.parse.urlparse(snapshot_url).path).name or "snapshot.dat"
        return snapshot_url, snapshot_sha256, reject_unsafe_snapshot_filename(snapshot_name), {}

    manifest_source = args.snapshot_manifest or os.environ.get("BTX_FASTSTART_SNAPSHOT_MANIFEST")
    if not manifest_source:
        manifest_source = str(default_snapshot_manifest())
    try:
        resolved_manifest_source, manifest_headers = github_release_headers(manifest_source)
        manifest = load_json_source(resolved_manifest_source, headers=manifest_headers)
    except FileNotFoundError as exc:
        if manifest_source == str(default_snapshot_manifest()) and not args.snapshot_manifest and not os.environ.get("BTX_FASTSTART_SNAPSHOT_MANIFEST"):
            raise FileNotFoundError(
                "No snapshot URL or manifest was provided. Pass --snapshot-url directly or create "
                f"{default_snapshot_manifest()} from contrib/faststart/snapshot-manifest.example.json."
            ) from exc
        raise
    entry = resolve_manifest_entry(manifest, args.chain)
    snapshot_url = entry.get("url") or entry.get("asset_url")
    snapshot_filename = entry.get("filename") or entry.get("published_name")
    if snapshot_filename:
        snapshot_filename = reject_unsafe_snapshot_filename(snapshot_filename)

    # If the manifest entry has a filename but no explicit url, derive the
    # url from the manifest's own source location + the filename. This
    # supports the published per-release flat manifest schema:
    #
    #     {"chain": "main", "filename": "snapshot.dat",
    #      "published_name": "snapshot.dat", "sha256": "...", ...}
    #
    # which is what btx-release-manifest.json siblings publish today and
    # what btx-agent-setup.py downloads to its cache. Without this fallback,
    # such a manifest crashes with 'Snapshot manifest entry for <chain> is
    # missing url' even though the snapshot file is sitting right next to
    # the manifest file.
    if not snapshot_url and snapshot_filename:
        if is_url(manifest_source):
            # Manifest fetched from a URL. The snapshot lives at the same
            # base. Strip the manifest filename, append the snapshot filename.
            manifest_base = manifest_source.rsplit("/", 1)[0]
            snapshot_url = f"{manifest_base}/{snapshot_filename}"
        else:
            # Local manifest file. Look for the snapshot in the same dir.
            manifest_path = Path(resolved_manifest_source)
            local_snapshot = manifest_path.parent / snapshot_filename
            if local_snapshot.exists():
                snapshot_url = local_snapshot.resolve().as_uri()
    # A verified local copy of a release manifest (btx-agent-setup cache) has
    # no sibling snapshot. The caller names the release asset base instead.
    asset_base = getattr(args, "snapshot_asset_base", None)
    if not snapshot_url and snapshot_filename and asset_base:
        if is_url(asset_base):
            snapshot_url = asset_base.rstrip("/") + "/" + snapshot_filename
        else:
            local_snapshot = Path(asset_base).expanduser().resolve() / snapshot_filename
            if local_snapshot.exists():
                snapshot_url = local_snapshot.as_uri()

    if not snapshot_url:
        raise KeyError(
            f"Snapshot manifest entry for '{args.chain}' is missing url "
            f"(and no sibling '{snapshot_filename}' was found alongside the manifest "
            f"at {resolved_manifest_source})"
            if snapshot_filename
            else f"Snapshot manifest entry for '{args.chain}' is missing url"
        )
    snapshot_sha256 = entry.get("sha256") or entry.get("snapshot_sha256")
    snapshot_name = reject_unsafe_snapshot_filename(
        snapshot_filename
        or Path(urllib.parse.urlparse(snapshot_url).path).name
        or "snapshot.dat"
    )
    return snapshot_url, snapshot_sha256, snapshot_name, entry


def require_snapshot_sha256(snapshot_url: str, snapshot_sha256: str | None, allow_missing: bool) -> None:
    if snapshot_sha256:
        return
    if allow_missing:
        print(
            f"warning: snapshot SHA256 not provided for {snapshot_url}; download was not authenticated",
            file=sys.stderr,
        )
        return
    raise KeyError(
        f"Snapshot metadata for {snapshot_url} is missing snapshot_sha256/sha256 "
        "(pass --allow-missing-snapshot-sha256 to override)"
    )


def validate_snapshot_receipt(load_result: dict[str, Any], manifest_entry: dict[str, Any]) -> None:
    expected_height = manifest_entry.get("height")
    if expected_height is None:
        return
    actual_height = load_result.get("base_height")
    if actual_height is None or int(actual_height) != int(expected_height):
        raise RuntimeError(
            f"Snapshot manifest height mismatch: expected base_height={expected_height}, got {actual_height}"
        )


def validate_snapshot_chainstates(chainstates_info: dict[str, Any], manifest_entry: dict[str, Any]) -> None:
    expected_blockhash = manifest_entry.get("blockhash")
    if expected_blockhash is None:
        return
    for state in chainstates_info.get("chainstates", []):
        snapshot_blockhash = state.get("snapshot_blockhash")
        if snapshot_blockhash is None:
            continue
        if str(snapshot_blockhash) != str(expected_blockhash):
            raise RuntimeError(
                f"Snapshot manifest blockhash mismatch: expected snapshot_blockhash={expected_blockhash}, "
                f"got {snapshot_blockhash}"
            )
        return
    raise RuntimeError(
        f"Snapshot manifest expected snapshot_blockhash={expected_blockhash}, "
        "but getchainstates did not report an active snapshot chainstate"
    )


def wait_for_direct_snapshot_header(cli_cmd: list[str], path: Path, timeout_secs: int) -> None:
    # SnapshotMetadata serializes magic, version, network magic, base hash,
    # then coin count. The daemon validates the snapshot itself on load.
    with path.open("rb") as snapshot:
        metadata = snapshot.read(51)
    if len(metadata) != 51 or metadata[:5] != b"utxo\xff":
        raise ValueError("Invalid UTXO snapshot metadata")
    version = int.from_bytes(metadata[5:7], "little")
    if version not in range(2, 10):
        raise ValueError(f"Unsupported UTXO snapshot version: {version}")
    base_hash = metadata[11:43][::-1].hex()

    deadline = time.monotonic() + timeout_secs
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            result = subprocess.run(
                [*cli_cmd, "getblockheader", base_hash],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=remaining,
            )
        except subprocess.TimeoutExpired:
            break
        if result.returncode == 0:
            return
        time.sleep(min(1, max(0, deadline - time.monotonic())))
    raise TimeoutError(f"Timed out waiting for snapshot anchor header to reach the node (blockhash={base_hash})")


def wait_for_snapshot_header(
    cli_cmd: list[str],
    manifest_entry: dict[str, Any],
    timeout_secs: int,
) -> None:
    expected_blockhash = manifest_entry.get("blockhash")
    expected_height = manifest_entry.get("height")
    if expected_blockhash is None and expected_height is None:
        return

    deadline = time.monotonic() + timeout_secs
    last_progress: str | None = None
    while (remaining := deadline - time.monotonic()) > 0:
        headers = None
        try:
            blockchaininfo = rpc_json(cli_cmd, "getblockchaininfo", timeout=remaining)
            headers = blockchaininfo.get("headers")
        except RuntimeError:
            pass
        except subprocess.TimeoutExpired:
            break

        if (remaining := deadline - time.monotonic()) <= 0:
            break
        if expected_blockhash is not None:
            try:
                proc = subprocess.run(
                    [*cli_cmd, "getblockheader", str(expected_blockhash)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    timeout=remaining,
                )
            except subprocess.TimeoutExpired:
                break
            if proc.returncode == 0 and time.monotonic() < deadline:
                return
        elif headers is not None and int(headers) >= int(expected_height):
            return

        if expected_height is not None:
            progress = f"headers={headers if headers is not None else 'unknown'}/{expected_height}"
            if progress != last_progress:
                print(f"waiting for snapshot anchor header: {progress}")
                last_progress = progress

        time.sleep(min(1, max(0, deadline - time.monotonic())))

    details = []
    if expected_height is not None:
        details.append(f"height={expected_height}")
    if expected_blockhash is not None:
        details.append(f"blockhash={expected_blockhash}")
    raise TimeoutError(
        "Timed out waiting for snapshot anchor header to reach the node "
        f"({' '.join(details)})"
    )


def snapshot_superseded_by_active_chain(
    cli_cmd: list[str],
    manifest_entry: dict[str, Any],
) -> bool:
    expected_height = manifest_entry.get("height")
    if expected_height is None:
        return False

    expected_blockhash = manifest_entry.get("blockhash")
    if expected_blockhash is not None:
        proc = subprocess.run(
            [*cli_cmd, "getblockhash", str(expected_height)],
            capture_output=True,
            text=True,
        )
        return proc.returncode == 0 and proc.stdout.strip().lower() == str(expected_blockhash).lower()

    proc = subprocess.run(
        [*cli_cmd, "getblockcount"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return False
    try:
        return int(proc.stdout.strip()) >= int(expected_height)
    except ValueError:
        return False


def format_chainstate(state: dict[str, Any], index: int) -> str:
    bits = [
        f"idx={index}",
        f"blocks={state.get('blocks', 'unknown')}",
        f"validated={state.get('validated', 'unknown')}",
    ]
    snapshot_blockhash = state.get("snapshot_blockhash")
    if snapshot_blockhash:
        bits.append(f"snapshot_blockhash={snapshot_blockhash}")
    bestblock = state.get("best_block_hash") or state.get("bestblock")
    if bestblock:
        bits.append(f"best_block={bestblock}")
    return " ".join(bits)


def is_complete(chainstates: list[dict[str, Any]]) -> bool:
    # A fully validated snapshot keeps its base hash until the next restart.
    return len(chainstates) == 1 and chainstates[0].get("validated") is True


def monitor_chainstates(cli_cmd: list[str], poll_secs: int, follow: bool) -> None:
    last_signature = None
    announced_complete = False
    while True:
        info = rpc_json(cli_cmd, "getchainstates")
        chainstates = list(info.get("chainstates", []))
        lines = [format_chainstate(state, idx) for idx, state in enumerate(chainstates)]
        signature = tuple(lines)
        if signature != last_signature:
            print("chainstates:")
            for line in lines:
                print(f"  {line}")
            last_signature = signature
        if is_complete(chainstates):
            if not announced_complete:
                print("chainstate bootstrap complete")
                announced_complete = True
            if not follow:
                return
        time.sleep(poll_secs)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("preset", choices=sorted(PRESET_CONF), help="Node fast-start preset to apply")
    parser.add_argument("--chain", default=os.environ.get("BTX_FASTSTART_CHAIN", "main"), help="BTX chain name")
    parser.add_argument(
        "--datadir",
        default=os.environ.get("BTX_FASTSTART_DATADIR", str(Path.home() / ".btx")),
        help="BTX data directory",
    )
    parser.add_argument("--btxd", default=os.environ.get("BTX_FASTSTART_DAEMON", "btxd"), help="Path to btxd")
    parser.add_argument("--btx-cli", default=os.environ.get("BTX_FASTSTART_CLI", "btx-cli"), help="Path to btx-cli")
    parser.add_argument("--snapshot-url", default=os.environ.get("BTX_FASTSTART_SNAPSHOT_URL"), help="Direct snapshot URL")
    parser.add_argument("--snapshot-sha256", default=os.environ.get("BTX_FASTSTART_SNAPSHOT_SHA256"), help="Expected snapshot SHA256")
    parser.add_argument(
        "--snapshot-asset-base",
        default=os.environ.get("BTX_FASTSTART_SNAPSHOT_ASSET_BASE"),
        help="Release asset base used to locate a manifest's snapshot filename when the manifest has no url and is a local copy",
    )
    parser.add_argument(
        "--snapshot-manifest",
        default=os.environ.get("BTX_FASTSTART_SNAPSHOT_MANIFEST"),
        help="Path or URL to a JSON manifest mapping chain names to snapshot metadata",
    )
    parser.add_argument("--snapshot-name", help="Override the downloaded filename")
    parser.add_argument(
        "--allow-missing-snapshot-sha256",
        action="store_true",
        help="Allow snapshot downloads that do not advertise snapshot_sha256/sha256.",
    )
    parser.add_argument(
        "--matmul-service-challenge-file",
        default=os.environ.get("BTX_FASTSTART_MATMUL_SERVICE_CHALLENGE_FILE"),
        help="Optional shared file path for MatMul service challenge redemption state",
    )
    parser.add_argument(
        "--matmul-validation",
        choices=("consensus", "trusted"),
        default=os.environ.get("BTX_FASTSTART_MATMUL_VALIDATION", "consensus"),
        help="MatMul validation policy written into the generated config. "
        "consensus (default) ExactReplays locally and needs no pin. "
        "trusted is an opt-in light-client mode that requires "
        "--matmul-trusted-pubkey (operator-chosen; no shipped set).",
    )
    parser.add_argument(
        "--matmul-trusted-pubkey",
        action="append",
        default=None,
        dest="matmul_trusted_pubkeys",
        help="Compressed secp256k1 attestor pubkey to pin (repeatable). "
        "Required with --matmul-validation=trusted. Never a shipped default.",
    )
    parser.add_argument(
        "--matmul-trusted-threshold",
        type=int,
        default=None,
        help="M-of-N threshold for an operator-supplied pin. "
        "Defaults to min(2, N) when omitted under --matmul-validation=trusted.",
    )
    parser.add_argument(
        "--keep-snapshot",
        dest="keep_snapshot",
        action="store_true",
        default=True,
        help="Keep the downloaded snapshot after loadtxoutset (default). "
        "An unclean stop can leave shielded_state ahead of a snapshot-base "
        "tip; reloading snapshot.dat is the cheap recovery that does not "
        "re-download blocks/.",
    )
    parser.add_argument(
        "--discard-snapshot",
        dest="keep_snapshot",
        action="store_false",
        help="Delete the downloaded snapshot after a confirmed loadtxoutset. "
        "Removes the cheap assumeutxo recovery path if shielded_state later "
        "needs a snapshot reload.",
    )
    parser.add_argument("--poll-secs", type=int, default=5, help="Seconds between getchainstates polls")
    parser.add_argument("--rpc-wait-secs", type=int, default=120, help="Seconds to wait for RPC readiness")
    parser.add_argument(
        "--header-wait-secs",
        type=int,
        default=120,
        help="Seconds to wait for the snapshot anchor header before loadtxoutset",
    )
    parser.add_argument("--follow", action="store_true", help="Keep watching getchainstates after bootstrap completes")
    parser.add_argument("--no-start-daemon", action="store_true", help="Do not launch btxd; attach to an already-running node")
    parser.add_argument("--daemon-arg", action="append", default=[], help="Extra argument passed to btxd")
    parser.add_argument("--cli-arg", action="append", default=[], help="Extra argument passed to btx-cli")
    return parser


def main(argv: list[str]) -> int:
    args = build_parser().parse_args(argv)
    datadir = Path(args.datadir).expanduser().absolute()
    workdir = datadir / "faststart"
    workdir.mkdir(parents=True, exist_ok=True)

    extra_conf: list[str] = []
    if args.matmul_service_challenge_file:
        shared_path = Path(args.matmul_service_challenge_file).expanduser().resolve()
        extra_conf.append(f"matmulservicechallengefile={shared_path}")

    snapshot_url, snapshot_sha256, snapshot_name, snapshot_entry = snapshot_from_args(args)
    require_snapshot_sha256(
        snapshot_url,
        snapshot_sha256,
        args.allow_missing_snapshot_sha256,
    )

    operator_pubkeys = args.matmul_trusted_pubkeys or []
    try:
        conf_path = write_preset_conf(
            workdir,
            args.preset,
            args.chain,
            extra_conf,
            matmul_validation=args.matmul_validation,
            trusted_pubkeys=operator_pubkeys,
            trusted_threshold=args.matmul_trusted_threshold,
        )
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    snapshot_path = workdir / snapshot_name

    cli_cmd = rpc_base_cmd(
        args.btx_cli,
        datadir,
        conf_path,
        args.chain,
        [*mirrored_cli_rpc_args(list(args.daemon_arg)), *list(args.cli_arg)],
    )
    daemon = daemon_cmd(args.btxd, datadir, conf_path, args.chain, list(args.daemon_arg))

    try:
        # Try the existing node once even when the caller opted out of waiting after launch.
        ready = rpc_is_ready(cli_cmd, max(1, args.rpc_wait_secs))
    except subprocess.TimeoutExpired:
        # A stalled RPC connection does not establish that the node is stopped.
        raise TimeoutError("Timed out checking whether btxd RPC is ready") from None
    started_daemon = False
    if not ready:
        if args.no_start_daemon:
            raise RuntimeError("RPC is not ready and --no-start-daemon was provided")
        print(f"starting daemon with preset '{args.preset}'")
        run_quiet(daemon)
        started_daemon = True

    try:
        if started_daemon:
            wait_for_rpc_ready(cli_cmd, args.rpc_wait_secs)

        if args.chain == "main" and args.matmul_validation == "trusted":
            pubkeys = [key.strip() for key in operator_pubkeys if key.strip()]
            threshold = (
                args.matmul_trusted_threshold
                if args.matmul_trusted_threshold is not None
                else (2 if len(pubkeys) >= 2 else 1)
            )
            verify_operator_trusted_pin(cli_cmd, pubkeys, threshold)

        download_snapshot(
            snapshot_url,
            snapshot_path,
            snapshot_sha256,
            allow_missing_sha256=args.allow_missing_snapshot_sha256,
        )

        if args.snapshot_url:
            wait_for_direct_snapshot_header(cli_cmd, snapshot_path, args.header_wait_secs)
        else:
            wait_for_snapshot_header(cli_cmd, snapshot_entry, args.header_wait_secs)
        load_result = None
        if snapshot_superseded_by_active_chain(cli_cmd, snapshot_entry):
            print("snapshot already superseded by active chainstate; skipping loadtxoutset")
        else:
            try:
                load_result = rpc_json(cli_cmd, "loadtxoutset", str(snapshot_path))
            except RuntimeError as exc:
                if "Work does not exceed active chainstate" in str(exc) and (
                    snapshot_entry.get("blockhash") is None
                    or snapshot_superseded_by_active_chain(cli_cmd, snapshot_entry)
                ):
                    print("snapshot already superseded by active chainstate during loadtxoutset; continuing")
                else:
                    raise

        if load_result is not None:
            validate_snapshot_receipt(load_result, snapshot_entry)
            validate_snapshot_chainstates(rpc_json(cli_cmd, "getchainstates"), snapshot_entry)
    except BaseException:
        if started_daemon:
            stop_started_daemon(cli_cmd)
        raise

    # The node is bootstrapped, so it keeps running however the rest of this script ends.
    if load_result is not None:
        print("loadtxoutset result:")
        print(json.dumps(load_result, indent=2))

    if args.keep_snapshot:
        print(f"keeping snapshot for assumeutxo recovery: {snapshot_path}")
    else:
        snapshot_path.unlink(missing_ok=True)

    monitor_chainstates(cli_cmd, args.poll_secs, args.follow)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
