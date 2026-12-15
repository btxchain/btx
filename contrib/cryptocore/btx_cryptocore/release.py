"""Threshold PQ release authorization and durable anti-rollback state."""
from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from . import canonical
from .backend import CryptoBackend, content_digest
from .evidence import SIGNATURE_ALGORITHMS, secure_database
from .identity import PQ_PUBLIC_KEY_BYTES

RELEASE_CONTEXT = b"BTX/CryptoCore/Release/v1"


class ReleaseError(ValueError):
    pass


@dataclass(frozen=True)
class ReleaseKey:
    key_id: str
    algorithm: str
    public_key: bytes
    not_before_ms: int
    not_after_ms: int
    revoked: bool = False

    def __post_init__(self):
        canonical.identifier(self.key_id)
        if (self.algorithm not in PQ_PUBLIC_KEY_BYTES or type(self.public_key) is not bytes
                or len(self.public_key) != PQ_PUBLIC_KEY_BYTES[self.algorithm]):
            raise ReleaseError("release key must use canonical raw public-key encoding")
        if (type(self.not_before_ms) is not int or type(self.not_after_ms) is not int
                or not 0 <= self.not_before_ms < self.not_after_ms <= canonical.MAX_INTEGER
                or type(self.revoked) is not bool):
            raise ReleaseError("release key validity")


def _manifest(manifest: dict, *, now_ms: int) -> dict:
    fields = {"format", "product", "channel", "version_counter", "version_label", "created_at_ms", "expires_at_ms", "minimum_loader_version", "files", "provider_manifest_digest"}
    if manifest.get("format") == "BTXCC-RELEASE-2":
        fields.add("provider_policy_digest_algorithm")
    canonical.exact_keys(manifest, fields)
    if manifest["format"] not in {"BTXCC-RELEASE-1", "BTXCC-RELEASE-2"}:
        raise ReleaseError("release format")
    if manifest["format"] == "BTXCC-RELEASE-2" and manifest["provider_policy_digest_algorithm"] != "BTXCC-PROVIDER-POLICY-1":
        raise ReleaseError("provider policy digest version")
    for field in ["product", "channel", "version_label"]:
        canonical.identifier(manifest[field])
    for field in ["version_counter", "created_at_ms", "expires_at_ms", "minimum_loader_version"]:
        if type(manifest[field]) is not int or not 0 <= manifest[field] <= canonical.MAX_INTEGER:
            raise ReleaseError("release integer field")
    if not manifest["created_at_ms"] <= now_ms < manifest["expires_at_ms"]:
        raise ReleaseError("release outside validity period")
    canonical.digest_hex(manifest["provider_manifest_digest"])
    if type(manifest["files"]) is not list or not 1 <= len(manifest["files"]) <= 100_000:
        raise ReleaseError("release file count")
    seen = set()
    for entry in manifest["files"]:
        canonical.exact_keys(entry, {"path", "length", "digest_algorithm", "digest", "executable"})
        path = entry["path"]
        if (type(path) is not str or not path or len(path) > 512 or "\\" in path
                or not path.isascii() or not re.fullmatch(r"[A-Za-z0-9._/-]+", path)):
            raise ReleaseError("invalid release path")
        p = PurePosixPath(path)
        if p.is_absolute() or str(p) != path or any(part in {".", ".."} for part in p.parts) or path in seen:
            raise ReleaseError("ambiguous release path")
        seen.add(path)
        if (type(entry["length"]) is not int or not 0 <= entry["length"] <= 1 << 40
                or entry["digest_algorithm"] != "BTXCC-CONTENT-1" or type(entry["executable"]) is not bool):
            raise ReleaseError("release file metadata")
        canonical.digest_hex(entry["digest"])
    # A path may not be both a regular file and another file's parent directory.
    if any(str(parent) in seen for path in seen for parent in PurePosixPath(path).parents if str(parent) != "."):
        raise ReleaseError("release path prefix collision")
    return manifest


def sign_release(backend: CryptoBackend, manifest: dict, *, key_ref: str,
                  key_id: str, algorithm: str, now_ms: int) -> dict:
    _manifest(manifest, now_ms=now_ms)
    if algorithm not in SIGNATURE_ALGORITHMS:
        raise ReleaseError("release algorithm")
    canonical.identifier(key_id)
    signature = backend.sign(key_ref, algorithm, canonical.dumps(manifest), RELEASE_CONTEXT)
    return {"key_id": key_id, "algorithm": algorithm, "signature_b64": canonical.b64(signature)}


def verify_release(backend: CryptoBackend, envelope: dict, *, trusted_keys: dict[str, ReleaseKey],
                    threshold: int, now_ms: int, loader_version: int,
                    expected_product: str, expected_channel: str, expected_provider_manifest_digest: str) -> dict:
    canonical.exact_keys(envelope, {"manifest", "signatures"})
    manifest = _manifest(envelope["manifest"], now_ms=now_ms)
    if manifest["provider_manifest_digest"] != canonical.digest_hex(expected_provider_manifest_digest):
        raise ReleaseError("release provider manifest binding")
    if (manifest["product"] != expected_product or manifest["channel"] != expected_channel
            or manifest["minimum_loader_version"] > loader_version):
        raise ReleaseError("release target or loader mismatch")
    if type(threshold) is not int or not 1 <= threshold <= len(trusted_keys):
        raise ReleaseError("invalid release threshold")
    signatures = envelope["signatures"]
    if type(signatures) is not list or not threshold <= len(signatures) <= len(trusted_keys):
        raise ReleaseError("release signature count")
    accepted, key_material, encoded = set(), set(), canonical.dumps(manifest)
    for signed in signatures:
        canonical.exact_keys(signed, {"key_id", "algorithm", "signature_b64"})
        key_id = signed["key_id"]
        if key_id in accepted or key_id not in trusted_keys:
            raise ReleaseError("duplicate or unknown release signer")
        key = trusted_keys[key_id]
        if (key.key_id != key_id or key.algorithm != signed["algorithm"]
                or key.algorithm not in SIGNATURE_ALGORITHMS or key.revoked
                or not key.not_before_ms <= now_ms < key.not_after_ms):
            raise ReleaseError("invalid release signing authority")
        if (key.algorithm, key.public_key) in key_material:
            raise ReleaseError("release quorum requires distinct public keys")
        if not backend.verify(key.algorithm, key.public_key, encoded,
                              canonical.unb64(signed["signature_b64"], maximum=65536), RELEASE_CONTEXT):
            raise ReleaseError("release signature failed")
        accepted.add(key_id)
        key_material.add((key.algorithm, key.public_key))
    if len(accepted) < threshold:
        raise ReleaseError("release quorum not met")
    return manifest


def verify_release_files(backend: CryptoBackend, root: str, manifest: dict) -> None:
    base = Path(root)
    if not base.is_absolute() or ".." in base.parts:
        raise ReleaseError("absolute staging directory required")
    for component in [base, *base.parents]:
        st = component.lstat()
        if stat.S_ISLNK(st.st_mode):
            raise ReleaseError("symlink staging ancestor")
    if not base.is_dir() or base.stat().st_mode & 0o022:
        raise ReleaseError("unsafe staging directory")
    expected = {entry["path"] for entry in manifest["files"]}
    actual = set()
    for directory, dirs, files in os.walk(base, followlinks=False):
        for name in dirs:
            st = (Path(directory) / name).lstat()
            if not stat.S_ISDIR(st.st_mode) or st.st_mode & 0o022:
                raise ReleaseError("unsafe staging subdirectory")
        for name in files:
            path = Path(directory) / name
            st = path.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise ReleaseError("unsafe release file type")
            actual.add(path.relative_to(base).as_posix())
    if expected != actual:
        raise ReleaseError("unlisted or missing release file")
    for entry in manifest["files"]:
        path = base / entry["path"]
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_mode & 0o022:
                raise ReleaseError("unsafe release file permissions")
            if bool(before.st_mode & 0o111) != entry["executable"]:
                raise ReleaseError("release executable bit mismatch")
            chunks = iter(lambda: stream.read(1 << 20), b"")
            digest, length = content_digest(backend, chunks)
            after = os.fstat(stream.fileno())
            if (before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise ReleaseError("release file changed during verification")
            if digest != entry["digest"] or length != entry["length"]:
                raise ReleaseError("release file integrity failure")


class ReleaseState:
    """The accepted manifest digest is the authority for the launcher.

    No arbitrary shell, package-manager or install hooks run. The launcher must
    select the exact accepted content-addressed directory and verify it before
    exec. An administrator rollback requires a newly signed *higher* counter.
    """
    def __init__(self, database: str, backend: CryptoBackend):
        self.db, self.backend = secure_database(database), backend
        self.db.execute("CREATE TABLE IF NOT EXISTS releases (product TEXT NOT NULL,channel TEXT NOT NULL,counter INTEGER NOT NULL,digest TEXT NOT NULL,manifest BLOB NOT NULL,PRIMARY KEY(product,channel))")

    def close(self) -> None:
        self.db.close()

    def accept(self, envelope: dict, *, staging_root: str, trusted_keys: dict[str, ReleaseKey],
               threshold: int, now_ms: int, loader_version: int,
               product: str, channel: str, expected_provider_manifest_digest: str) -> dict:
        manifest = verify_release(self.backend, envelope, trusted_keys=trusted_keys,
                                  threshold=threshold, now_ms=now_ms, loader_version=loader_version,
                                  expected_product=product, expected_channel=channel,
                                  expected_provider_manifest_digest=expected_provider_manifest_digest)
        verify_release_files(self.backend, staging_root, manifest)
        encoded = canonical.dumps(manifest)
        digest = self.backend.digest(b"BTXCC-RELEASE-MANIFEST-1\x00" + encoded).hex()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            previous = self.db.execute("SELECT counter,digest FROM releases WHERE product=? AND channel=?", (product, channel)).fetchone()
            if previous:
                if manifest["version_counter"] < previous[0] or (manifest["version_counter"] == previous[0] and digest != previous[1]):
                    raise ReleaseError("release rollback or equivocation")
                if manifest["version_counter"] == previous[0]:
                    self.db.execute("COMMIT")
                    return {"accepted": True, "replayed": True, "manifest_digest": digest, "version_counter": previous[0]}
            self.db.execute("INSERT INTO releases VALUES (?,?,?,?,?) ON CONFLICT(product,channel) DO UPDATE SET counter=excluded.counter,digest=excluded.digest,manifest=excluded.manifest",
                            (product, channel, manifest["version_counter"], digest, encoded))
            self.db.execute("COMMIT")
            return {"accepted": True, "replayed": False, "manifest_digest": digest,
                    "version_counter": manifest["version_counter"]}
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
