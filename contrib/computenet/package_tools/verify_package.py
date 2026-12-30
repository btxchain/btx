#!/usr/bin/env python3
"""Verify every regular file in an extracted ComputeNet changeset without mutation.

Compare the archive's separately supplied SHA-256 before extracting or running
these helpers. Internal checksums establish payload integrity, not authorship.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat

MAX_METADATA_BYTES = 16 * 1024 * 1024
MAX_PACKAGE_ENTRIES = 100000
SHA256_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
GIT_OBJECT_PATTERN = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
RESERVED = {"MANIFEST.json", "SHA256SUMS"}


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key: " + key)
        result[key] = value
    return result


def _name(name):
    if not isinstance(name, str) or not name or "\\" in name or ":" in name or any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise ValueError("invalid portable manifest path")
    relative = PurePosixPath(name)
    if relative.is_absolute() or ".." in relative.parts or str(relative) != name or not relative.parts:
        raise ValueError("unsafe manifest path")
    return relative


def _scan(root):
    """Reject links and special files before reading even the manifest."""
    files = set()
    pending = [root]
    entries = 0
    while pending:
        directory = pending.pop()
        with os.scandir(directory) as children:
            for child in children:
                entries += 1
                if entries > MAX_PACKAGE_ENTRIES:
                    raise ValueError("package entry limit exceeded")
                path = Path(child.path)
                name = path.relative_to(root).as_posix()
                _name(name)
                mode = child.stat(follow_symlinks=False).st_mode
                if stat.S_ISLNK(mode):
                    raise ValueError("unexpected symbolic link: " + name)
                if stat.S_ISDIR(mode):
                    pending.append(path)
                elif stat.S_ISREG(mode):
                    files.add(name)
                else:
                    raise ValueError("unexpected nonregular package entry: " + name)
    return files


def _open_regular(path):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise ValueError("regular nonsymlink file required: " + str(path))
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    try:
        current = os.fstat(fd)
        if not stat.S_ISREG(current.st_mode) or (current.st_dev, current.st_ino) != (before.st_dev, before.st_ino):
            raise ValueError("package file changed while opening: " + str(path))
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _metadata(path):
    with _open_regular(path) as stream:
        data = stream.read(MAX_METADATA_BYTES + 1)
    if len(data) > MAX_METADATA_BYTES:
        raise ValueError("package metadata exceeds bounded size")
    return data.decode("utf-8")


def digest(path, expected_bytes=None):
    value = hashlib.sha256()
    count = 0
    with _open_regular(path) as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            count += len(block)
            if expected_bytes is not None and count > expected_bytes:
                raise ValueError("package file exceeds declared size: " + str(path))
            value.update(block)
    if expected_bytes is not None and count != expected_bytes:
        raise ValueError("package file differs from declared size: " + str(path))
    return value.hexdigest()


def verified_payload_bytes(root, manifest, name):
    """Return an immutable, hash-checked snapshot for check and application."""
    _name(name)
    item = next((entry for entry in manifest["files"] if entry["path"] == name), None)
    if item is None:
        raise ValueError("required payload is absent from manifest: " + name)
    with _open_regular(Path(root).joinpath(*PurePosixPath(name).parts)) as stream:
        data = stream.read(item["bytes"] + 1)
    if len(data) != item["bytes"] or hashlib.sha256(data).hexdigest() != item["sha256"]:
        raise ValueError("payload changed before snapshot: " + name)
    return data


def verify(root):
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("package root must be a directory")
    actual = _scan(root)
    if not RESERVED.issubset(actual):
        raise ValueError("regular MANIFEST.json and SHA256SUMS files are required")
    manifest_text = _metadata(root / "MANIFEST.json")
    manifest_bytes = manifest_text.encode("utf-8")
    manifest = json.loads(manifest_text, object_pairs_hook=_unique_object)
    if not isinstance(manifest, dict) or manifest.get("format") != "btx-computenet-changeset-manifest-1":
        raise ValueError("unsupported package manifest")
    for key in ("base_commit", "integration_commit", "base_tree", "integration_tree"):
        if not isinstance(manifest.get(key), str) or not GIT_OBJECT_PATTERN.fullmatch(manifest[key]):
            raise ValueError("full lowercase Git object ID required: " + key)
    if type(manifest.get("changed_source_files")) is not int or manifest["changed_source_files"] < 1:
        raise ValueError("positive changed_source_files count required")
    if not isinstance(manifest.get("files"), list) or not manifest["files"] or len(manifest["files"]) > MAX_PACKAGE_ENTRIES:
        raise ValueError("bounded nonempty payload file list required")
    expected = set()
    sizes = {"MANIFEST.json": len(manifest_bytes)}
    for item in manifest["files"]:
        if not isinstance(item, dict):
            raise ValueError("payload file entry must be an object")
        name = item.get("path")
        _name(name)
        if name in expected or name in RESERVED:
            raise ValueError("duplicate or reserved manifest path")
        if type(item.get("bytes")) is not int or item["bytes"] < 0:
            raise ValueError("nonnegative payload byte count required")
        if not isinstance(item.get("sha256"), str) or not SHA256_PATTERN.fullmatch(item["sha256"]):
            raise ValueError("lowercase SHA-256 required")
        expected.add(name)
        sizes[name] = item["bytes"]
    if actual != expected | RESERVED:
        raise ValueError("missing or unexpected package files: " + repr(sorted(actual ^ (expected | RESERVED))))
    for item in manifest["files"]:
        if digest(root.joinpath(*PurePosixPath(item["path"]).parts), item["bytes"]) != item["sha256"]:
            raise ValueError("payload mismatch: " + item["path"])
    sums = {}
    for line in _metadata(root / "SHA256SUMS").splitlines():
        parts = line.split("  ", 1)
        if len(parts) != 2 or not SHA256_PATTERN.fullmatch(parts[0]):
            raise ValueError("invalid checksum entry")
        sha, name = parts
        _name(name)
        if name in sums:
            raise ValueError("duplicate checksum entry")
        sums[name] = sha
    if set(sums) != expected | {"MANIFEST.json"}:
        raise ValueError("checksum list is incomplete")
    if sums["MANIFEST.json"] != hashlib.sha256(manifest_bytes).hexdigest():
        raise ValueError("manifest snapshot checksum mismatch")
    for name, sha in sums.items():
        if digest(root.joinpath(*PurePosixPath(name).parts), sizes[name]) != sha:
            raise ValueError("checksum mismatch: " + name)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args()
    result = verify(args.package)
    print(json.dumps({"status": "PASS", "payload_files": len(result["files"]),
                      "base_commit": result["base_commit"], "integration_commit": result["integration_commit"],
                      "base_tree": result["base_tree"], "integration_tree": result["integration_tree"]}))


if __name__ == "__main__":
    main()
