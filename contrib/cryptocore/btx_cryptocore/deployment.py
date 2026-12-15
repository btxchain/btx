"""Authenticated release acceptance and fixed-entry executable launching.

Installation is an administrator operation. The service account cannot rewrite
the accepted record. A service's native provider independently rechecks this
record, its own executable and the loaded libcrypto/libssl before key use.
"""
from __future__ import annotations
import os
import stat
import fcntl
from pathlib import Path
from . import canonical
from .backend import content_digest
from .release import ReleaseError, ReleaseKey, ReleaseState, verify_release_files
from .provider_policy import ALGORITHM, policy_digest


def _root_path(path: Path, *, directory: bool = False) -> None:
    if not path.is_absolute() or ".." in path.parts:
        raise ReleaseError("canonical absolute deployment path required")
    for item in [path, *path.parents]:
        info = item.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ReleaseError("deployment paths must be administrator owned")
    info = path.stat()
    if directory and not stat.S_ISDIR(info.st_mode):
        raise ReleaseError("deployment directory required")
    if not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
        raise ReleaseError("regular deployment file required")


def _elf_object(fd: int, role: str) -> None:
    """This deployment profile qualifies native Linux ELF objects only.

    Python services launch a separately accepted ELF interpreter with fixed,
    isolated arguments and signed code files. A shebang cannot substitute an
    unchecked interpreter or depend on inherited descriptor behavior.
    """
    header = os.pread(fd, 64, 0)
    if (len(header) != 64 or header[:4] != b"\x7fELF" or header[4] not in (1, 2)
            or header[5] not in (1, 2) or header[6] != 1):
        raise ReleaseError("qualified deployment entrypoint must be native ELF")
    kind = int.from_bytes(header[16:18], "little" if header[5] == 1 else "big")
    if kind not in ((2, 3) if role == "application" else (3,)):
        raise ReleaseError("qualified libraries must be ELF shared objects")


def _file_identity(info) -> tuple:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _root_executable(info) -> None:
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != 0
            or info.st_mode & 0o022 or not info.st_mode & 0o111):
        raise ReleaseError("administrator-owned native executable required")


def _binding(backend, binding: dict, staging_root: Path, manifest: dict) -> None:
    canonical.exact_keys(binding, {"library_version", "files"})
    files = binding["files"]
    if (type(binding["library_version"]) is not str or not binding["library_version"]
            or type(files) is not list or len(files) != 3):
        raise ReleaseError("application and two library bindings required")
    listed = {entry["path"]: entry for entry in manifest["files"]}
    paths, objects = set(), set()
    for expected_role, entry in zip(["application", "libcrypto", "libssl"], files):
        canonical.exact_keys(entry, {"role", "path", "sha384"})
        if entry["role"] != expected_role:
            raise ReleaseError("build binding role order")
        canonical.digest_hex(entry["sha384"])
        path = Path(entry["path"])
        _root_path(path)
        if str(path.resolve()) != entry["path"] or str(path) in paths:
            raise ReleaseError("build roles require distinct canonical object paths")
        paths.add(str(path))
        try:
            relative = path.relative_to(staging_root).as_posix()
        except ValueError:
            raise ReleaseError("qualified binaries and libraries must belong to the accepted release") from None
        if relative not in listed or (expected_role == "application" and not listed[relative]["executable"]):
            raise ReleaseError("build object is absent from signed release")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            before = os.fstat(fd)
            identity = (before.st_dev, before.st_ino)
            if identity in objects:
                raise ReleaseError("build roles require independently mapped objects")
            objects.add(identity)
            _elf_object(fd, expected_role)
            observed = backend.file_digest(str(path))
            if (_file_identity(before) != _file_identity(os.fstat(fd))
                    or _file_identity(before) != _file_identity(path.stat())):
                raise ReleaseError("build object changed during qualification")
            if observed["sha384"] != entry["sha384"] or observed["length"] != listed[relative]["length"]:
                raise ReleaseError("build object digest differs from qualification")
        finally:
            os.close(fd)


def accept_deployment(backend, state: ReleaseState, envelope: dict, **options) -> dict:
    output=Path(options["acceptance_file"])
    _root_path(output.parent,directory=True)
    fd=os.open(str(output)+".lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o077 or info.st_nlink!=1:
            raise ReleaseError("unsafe acceptance lock")
        fcntl.flock(fd,fcntl.LOCK_EX)
        return _accept_deployment_locked(backend,state,envelope,**options)
    finally:
        os.close(fd)


def _accept_deployment_locked(backend, state: ReleaseState, envelope: dict, *, staging_root: str,
                      trusted_keys: dict[str, ReleaseKey], threshold: int, now_ms: int,
                      loader_version: int, product: str, channel: str,
                      candidate_provider_manifest: str, build_bindings: list[dict],
                      acceptance_file: str) -> dict:
    """Verify all content, advance durable release state, atomically publish acceptance.

    A crash after state advancement is retryable only with the same accepted
    manifest or a newer counter; it cannot enable an older application.
    """
    if os.geteuid() != 0:
        raise ReleaseError("deployment acceptance requires the administrator")
    evidence = backend.service_evidence()
    if evidence.get("approved") is not True or evidence.get("deployment_qualified") is not True:
        raise ReleaseError("release verifier must be an independently qualified bootstrap installation")
    root, output = Path(staging_root), Path(acceptance_file)
    _root_path(root, directory=True)
    _root_path(output.parent, directory=True)
    candidate = Path(candidate_provider_manifest)
    _root_path(candidate)
    policy = canonical.loads(candidate.read_bytes())
    # These installation-local records necessarily refer to the release they
    # qualify. Including them in its immutable file payload would reintroduce
    # a hash cycle. They are separately administrator controlled and pinned.
    for path in [candidate, output, Path(policy.get("qualification_claim_file", ""))]:
        if not path.is_absolute() or path.is_relative_to(root):
            raise ReleaseError("deployment policy and qualification records must be outside the signed payload")
    provider_manifest_digest = policy_digest(backend, policy)
    if (envelope["manifest"].get("format") != "BTXCC-RELEASE-2"
            or envelope["manifest"].get("provider_policy_digest_algorithm") != ALGORITHM):
        raise ReleaseError("qualified deployment requires the noncircular version-2 release format")
    if type(build_bindings) is not list or not 1 <= len(build_bindings) <= 64:
        raise ReleaseError("build binding count")
    for binding in build_bindings:
        _binding(backend, binding, root, envelope["manifest"])
    if len({b["files"][0]["path"] for b in build_bindings}) != len(build_bindings):
        raise ReleaseError("duplicate executable binding")
    result = state.accept(envelope, staging_root=staging_root, trusted_keys=trusted_keys,
                          threshold=threshold, now_ms=now_ms, loader_version=loader_version,
                          product=product, channel=channel,
                          expected_provider_manifest_digest=provider_manifest_digest)
    manifest = envelope["manifest"]
    if manifest["version_counter"] < 1:
        raise ReleaseError("qualified releases require a positive monotonic counter")
    record = {"format": "BTXCC-ACCEPTED-RELEASE-2", "product": product, "channel": channel,
              "version_counter": manifest["version_counter"],
              "manifest_sha384": backend.digest(canonical.dumps(manifest)).hex(),
              "accepted_at_ms": now_ms, "expires_at_ms": manifest["expires_at_ms"],
              "approved_verifier": True, "build_bindings": build_bindings,
              "provider_policy_digest_algorithm": ALGORITHM,
              "provider_policy_sha384": provider_manifest_digest}
    parent = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    temporary = "." + output.name + ".new-" + backend.random(16).hex()
    try:
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o644, dir_fd=parent)
        with os.fdopen(fd, "wb") as stream:
            stream.write(canonical.dumps(record)); stream.flush(); os.fsync(stream.fileno())
        if output.exists():
            _root_path(output)
            previous = canonical.loads(output.read_bytes())
            if previous["version_counter"] > record["version_counter"]:
                raise ReleaseError("acceptance rollback")
            if previous["version_counter"] == record["version_counter"] and previous["manifest_sha384"] != record["manifest_sha384"]:
                raise ReleaseError("acceptance equivocation")
        os.replace(temporary, output.name, src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
    finally:
        try: os.unlink(temporary, dir_fd=parent)
        except FileNotFoundError: pass
        os.close(parent)
    return {"acceptance": record, "release_state": result}


def prepare_launch(backend, *, staging_root: str, manifest: dict, acceptance_file: str,
                   executable: str, expected_provider_manifest_digest: str,
                   now_ms: int) -> int:
    """Returns an open, verified executable FD. Caller executes that inode.

    No shell, PATH lookup, unsigned post-install hook, arbitrary environment or
    implicit selection of the latest directory is supported.
    """
    accepted_path, root = Path(acceptance_file), Path(staging_root)
    _root_path(accepted_path); _root_path(root, directory=True)
    accepted = canonical.loads(accepted_path.read_bytes())
    if (accepted.get("format") != "BTXCC-ACCEPTED-RELEASE-2" or accepted.get("approved_verifier") is not True
            or accepted.get("provider_policy_digest_algorithm") != ALGORITHM
            or accepted.get("provider_policy_sha384") != expected_provider_manifest_digest
            or manifest.get("format") != "BTXCC-RELEASE-2"
            or manifest.get("provider_policy_digest_algorithm") != ALGORITHM
            or accepted["manifest_sha384"] != backend.digest(canonical.dumps(manifest)).hex()
            or accepted["version_counter"] != manifest["version_counter"]
            or accepted["product"] != manifest["product"] or accepted["channel"] != manifest["channel"]
            or manifest["provider_manifest_digest"] != expected_provider_manifest_digest
            or not accepted["accepted_at_ms"] <= now_ms < accepted["expires_at_ms"]):
        raise ReleaseError("release not accepted for launch")
    verify_release_files(backend, staging_root, manifest)
    candidates = [b for b in accepted["build_bindings"] if b["files"][0]["path"] == executable]
    if len(candidates) != 1:
        raise ReleaseError("executable not authorized by accepted release")
    _binding(backend, candidates[0], root, manifest)
    path = Path(executable); _root_path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before, current = os.fstat(fd), path.stat()
        _root_executable(before)
        if _file_identity(before) != _file_identity(current):
            raise ReleaseError("executable changed before launch")
        _elf_object(fd, "application")
        relative = path.relative_to(root).as_posix()
        entries = [entry for entry in manifest["files"] if entry["path"] == relative]
        if len(entries) != 1 or entries[0]["digest_algorithm"] != "BTXCC-CONTENT-1":
            raise ReleaseError("signed executable digest missing")
        entry = entries[0]
        if before.st_size != entry["length"]:
            raise ReleaseError("opened executable length differs from accepted release")
        # Verify the actual descriptor passed to execve. Hashing a pathname and
        # then checking that a newly opened FD matches that pathname permits an
        # atomic replacement between those operations to inherit acceptance.
        def chunks():
            remaining = entry["length"]
            while remaining:
                wanted = min(1 << 20, remaining)
                block = bytearray()
                while len(block) < wanted:
                    part = os.read(fd, wanted - len(block))
                    if not part:
                        raise ReleaseError("opened executable truncated")
                    block.extend(part)
                remaining -= wanted
                yield bytes(block)
            if os.read(fd, 1):
                raise ReleaseError("opened executable grew")
        digest, length = content_digest(backend, chunks())
        if (digest != entry["digest"] or length != entry["length"]
                or _file_identity(before) != _file_identity(os.fstat(fd))):
            raise ReleaseError("opened executable differs from accepted release")
        os.lseek(fd, 0, os.SEEK_SET)
        return fd
    except BaseException:
        os.close(fd)
        raise


def execute_verified(fd: int, executable: str, arguments: list[str]) -> None:
    if os.execve not in os.supports_fd:
        raise ReleaseError("platform cannot execute verified descriptor")
    if type(arguments) is not list or any(type(a) is not str or "\x00" in a for a in arguments):
        raise ReleaseError("invalid fixed launcher arguments")
    os.execve(fd, [executable, *arguments], {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"})
