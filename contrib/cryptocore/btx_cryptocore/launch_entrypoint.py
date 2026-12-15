"""Resolve an authenticated fixed entrypoint within an accepted release payload."""
from __future__ import annotations
from pathlib import Path, PurePosixPath
import re
from . import canonical
from .backend import content_digest
from .deployment import _root_path
from .release import ReleaseError, verify_release_files


def resolve_entrypoint(backend, staging_root: str, manifest: dict,
                      entrypoint_file: str) -> tuple[str, list[str]]:
    root, descriptor = Path(staging_root), Path(entrypoint_file)
    _root_path(root, directory=True)
    _root_path(descriptor)
    # Every byte of the interpreter, application, imported package and the
    # fixed argument descriptor belongs to the authenticated release.
    verify_release_files(backend, staging_root, manifest)
    listed = {entry["path"]: entry for entry in manifest["files"]}

    def relative_file(path: Path, executable: bool) -> str:
        try:
            relative = path.relative_to(root).as_posix()
        except ValueError:
            raise ReleaseError("entrypoint object is outside the accepted release") from None
        item = listed.get(relative)
        if item is None or item["executable"] != executable:
            raise ReleaseError("entrypoint object is absent or has the wrong file mode")
        _root_path(path)
        return str(path)

    relative_file(descriptor, False)
    if descriptor.stat().st_size > 65536:
        raise ReleaseError("entrypoint descriptor size")
    encoded = descriptor.read_bytes()
    if len(encoded) > 65536:
        raise ReleaseError("entrypoint descriptor size")
    digest,length = content_digest(backend, [encoded])
    expected = listed[descriptor.relative_to(root).as_posix()]
    if (digest,length) != (expected["digest"],expected["length"]):
        raise ReleaseError("entrypoint descriptor changed after release verification")
    record = canonical.loads(encoded)
    canonical.exact_keys(record, {"format", "kind", "program", "script", "arguments"})
    if record["format"] != "BTXCC-ENTRYPOINT-1" or record["kind"] not in {"NATIVE", "PYTHON_ISOLATED"}:
        raise ReleaseError("entrypoint format")

    def payload_path(value: str) -> Path:
        if (type(value) is not str or not value or len(value) > 512
                or re.fullmatch(r"[A-Za-z0-9._/-]+", value) is None):
            raise ReleaseError("entrypoint relative path")
        path = PurePosixPath(value)
        if path.is_absolute() or str(path) != value or any(p in {".", ".."} for p in path.parts):
            raise ReleaseError("ambiguous entrypoint path")
        return root / value

    program = relative_file(payload_path(record["program"]), True)
    arguments = record["arguments"]
    if (type(arguments) is not list or len(arguments) > 128
            or any(type(value) is not str or "\x00" in value or len(value) > 4096 for value in arguments)):
        raise ReleaseError("entrypoint fixed arguments")
    if record["kind"] == "NATIVE":
        if record["script"] is not None:
            raise ReleaseError("native entrypoint cannot select a script")
        return program, arguments
    script = relative_file(payload_path(record["script"]), False)
    # Arguments follow the script, never become interpreter flags. Isolated
    # mode ignores ambient Python paths and user site packages.
    return program, ["-I", "-B", script, *arguments]
