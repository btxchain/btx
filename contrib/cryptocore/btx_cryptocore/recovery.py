"""Local read-only custody record recovery during cryptographic-service outages.

This operation does not initialize a provider, authenticate a new authority,
release reservations, sign, or broadcast. Stored results must be independently
verified before use; file ownership grants the operator access to the record.
"""
from __future__ import annotations

import os
import sqlite3
import stat
from pathlib import Path
from urllib.parse import quote

from . import canonical
from .identity import identifier


class RecoveryError(ValueError):
    pass


def inspect_operation(database: str, *, operation_id: str, actor_id: str) -> dict:
    """Return an existing operation without requiring a live crypto provider."""
    identifier(operation_id)
    identifier(actor_id)
    path = Path(database)
    if not path.is_absolute() or ".." in path.parts:
        raise RecoveryError("absolute recovery database path required")
    for component in [path.parent, *path.parent.parents]:
        st = component.lstat()
        if stat.S_ISLNK(st.st_mode):
            raise RecoveryError("symlink recovery database ancestor")
    parent = path.parent.stat()
    if parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
        raise RecoveryError("recovery database directory must be owner-only")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.geteuid()
                or st.st_mode & 0o077):
            raise RecoveryError("unsafe recovery database")
        # SQLite requires its pathname to include the current WAL snapshot.
        # The containing owner-only directory prevents untrusted replacement.
        connection = sqlite3.connect("file:" + quote(str(path), safe="/") + "?mode=ro", uri=True, timeout=10)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            row = connection.execute(
                "SELECT operation_id,actor_id,request_hash,request,state,result FROM operations WHERE operation_id=? AND actor_id=?",
                (operation_id, actor_id)).fetchone()
        finally:
            connection.close()
    finally:
        os.close(fd)
    if row is None:
        raise RecoveryError("operation not found for actor")
    canonical.digest_hex(row[2])
    request = canonical.loads(row[3], max_bytes=1 << 20, require_canonical=True)
    if request.get("operation_id") != operation_id or request.get("actor_id") != actor_id:
        raise RecoveryError("stored operation identity mismatch")
    if row[4] not in {"RESERVED", "APPROVED", "SIGNING", "UNKNOWN", "SIGNED", "CANCELLED"}:
        raise RecoveryError("unknown stored operation state")
    result = canonical.loads(row[5], require_canonical=True) if row[5] is not None else None
    if row[4] == "SIGNED" and (not isinstance(result, dict) or result.get("operation_id") != operation_id):
        raise RecoveryError("stored signed result identity mismatch")
    return {"version": 1, "operation_id": row[0], "actor_id": row[1], "state": row[4],
            "request_sha384": row[2], "request": request, "stored_result": result,
            "verification": "UNVERIFIED_STORED_COPY", "new_authorization": False,
            "broadcast": False, "state_modified": False}
