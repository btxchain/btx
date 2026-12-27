"""Closed-enrollment BTX organization credentials and transport binding.

Root keys are installed by an authenticated operator. Network discovery never
enrolls an identity. The database contains public credentials, never key secrets.
"""
from __future__ import annotations

import base64
import contextlib
import hmac
import functools
import fcntl
import os
import re
import sqlite3
import stat
import time
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from . import canonical

MAX_DOCUMENT = 1024 * 1024
MAX_TEXT = 256
IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,255}$")
PQ_PUBLIC_KEY_BYTES = {"ML-DSA-44": 1312, "ML-DSA-87": 2592, "SLH-DSA-SHAKE-128s": 32}
PQ_ALGORITHMS = frozenset(PQ_PUBLIC_KEY_BYTES)
PURPOSES = frozenset({"NETWORK", "AUTHORIZATION", "APPROVAL", "TREASURY", "RECEIPT", "RELEASE", "RECOVERY"})
CREDENTIAL_DOMAIN = b"BTX/CryptoCore/Credential/v1\x00"
REVOCATION_DOMAIN = b"BTX/CryptoCore/Revocation/v1\x00"
SESSION_DOMAIN = b"BTX/CryptoCore/SessionBinding/v1\x00"


class IdentityError(ValueError):
    pass


def _serialized(method):
    @functools.wraps(method)
    def call(self, *args, **kwargs):
        with self.lock:
            return method(self, *args, **kwargs)
    return call


def now_ms() -> int:
    return time.time_ns() // 1_000_000


def exact_fields(obj: Any, required: set[str], optional: set[str] = frozenset()) -> None:
    if not isinstance(obj, dict) or set(obj) - required - optional or required - set(obj):
        raise IdentityError("INVALID_FIELDS")


def identifier(value: Any) -> str:
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise IdentityError("INVALID_IDENTIFIER")
    return value


def integer(value: Any, low: int = 0, high: int = 2**63 - 1) -> int:
    if type(value) is not int or not low <= value <= high:
        raise IdentityError("INVALID_INTEGER")
    return value


def text_list(value: Any, *, maximum: int = 64) -> list[str]:
    if not isinstance(value, list) or not 1 <= len(value) <= maximum:
        raise IdentityError("INVALID_LIST")
    result = [identifier(x) for x in value]
    if len(set(result)) != len(result):
        raise IdentityError("DUPLICATE_LIST_ITEM")
    return result


def decode64(value: Any, *, maximum: int = 65536, exact: int | None = None) -> bytes:
    if not isinstance(value, str) or len(value) > ((maximum + 2) // 3) * 4:
        raise IdentityError("INVALID_BASE64")
    try:
        result = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise IdentityError("INVALID_BASE64") from exc
    if not result or len(result) > maximum or (exact is not None and len(result) != exact):
        raise IdentityError("INVALID_BASE64_LENGTH")
    if base64.b64encode(result).decode("ascii") != value:
        raise IdentityError("NONCANONICAL_BASE64")
    return result


def encode64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def secure_database(path: str | Path) -> sqlite3.Connection:
    """A private directory protects SQLite's database, WAL and shared memory."""
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise IdentityError("DATABASE_PATH_MUST_BE_ABSOLUTE")
    parent = path.parent
    if not parent.exists():
        parent.mkdir(mode=0o700, parents=True)
    for component in [parent, *parent.parents]:
        if component.is_symlink():
            raise IdentityError("DATABASE_SYMLINK_ANCESTOR")
    st = parent.stat()
    if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
        raise IdentityError("DATABASE_DIRECTORY_NOT_PRIVATE")
    if path.exists() or path.is_symlink():
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
            raise IdentityError("DATABASE_FILE_NOT_PRIVATE")
    else:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        os.close(fd)
    db = sqlite3.connect(path, timeout=10, isolation_level=None, check_same_thread=False)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    db.row_factory = sqlite3.Row
    return db


@contextlib.contextmanager
def immediate(db: sqlite3.Connection):
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
    except BaseException:
        db.rollback()
        raise
    else:
        db.commit()


@dataclass(frozen=True)
class RootKey:
    key_id: str
    organization_id: str
    algorithm: str
    public_key: bytes

    def __post_init__(self):
        identifier(self.key_id)
        identifier(self.organization_id)
        if self.algorithm not in PQ_ALGORITHMS or type(self.public_key) is not bytes or len(self.public_key) != PQ_PUBLIC_KEY_BYTES[self.algorithm]:
            raise IdentityError("ROOT_KEY_INVALID")


@dataclass(frozen=True)
class Credential:
    body: Mapping[str, Any]

    @property
    def key_id(self) -> str:
        return self.body["key_id"]

    @property
    def algorithm(self) -> str:
        return self.body["algorithm"]

    @property
    def public_key(self) -> bytes:
        return decode64(self.body["public_key_b64"])


class TrustStore:
    def __init__(self, database: str | Path, backend: Any, roots: list[RootKey], *, clock=now_ms):
        self.backend = backend
        self.lock = threading.RLock()
        self.clock = clock
        self.roots = {r.key_id: r for r in roots}
        if len(self.roots) != len(roots) or not roots:
            raise IdentityError("INVALID_ROOT_SET")
        self.db = secure_database(database)
        self.db.executescript("""
          CREATE TABLE IF NOT EXISTS credentials(
            key_id TEXT PRIMARY KEY, organization_id TEXT NOT NULL,
            epoch INTEGER NOT NULL, document BLOB NOT NULL);
          CREATE TABLE IF NOT EXISTS revocations(
            organization_id TEXT PRIMARY KEY, serial INTEGER NOT NULL,
            expires_at_ms INTEGER NOT NULL, document BLOB NOT NULL);
          CREATE TABLE IF NOT EXISTS revoked_keys(
            organization_id TEXT NOT NULL, key_id TEXT NOT NULL,
            minimum_epoch INTEGER NOT NULL,
            PRIMARY KEY(organization_id,key_id));
          CREATE TABLE IF NOT EXISTS transport_exports(
            organization_id TEXT PRIMARY KEY, epoch INTEGER NOT NULL,
            document BLOB NOT NULL);
          CREATE TABLE IF NOT EXISTS transport_export_history(
            organization_id TEXT NOT NULL, epoch INTEGER NOT NULL,
            checkpoint BLOB NOT NULL, PRIMARY KEY(organization_id,epoch));
        """)

    def close(self):
        self.db.close()

    def _root_envelope(self, envelope: dict, domain: bytes) -> tuple[dict, RootKey]:
        exact_fields(envelope, {"body", "signer_key_id", "algorithm", "signature_b64"})
        root = self.roots.get(identifier(envelope["signer_key_id"]))
        if root is None or envelope["algorithm"] != root.algorithm:
            raise IdentityError("UNTRUSTED_ROOT")
        body = envelope["body"]
        encoded = canonical.dumps(body)
        if len(encoded) > MAX_DOCUMENT:
            raise IdentityError("DOCUMENT_TOO_LARGE")
        signature = decode64(envelope["signature_b64"])
        if not self.backend.verify(root.algorithm, root.public_key, domain + encoded, signature):
            raise IdentityError("INVALID_ROOT_SIGNATURE")
        if body.get("organization_id") != root.organization_id:
            raise IdentityError("ROOT_ORGANIZATION_MISMATCH")
        return body, root

    @_serialized
    def enroll(self, envelope: dict) -> Credential:
        body, _ = self._root_envelope(envelope, CREDENTIAL_DOMAIN)
        exact_fields(body, {"version", "organization_id", "key_id", "subject_id", "algorithm",
                            "public_key_b64", "purpose", "roles", "endpoints", "applications",
                            "credential_epoch", "not_before_ms", "expires_at_ms", "tls_spki_sha384"})
        if type(body["version"]) is not int or body["version"] != 1 or body["algorithm"] not in PQ_ALGORITHMS or body["purpose"] not in PURPOSES:
            raise IdentityError("CREDENTIAL_PROFILE_INVALID")
        for key in ("organization_id", "key_id", "subject_id"):
            identifier(body[key])
        for key in ("roles", "endpoints", "applications"):
            text_list(body[key])
        public_key = decode64(body["public_key_b64"], exact=PQ_PUBLIC_KEY_BYTES[body["algorithm"]])
        if any(root.public_key == public_key for root in self.roots.values()):
            raise IdentityError("ROOT_KEY_CANNOT_BE_OPERATIONAL_KEY")
        epoch = integer(body["credential_epoch"], 1)
        start = integer(body["not_before_ms"])
        expiry = integer(body["expires_at_ms"], 1)
        if not start < expiry or expiry <= self.clock():
            raise IdentityError("CREDENTIAL_EXPIRED")
        spki = body["tls_spki_sha384"]
        if not isinstance(spki, str) or (spki and not re.fullmatch("[0-9a-f]{96}", spki)):
            raise IdentityError("INVALID_SPKI_PIN")
        if body["purpose"] == "NETWORK" and not spki:
            raise IdentityError("NETWORK_CREDENTIAL_REQUIRES_PIN")
        encoded = canonical.dumps(envelope)
        with immediate(self.db):
            old = self.db.execute("SELECT * FROM credentials WHERE key_id=?", (body["key_id"],)).fetchone()
            if old is not None:
                if old["document"] == encoded:
                    return Credential(body)
                if old["organization_id"] != body["organization_id"] or old["epoch"] >= epoch:
                    raise IdentityError("CREDENTIAL_ROLLBACK_OR_REBIND")
                previous = canonical.loads(old["document"])["body"]
                if previous["purpose"] != body["purpose"] or previous["subject_id"] != body["subject_id"]:
                    raise IdentityError("KEY_PURPOSE_OR_SUBJECT_REBIND")
            # One key material/identity/purpose. Two IDs with one private key
            # must not satisfy two-person approval or cross key-purpose lines.
            for other in self.db.execute("SELECT key_id,document FROM credentials WHERE key_id!=?", (body["key_id"],)):
                existing = canonical.loads(other["document"])["body"]
                if decode64(existing["public_key_b64"]) == public_key:
                    raise IdentityError("KEY_MATERIAL_ALREADY_ENROLLED")
            revoked = self.db.execute("SELECT minimum_epoch FROM revoked_keys WHERE organization_id=? AND key_id=?",
                                      (body["organization_id"], body["key_id"])).fetchone()
            if old is not None and revoked is not None and decode64(previous["public_key_b64"]) == public_key:
                raise IdentityError("REVOKED_KEY_MATERIAL_CANNOT_BE_REENROLLED")
            self.db.execute("INSERT INTO credentials VALUES(?,?,?,?) ON CONFLICT(key_id) DO UPDATE SET epoch=excluded.epoch,document=excluded.document",
                            (body["key_id"], body["organization_id"], epoch, encoded))
        return Credential(body)

    @_serialized
    def update_revocations(self, envelope: dict) -> None:
        body, _ = self._root_envelope(envelope, REVOCATION_DOMAIN)
        exact_fields(body, {"version", "organization_id", "serial", "issued_at_ms", "expires_at_ms", "revoked"})
        if type(body["version"]) is not int or body["version"] != 1:
            raise IdentityError("REVOCATION_VERSION")
        serial = integer(body["serial"], 1)
        issued = integer(body["issued_at_ms"])
        expiry = integer(body["expires_at_ms"], 1)
        now = self.clock()
        if not issued <= now < expiry or expiry - issued > 7 * 86_400_000:
            raise IdentityError("REVOCATION_FRESHNESS")
        if not isinstance(body["revoked"], list) or len(body["revoked"]) > 10000:
            raise IdentityError("REVOCATION_SIZE")
        entries = {}
        for entry in body["revoked"]:
            exact_fields(entry, {"key_id", "minimum_epoch"})
            key = identifier(entry["key_id"])
            if key in entries:
                raise IdentityError("REVOCATION_DUPLICATE")
            entries[key] = integer(entry["minimum_epoch"], 1)
        encoded = canonical.dumps(envelope)
        with immediate(self.db):
            old = self.db.execute("SELECT * FROM revocations WHERE organization_id=?", (body["organization_id"],)).fetchone()
            if old is not None and old["document"] == encoded:
                return
            if old is not None and old["serial"] >= serial:
                raise IdentityError("REVOCATION_ROLLBACK")
            # Revocation is monotonic. A newer list cannot resurrect an old key.
            for key, epoch in entries.items():
                self.db.execute("INSERT INTO revoked_keys VALUES(?,?,?) ON CONFLICT(organization_id,key_id) DO UPDATE SET minimum_epoch=MAX(minimum_epoch,excluded.minimum_epoch)",
                                (body["organization_id"], key, epoch))
            self.db.execute("INSERT INTO revocations VALUES(?,?,?,?) ON CONFLICT(organization_id) DO UPDATE SET serial=excluded.serial,expires_at_ms=excluded.expires_at_ms,document=excluded.document",
                            (body["organization_id"], serial, expiry, encoded))

    @_serialized
    def resolve(self, key_id: str, *, purpose: str, organization_id: str | None = None,
                expected_epoch: int | None = None, role: str | None = None,
                fresh_revocations: bool = True) -> Credential:
        row = self.db.execute("SELECT document FROM credentials WHERE key_id=?", (identifier(key_id),)).fetchone()
        if row is None:
            raise IdentityError("UNKNOWN_CREDENTIAL")
        # Reverify persisted data; an edited SQLite row does not enroll a key.
        body, _ = self._root_envelope(canonical.loads(row["document"]), CREDENTIAL_DOMAIN)
        now = self.clock()
        if body.get("key_id") != key_id:
            raise IdentityError("PERSISTED_CREDENTIAL_BINDING")
        if not body["not_before_ms"] <= now < body["expires_at_ms"]:
            raise IdentityError("CREDENTIAL_NOT_CURRENT")
        if body["purpose"] != purpose or (organization_id is not None and body["organization_id"] != organization_id):
            raise IdentityError("KEY_PURPOSE_OR_ORGANIZATION")
        if expected_epoch is not None and body["credential_epoch"] != expected_epoch:
            raise IdentityError("STALE_CREDENTIAL_EPOCH")
        if role is not None and role not in body["roles"]:
            raise IdentityError("ROLE_NOT_AUTHORIZED")
        revocation = self.db.execute("SELECT * FROM revocations WHERE organization_id=?", (body["organization_id"],)).fetchone()
        if fresh_revocations:
            if revocation is None or revocation["expires_at_ms"] <= now:
                raise IdentityError("REVOCATION_STATE_UNAVAILABLE")
            signed_revocation, _ = self._root_envelope(canonical.loads(revocation["document"]), REVOCATION_DOMAIN)
            if (signed_revocation.get("organization_id") != body["organization_id"]
                    or signed_revocation.get("serial") != revocation["serial"]
                    or signed_revocation.get("expires_at_ms") != revocation["expires_at_ms"]
                    or not signed_revocation["issued_at_ms"] <= now < signed_revocation["expires_at_ms"]):
                raise IdentityError("REVOCATION_STATE_UNAVAILABLE")
        revoked = self.db.execute("SELECT minimum_epoch FROM revoked_keys WHERE organization_id=? AND key_id=?",
                                  (body["organization_id"], key_id)).fetchone()
        if revoked is not None and body["credential_epoch"] <= revoked["minimum_epoch"]:
            raise IdentityError("CREDENTIAL_REVOKED")
        return Credential(body)

    @_serialized
    def verify_signed(self, envelope: dict, *, domain: bytes, purpose: str, role: str,
                      organization_id: str | None = None, expected_epoch: int | None = None) -> tuple[dict, Credential]:
        exact_fields(envelope, {"body", "signer_key_id", "algorithm", "signature_b64"})
        credential = self.resolve(envelope["signer_key_id"], purpose=purpose, role=role,
                                  organization_id=organization_id, expected_epoch=expected_epoch)
        if envelope["algorithm"] != credential.algorithm:
            raise IdentityError("SIGNATURE_ALGORITHM_MISMATCH")
        message = domain + canonical.dumps(envelope["body"])
        if not self.backend.verify(credential.algorithm, credential.public_key, message, decode64(envelope["signature_b64"])):
            raise IdentityError("INVALID_SIGNATURE")
        return envelope["body"], credential

    @_serialized
    def transport_snapshot(self, organization_id: str) -> dict:
        """Project the same signed NETWORK credentials/revocations used by policy.

        There is no second independently editable gateway enrollment database.
        Publication is a local authority operation, not a remote enrollment API.
        Every change advances a persistent organization snapshot epoch.
        """
        organization_id = identifier(organization_id)
        with immediate(self.db):
            rev = self.db.execute("SELECT * FROM revocations WHERE organization_id=?", (organization_id,)).fetchone()
            if rev is None:
                raise IdentityError("REVOCATION_STATE_UNAVAILABLE")
            signed, _ = self._root_envelope(canonical.loads(rev["document"]), REVOCATION_DOMAIN)
            now = self.clock()
            if (signed["serial"] != rev["serial"] or signed["expires_at_ms"] != rev["expires_at_ms"]
                    or not signed["issued_at_ms"] <= now < signed["expires_at_ms"]):
                raise IdentityError("REVOCATION_STATE_UNAVAILABLE")
            previous = self.db.execute("SELECT * FROM transport_exports WHERE organization_id=?", (organization_id,)).fetchone()
            epoch = max(rev["serial"], previous["epoch"] if previous is not None else 1)
            entries = []
            identities = set()
            for row in self.db.execute("SELECT * FROM credentials WHERE organization_id=? ORDER BY key_id", (organization_id,)):
                body, _ = self._root_envelope(canonical.loads(row["document"]), CREDENTIAL_DOMAIN)
                if body["key_id"] != row["key_id"] or body["credential_epoch"] != row["epoch"]:
                    raise IdentityError("PERSISTED_CREDENTIAL_BINDING")
                if body["purpose"] != "NETWORK":
                    continue
                revoked = self.db.execute("SELECT minimum_epoch FROM revoked_keys WHERE organization_id=? AND key_id=?",
                                          (organization_id, body["key_id"])).fetchone()
                is_revoked = revoked is not None and body["credential_epoch"] <= revoked["minimum_epoch"]
                expansion = len(body["roles"]) * len(body["endpoints"]) * len(body["applications"])
                if len(entries) + expansion > 4096:
                    raise IdentityError("TRANSPORT_ENROLLMENT_LIMIT")
                for service in body["roles"]:
                    for endpoint in body["endpoints"]:
                        for application in body["applications"]:
                            identity = (body["subject_id"], service, endpoint, application)
                            if identity in identities:
                                raise IdentityError("AMBIGUOUS_TRANSPORT_ENROLLMENT")
                            identities.add(identity)
                            entries.append({"organization": organization_id, "node": body["subject_id"],
                                            "service": service, "endpoint": endpoint, "application": application,
                                            "spki_sha384_b64": encode64(bytes.fromhex(body["tls_spki_sha384"])),
                                            "credential_version": body["credential_epoch"], "revocation_epoch": epoch,
                                            # Round inward so native seconds never extend the signed validity window.
                                            "not_before": (body["not_before_ms"] + 999) // 1000,
                                            "not_after": body["expires_at_ms"] // 1000, "revoked": bool(is_revoked)})
            if len(entries) > 4096:
                raise IdentityError("TRANSPORT_ENROLLMENT_LIMIT")
            document = {"version": 1, "organization": organization_id, "epoch": epoch,
                        "expires_at": signed["expires_at_ms"] // 1000, "entries": entries}
            if previous is not None and canonical.dumps(document) != previous["document"]:
                epoch = max(epoch, previous["epoch"] + 1)
                integer(epoch, 1)
                document["epoch"] = epoch
                for entry in entries:
                    entry["revocation_epoch"] = epoch
            encoded = canonical.dumps(document)
            if len(encoded) > MAX_DOCUMENT:
                # Native readers share the 1 MiB ceiling. Never commit an
                # unusable new epoch or overwrite its checkpoint/snapshot pair.
                raise IdentityError("TRANSPORT_ENROLLMENT_BYTE_LIMIT")
            self.db.execute("INSERT INTO transport_exports VALUES(?,?,?) ON CONFLICT(organization_id) DO UPDATE SET epoch=excluded.epoch,document=excluded.document",
                            (organization_id, epoch, encoded))
            guard = _checkpoint_bytes(organization_id, epoch, self.backend.digest(encoded).hex())
            old = self.db.execute("SELECT checkpoint FROM transport_export_history WHERE organization_id=? AND epoch=?",
                                  (organization_id, epoch)).fetchone()
            if old is not None and old["checkpoint"] != guard:
                raise IdentityError("TRANSPORT_EPOCH_EQUIVOCATION")
            self.db.execute("INSERT OR IGNORE INTO transport_export_history VALUES(?,?,?)", (organization_id, epoch, guard))
            return document

    @_serialized
    def verify_transport(self, transport: dict) -> Credential:
        """Recheck gateway assertions against current signed authority state.

        A gateway's socket UID is not enough to resurrect an already revoked
        credential while a publication is being refreshed or a connection lives.
        """
        for row in self.db.execute("SELECT key_id FROM credentials WHERE organization_id=?", (transport["organization"],)):
            try:
                credential = self.resolve(row["key_id"], purpose="NETWORK", organization_id=transport["organization"],
                                          role=transport["service"], expected_epoch=transport["credential_version"])
            except IdentityError:
                continue
            body = credential.body
            if (body["subject_id"] == transport["node"] and transport["endpoint"] in body["endpoints"]
                    and transport["application"] in body["applications"]
                    and hmac.compare_digest(body["tls_spki_sha384"], transport["spki_sha384"])):
                published = self.db.execute("SELECT epoch FROM transport_exports WHERE organization_id=?", (transport["organization"],)).fetchone()
                if published is None or published["epoch"] != transport["revocation_epoch"]:
                    raise IdentityError("TRANSPORT_SNAPSHOT_NOT_CURRENT")
                return credential
        raise IdentityError("TRANSPORT_CREDENTIAL_NOT_CURRENT")

    @_serialized
    def publish_transport(self, organization_id: str, *, snapshot_file: str, checkpoint_file: str,
                          group: int) -> dict:
        """Durably publish an enrollment projection and an independent guard.

        The guard directory is administered by this authority, not the gateway.
        Its storage/backup policy must be independent of the gateway and trust
        database. Existing guard state detects restored older authority databases.
        """
        snapshot_path, checkpoint_path = Path(snapshot_file), Path(checkpoint_file)
        if snapshot_path == checkpoint_path:
            raise IdentityError("CHECKPOINT_AND_SNAPSHOT_MUST_DIFFER")
        integer(group, 0, 2**32 - 1)

        def parent(path):
            if not path.is_absolute() or ".." in path.parts:
                raise IdentityError("PUBLICATION_PATH_MUST_BE_ABSOLUTE")
            for component in [path.parent, *path.parent.parents]:
                st = component.lstat()
                if (not stat.S_ISDIR(st.st_mode) or st.st_uid not in {0, os.geteuid()}
                        or st.st_mode & 0o022):
                    raise IdentityError("UNSAFE_PUBLICATION_DIRECTORY")
            st = path.parent.stat()
            if st.st_uid != os.geteuid() or st.st_gid != group or st.st_mode & 0o007:
                raise IdentityError("PUBLICATION_DIRECTORY_IDENTITY")
            return os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY | os.O_CLOEXEC)

        def current(fd, name):
            try:
                file = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            except FileNotFoundError:
                return None
            try:
                st = os.fstat(file)
                if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.geteuid()
                        or st.st_gid != group or st.st_mode & 0o027 or st.st_size > MAX_DOCUMENT):
                    raise IdentityError("UNSAFE_PUBLICATION_FILE")
                data = bytearray()
                while chunk := os.read(file, min(65536, MAX_DOCUMENT + 1 - len(data))):
                    data.extend(chunk)
                    if len(data) > MAX_DOCUMENT:
                        raise IdentityError("PUBLICATION_LIMIT")
                return bytes(data)
            finally:
                os.close(file)

        def replace(fd, name, data):
            # The policy-owned directory and O_EXCL protect a private temporary
            # inode. No secret material appears in either publication.
            temporary = ".publish-" + os.urandom(16).hex()
            file = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                           0o640, dir_fd=fd)
            try:
                os.fchown(file, -1, group)
                os.fchmod(file, 0o640)
                offset = 0
                while offset < len(data):
                    offset += os.write(file, data[offset:])
                os.fsync(file)
                os.replace(temporary, name, src_dir_fd=fd, dst_dir_fd=fd)
                os.fsync(fd)
            finally:
                os.close(file)
                try:
                    os.unlink(temporary, dir_fd=fd)
                except FileNotFoundError:
                    pass

        snapshot_dir = -1
        checkpoint_dir = -1
        lock = -1
        try:
            snapshot_dir = parent(snapshot_path)
            checkpoint_dir = parent(checkpoint_path)
            lock = os.open(checkpoint_path.name + ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC,
                           0o600, dir_fd=checkpoint_dir)
            st = os.fstat(lock)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1 or st.st_mode & 0o077:
                raise IdentityError("UNSAFE_PUBLICATION_LOCK")
            fcntl.flock(lock, fcntl.LOCK_EX)
            old_guard = current(checkpoint_dir, checkpoint_path.name)
            previous = self.db.execute("SELECT epoch,document FROM transport_exports WHERE organization_id=?", (organization_id,)).fetchone()
            if old_guard is not None:
                # A committed newer DB plus an older guard can arise from a
                # crash before publication. It is recoverable only when the DB
                # retains that exact previously published guard in its history.
                known = self.db.execute("SELECT epoch FROM transport_export_history WHERE organization_id=? AND checkpoint=?",
                                        (organization_id, old_guard)).fetchone()
                if previous is None or known is None or known["epoch"] > previous["epoch"]:
                    raise IdentityError("AUTHORITY_DATABASE_OR_CHECKPOINT_ROLLBACK")
            snapshot = self.transport_snapshot(organization_id)
            encoded = canonical.dumps(snapshot)
            guard = _checkpoint_bytes(organization_id, snapshot["epoch"], self.backend.digest(encoded).hex())
            # Readers demand a matching pair; either crash ordering fails closed.
            current(snapshot_dir, snapshot_path.name)
            replace(checkpoint_dir, checkpoint_path.name, guard)
            replace(snapshot_dir, snapshot_path.name, encoded)
            return {"organization": organization_id, "epoch": snapshot["epoch"],
                    "snapshot_sha384": self.backend.digest(encoded).hex()}
        finally:
            if lock >= 0:
                os.close(lock)
            if snapshot_dir >= 0:
                os.close(snapshot_dir)
            if checkpoint_dir >= 0:
                os.close(checkpoint_dir)


def _checkpoint_bytes(organization_id: str, epoch: int, digest: str) -> bytes:
    identifier(organization_id)
    integer(epoch, 1)
    if not re.fullmatch("[0-9a-f]{96}", digest):
        raise IdentityError("CHECKPOINT_DIGEST")
    return f"BTXCE1\n{organization_id}\n{epoch}\n{digest}\n".encode("ascii")


@dataclass(frozen=True)
class SessionIdentity:
    organization_id: str
    node_id: str
    key_id: str
    credential_epoch: int
    application: str
    endpoint: str
    role: str
    profile_id: str
    exporter_sha384: str
    expires_at_ms: int


def bind_session(store: TrustStore, envelope: dict, *, exporter: bytes, peer_spki_sha384: str,
                 organization_id: str, endpoint: str, application: str, role: str,
                 profile_id: str) -> SessionIdentity:
    """Call only with exporter/certificate values obtained from the native TLS object.

    Caller-supplied HTTP headers and JSON fields are not transport evidence.
    The handshake adapter must prohibit application bytes until this returns.
    """
    if len(exporter) != 48:
        raise IdentityError("TLS_EXPORTER_LENGTH")
    body, credential = store.verify_signed(envelope, domain=SESSION_DOMAIN, purpose="NETWORK", role=role,
                                            organization_id=organization_id)
    exact_fields(body, {"version", "organization_id", "node_id", "key_id", "credential_epoch",
                        "application", "endpoint", "role", "profile_id", "exporter_sha384", "expires_at_ms"})
    if type(body["version"]) is not int or body["version"] != 1 or body["profile_id"] != profile_id:
        raise IdentityError("SESSION_PROFILE")
    integer(body["credential_epoch"], 1)
    expected = {"organization_id": organization_id, "node_id": credential.body["subject_id"],
                "key_id": credential.key_id, "credential_epoch": credential.body["credential_epoch"],
                "application": application, "endpoint": endpoint, "role": role}
    if any(body[k] != value for k, value in expected.items()):
        raise IdentityError("SESSION_IDENTITY_BINDING")
    if endpoint not in credential.body["endpoints"] or application not in credential.body["applications"]:
        raise IdentityError("SESSION_ENDPOINT_OR_APPLICATION")
    if not hmac.compare_digest(credential.body["tls_spki_sha384"], peer_spki_sha384):
        raise IdentityError("TLS_CERTIFICATE_NOT_ENROLLED")
    exporter_digest = store.backend.digest(exporter).hex()
    if not isinstance(body["exporter_sha384"], str) or not hmac.compare_digest(body["exporter_sha384"], exporter_digest):
        raise IdentityError("TLS_EXPORTER_BINDING")
    expiry = integer(body["expires_at_ms"], 1)
    if not store.clock() < expiry <= min(credential.body["expires_at_ms"], store.clock() + 300_000):
        raise IdentityError("SESSION_EXPIRED_OR_EXCESSIVE_LIFETIME")
    if profile_id == "BTX-PQ1-HIGH-V1" and credential.algorithm != "ML-DSA-87":
        raise IdentityError("HIGH_PROFILE_IDENTITY_STRENGTH")
    return SessionIdentity(**{k: body[k] for k in SessionIdentity.__dataclass_fields__})
