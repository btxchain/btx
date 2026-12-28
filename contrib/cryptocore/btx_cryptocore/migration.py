"""Authenticated storage containers and recoverable offline migration.

Only the conversion readers use legacy cryptography. New writes use CryptoCore
AES-256-GCM with an internally generated IV for every record, and AES key wrap.
No plaintext temporary file is ever created. Public on-chain formats are unchanged.
"""
from __future__ import annotations

import contextlib
import ctypes
import fcntl
import hashlib
import hmac
import io
import os
import re
import sqlite3
import stat
import struct
import tempfile
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterable, Iterator

from . import canonical
from .backend import CryptoBackend, content_digest
from .evidence import secure_database

MAGIC = b"BTXCCAE1"
CHUNK = 1 << 20
MAX_CHUNKS = 1 << 20
MAX_HEADER = 16 << 10
LEGACY_LIMIT = 64 << 20


class MigrationError(ValueError):
    pass


def _exact(stream: BinaryIO, length: int) -> bytes:
    out = bytearray()
    while len(out) < length:
        part = stream.read(length - len(out))
        if not part:
            raise MigrationError("truncated encrypted container")
        out.extend(part)
    return bytes(out)


def _chunks(stream: BinaryIO) -> Iterator[bytes]:
    while True:
        data = stream.read(CHUNK)
        if not data:
            return
        yield data


def _aad(header_hash: bytes, kind: int, index: int, length: int) -> bytes:
    return b"BTXCCAE1-RECORD\x00" + header_hash + bytes([kind]) + struct.pack(">QI", index, length)


def write_artifact(backend: CryptoBackend, output: BinaryIO, plaintext: Iterable[bytes], *,
                   kek_ref: str, artifact_id: str, source_digest: str,
                   source_format: str, key_origin: str) -> dict:
    canonical.identifier(kek_ref)
    canonical.identifier(artifact_id)
    canonical.digest_hex(source_digest)
    if source_format not in {"BTXENC2", "BTXAUTH1-EXPORT", "BTXCCAE1", "PLAINTEXT_IMPORT"}:
        raise MigrationError("source format")
    if key_origin not in {"NATIVE_GENERATED", "IMPORTED_LEGACY", "EXTERNAL_VALIDATED", "DATA_ONLY"}:
        raise MigrationError("key origin")
    if source_format in {"BTXENC2", "BTXAUTH1-EXPORT"} and key_origin != "IMPORTED_LEGACY":
        raise MigrationError("legacy conversion must preserve imported provenance")
    key = bytearray(backend.random(32))
    try:
        header = {"version": 2, "cipher": "AES-256-GCM", "wrap": "AES-256-KWP",
                  "kek_ref": kek_ref, "wrapped_key_b64": canonical.b64(backend.wrap_key(kek_ref, bytes(key))),
                  "artifact_id": artifact_id, "chunk_bytes": CHUNK,
                  "source_digest_algorithm": "BTXCC-CONTENT-1", "source_digest": source_digest,
                  "source_format": source_format, "key_origin": key_origin}
        encoded = canonical.dumps(header, max_bytes=MAX_HEADER)
        header_hash = backend.digest(MAGIC + encoded)
        output.write(MAGIC + struct.pack(">I", len(encoded)) + encoded)
        seen: set[bytes] = set()
        count, total = 0, 0
        state = backend.digest(b"BTXCC-CONTENT-1\x00")
        short = False
        for block in plaintext:
            if type(block) is not bytes or not block or len(block) > CHUNK or short or count >= MAX_CHUNKS:
                raise MigrationError("plaintext chunking or size limit")
            short = len(block) < CHUNK
            nonce, ciphertext, tag = backend.seal(bytes(key), block, _aad(header_hash, 1, count, len(block)))
            if nonce in seen:
                raise MigrationError("repeated encryption IV")
            seen.add(nonce)
            if len(nonce) != 12 or len(tag) != 16 or len(ciphertext) != len(block):
                raise MigrationError("invalid AEAD result")
            output.write(b"\x01" + struct.pack(">QI", count, len(ciphertext)) + nonce + ciphertext + tag)
            state = backend.digest(b"\x01" + state + count.to_bytes(8, "big") + len(block).to_bytes(4, "big") + block)
            count, total = count + 1, total + len(block)
        digest = backend.digest(b"\x02" + state + count.to_bytes(8, "big") + total.to_bytes(8, "big")).hex()
        footer = canonical.dumps({"count": count, "length": total, "content_digest": digest})
        nonce, ciphertext, tag = backend.seal(bytes(key), footer, _aad(header_hash, 2, count, len(footer)))
        if nonce in seen or len(nonce) != 12 or len(tag) != 16 or len(ciphertext) != len(footer):
            raise MigrationError("invalid final AEAD result")
        output.write(b"\x02" + struct.pack(">QI", count, len(ciphertext)) + nonce + ciphertext + tag)
        return {"header": header, "count": count, "length": total, "content_digest": digest}
    finally:
        key[:] = b"\x00" * len(key)


def _scan_artifact(backend: CryptoBackend, stream: BinaryIO, *, expected_kek_ref: str,
                    sink: Callable[[bytes], Any] | None = None,
                    expected_artifact_id: str | None = None) -> dict:
    if _exact(stream, 8) != MAGIC:
        raise MigrationError("encrypted container version")
    length = struct.unpack(">I", _exact(stream, 4))[0]
    if not 0 < length <= MAX_HEADER:
        raise MigrationError("encrypted header length")
    encoded = _exact(stream, length)
    header = canonical.loads(encoded, max_bytes=MAX_HEADER, require_canonical=True)
    canonical.exact_keys(header, {"version", "cipher", "wrap", "kek_ref", "wrapped_key_b64", "artifact_id", "chunk_bytes", "source_digest_algorithm", "source_digest", "source_format", "key_origin"})
    # Package 1 wrote RFC 5649 KWP but labelled that field KW. The authenticated
    # version-1 reader preserves that exact historical implementation. Version 2
    # names KWP correctly; no format is guessed from unauthenticated ciphertext.
    if ((header["version"], header["wrap"]) not in {(1, "AES-256-KW"), (2, "AES-256-KWP")}
            or header["cipher"] != "AES-256-GCM"
            or header["chunk_bytes"] != CHUNK or header["kek_ref"] != expected_kek_ref
            or header["source_digest_algorithm"] != "BTXCC-CONTENT-1"
            or (expected_artifact_id is not None and header["artifact_id"] != expected_artifact_id)):
        raise MigrationError("encrypted profile or identity mismatch")
    canonical.identifier(header["artifact_id"])
    canonical.digest_hex(header["source_digest"])
    key = bytearray(backend.unwrap_key(expected_kek_ref, canonical.unb64(header["wrapped_key_b64"], maximum=128)))
    try:
        header_hash = backend.digest(MAGIC + encoded)
        state, count, total, short = backend.digest(b"BTXCC-CONTENT-1\x00"), 0, 0, False
        seen: set[bytes] = set()
        while True:
            kind = _exact(stream, 1)[0]
            index, size = struct.unpack(">QI", _exact(stream, 12))
            if kind not in {1, 2} or index != count or not 0 < size <= CHUNK or count > MAX_CHUNKS:
                raise MigrationError("encrypted record framing")
            nonce, ciphertext, tag = _exact(stream, 12), _exact(stream, size), _exact(stream, 16)
            if nonce in seen:
                raise MigrationError("repeated encrypted record IV")
            seen.add(nonce)
            plain = backend.open(bytes(key), nonce, ciphertext, tag, _aad(header_hash, kind, index, size))
            if kind == 1:
                if short or count >= MAX_CHUNKS:
                    raise MigrationError("noncanonical chunking")
                short = size < CHUNK
                state = backend.digest(b"\x01" + state + count.to_bytes(8, "big") + size.to_bytes(4, "big") + plain)
                count, total = count + 1, total + size
                if sink:
                    sink(plain)
            else:
                footer = canonical.loads(plain, max_bytes=4096, require_canonical=True)
                digest = backend.digest(b"\x02" + state + count.to_bytes(8, "big") + total.to_bytes(8, "big")).hex()
                if footer != {"count": count, "length": total, "content_digest": digest} or stream.read(1):
                    raise MigrationError("final authentication or trailing data")
                return {"header": header, **footer}
    finally:
        key[:] = b"\x00" * len(key)


def verify_artifact(backend: CryptoBackend, stream: BinaryIO, *, kek_ref: str,
                     expected_artifact_id: str | None = None) -> dict:
    return _scan_artifact(backend, stream, expected_kek_ref=kek_ref,
                          expected_artifact_id=expected_artifact_id)


def read_verified_artifact(backend: CryptoBackend, stream: BinaryIO, *, kek_ref: str,
                           sink: Callable[[bytes], Any], expected_artifact_id: str | None = None) -> dict:
    """Authenticate the complete object before releasing any plaintext to sink.

    An internal anonymous snapshot contains only ciphertext. A complete first
    pass authenticates that immutable snapshot; the second pass releases its
    plaintext. Changes to the caller's stream cannot create a verification/use
    race. Plaintext is never spilled to a temporary file.
    """
    maximum = MAX_HEADER + MAX_CHUNKS * (CHUNK + 41) + CHUNK + 128
    with tempfile.SpooledTemporaryFile(max_size=8 << 20, mode="w+b") as snapshot:
        total = 0
        while True:
            block = stream.read(CHUNK)
            if not block: break
            total += len(block)
            if total > maximum: raise MigrationError("encrypted container size limit")
            snapshot.write(block)
        snapshot.seek(0)
        info = verify_artifact(backend, snapshot, kek_ref=kek_ref, expected_artifact_id=expected_artifact_id)
        snapshot.seek(0)
        actual = _scan_artifact(backend, snapshot, expected_kek_ref=kek_ref, sink=sink,
                                expected_artifact_id=info["header"]["artifact_id"])
        if actual != info:
            raise MigrationError("encrypted snapshot integrity failure")
        return info


class BtxEnc2Decoder:
    """Bounded historical decoder; libsodium supplies XChaCha20-Poly1305.

    This conversion service is explicitly outside the approved cryptographic
    service profile. The resulting container records IMPORTED_LEGACY provenance.
    """
    def __init__(self, secret32: bytes, *, sodium_library: str):
        if len(secret32) != 32 or not Path(sodium_library).is_absolute():
            raise MigrationError("legacy decoder key or library path")
        p = Path(sodium_library)
        for component in [p, *p.parents]:
            st = component.lstat()
            if stat.S_ISLNK(st.st_mode) or st.st_mode & 0o022:
                raise MigrationError("unsafe legacy library path")
        self.secret = secret32
        self.lib = ctypes.CDLL(str(p))
        self.lib.sodium_init.argtypes = []
        self.lib.sodium_init.restype = ctypes.c_int
        if self.lib.sodium_init() < 0:
            raise MigrationError("legacy cryptographic library initialization")
        self.decrypt = self.lib.crypto_aead_xchacha20poly1305_ietf_decrypt
        self.decrypt.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulonglong), ctypes.c_void_p,
                                 ctypes.c_void_p, ctypes.c_ulonglong, ctypes.c_void_p, ctypes.c_ulonglong,
                                 ctypes.c_void_p, ctypes.c_void_p]
        self.decrypt.restype = ctypes.c_int

    def __call__(self, stream: BinaryIO) -> Iterator[bytes]:
        encrypted = stream.read(LEGACY_LIMIT + 1)
        if len(encrypted) > LEGACY_LIMIT or len(encrypted) < 48 or not encrypted.startswith(b"BTXENC2\x00"):
            raise MigrationError("invalid or oversized BTXENC2")
        # Exact historical HKDF-SHA384: empty salt, fixed info, 32 output bytes.
        prk = hmac.new(b"", self.secret, hashlib.sha384).digest()
        key = bytearray(hmac.new(prk, b"BTX/ReleaseCipher/v1\x01", hashlib.sha384).digest()[:32])
        output = ctypes.create_string_buffer(len(encrypted) - 48)
        output_len = ctypes.c_ulonglong()
        try:
            result = self.decrypt(output, ctypes.byref(output_len), None, encrypted[32:], len(encrypted) - 32,
                                  None, 0, encrypted[8:32], bytes(key))
            if result != 0 or output_len.value != len(encrypted) - 48:
                raise MigrationError("legacy authentication failed")
            for offset in range(0, output_len.value, CHUNK):
                yield output.raw[offset:min(offset + CHUNK, output_len.value)]
        finally:
            key[:] = b"\x00" * len(key)
            ctypes.memset(output, 0, len(output))


class WalletAuthenticatedDecoder:
    """Convert an authenticated per-secret export, never edit a wallet database.

    Input is BTXCCJ1 with format, purpose, iv_b64 (raw uint256 memory order),
    ciphertext_b64. Old unauthenticated CBC records are rejected.
    """
    def __init__(self, master_key32: bytes):
        if len(master_key32) != 32:
            raise MigrationError("wallet master key size")
        self.master_key = master_key32

    def __call__(self, stream: BinaryIO) -> Iterator[bytes]:
        from cryptography.hazmat.primitives import padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        record = canonical.loads(stream.read(LEGACY_LIMIT + 1), max_bytes=LEGACY_LIMIT)
        canonical.exact_keys(record, {"format", "purpose", "iv_b64", "ciphertext_b64"})
        if record["format"] != "BTXAUTH1-EXPORT" or type(record["purpose"]) is not str or len(record["purpose"].encode("utf-8")) > 110:
            raise MigrationError("wallet secret export format")
        iv = canonical.unb64(record["iv_b64"], maximum=32)
        ciphertext = canonical.unb64(record["ciphertext_b64"], maximum=LEGACY_LIMIT)
        if len(iv) != 32 or len(ciphertext) < 56 or not ciphertext.startswith(b"BTXAUTH1"):
            raise MigrationError("authenticated wallet export required")
        purpose = record["purpose"].encode("utf-8")
        prk = hmac.new(b"BTX-Wallet-Secret-MAC-V1", self.master_key, hashlib.sha256).digest()
        mac_key = hmac.new(prk, b"wallet-secret-mac:" + purpose + b"\x01", hashlib.sha256).digest()
        raw = ciphertext[40:]
        expected = hmac.new(mac_key, b"BTXAUTH1" + purpose + iv + raw, hashlib.sha256).digest()
        if not hmac.compare_digest(ciphertext[8:40], expected) or len(raw) % 16:
            raise MigrationError("wallet secret authentication failed")
        decryptor = Cipher(algorithms.AES(self.master_key), modes.CBC(iv[:16])).decryptor()
        padded = decryptor.update(raw) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        plain = unpadder.update(padded) + unpadder.finalize()
        for offset in range(0, len(plain), CHUNK):
            yield plain[offset:offset + CHUNK]


class MigrationManager:
    """Serialize offline replacement with authenticated recovery checkpoints.

    Root must be a pre-provisioned private directory. Managed files use a single
    basename; directory traversal, symlinks and hardlinks are never followed.
    Existing writers must use the same lock or be stopped for migration.
    """
    def __init__(self, root: str, backend: CryptoBackend, *, kek_ref: str,
                 checkpoint: Callable[[str], Any] = lambda stage: None):
        self.root = Path(root)
        if not self.root.is_absolute() or ".." in self.root.parts:
            raise MigrationError("absolute migration directory required")
        for component in [self.root, *self.root.parents]:
            st = component.lstat()
            if stat.S_ISLNK(st.st_mode):
                raise MigrationError("symlink migration directory")
        st = self.root.stat()
        if st.st_mode & 0o077 or st.st_uid != os.geteuid() or not stat.S_ISDIR(st.st_mode):
            raise MigrationError("migration directory must be owner-only")
        self.backend, self.kek_ref, self.checkpoint = backend, kek_ref, checkpoint
        self.directory_fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.lock_fd = -1
        self.db = None
        try:
            self.lock_fd = os.open(".cryptocore-migration.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600, dir_fd=self.directory_fd)
            self._check_fd(self.lock_fd)
            self.db = secure_database(str(self.root / ".cryptocore-migrations.sqlite"))
            self.db.execute("CREATE TABLE IF NOT EXISTS migrations (id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, source_digest TEXT NOT NULL, source_format TEXT NOT NULL, state TEXT NOT NULL, result BLOB)")
        except BaseException:
            if self.db is not None:
                self.db.close()
            if self.lock_fd >= 0:
                os.close(self.lock_fd)
            os.close(self.directory_fd)
            raise

    def close(self) -> None:
        self.db.close()
        os.close(self.lock_fd)
        os.close(self.directory_fd)

    @staticmethod
    def _name(name: str) -> str:
        if type(name) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}", name) or name in {".", ".."}:
            raise MigrationError("unsafe migration basename")
        return name

    @staticmethod
    def _check_fd(fd: int) -> os.stat_result:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_mode & 0o077 or st.st_uid != os.geteuid():
            raise MigrationError("migration file must be private, regular, single-link")
        return st

    def _open(self, name: str, *, new: bool = False) -> BinaryIO:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL if new else os.O_RDONLY
        fd = os.open(name, flags | os.O_NOFOLLOW, 0o600, dir_fd=self.directory_fd)
        try:
            self._check_fd(fd)
            return os.fdopen(fd, "wb" if new else "rb")
        except BaseException:
            os.close(fd)
            raise

    def _exists(self, name: str) -> bool:
        try:
            st = os.stat(name, dir_fd=self.directory_fd, follow_symlinks=False)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise MigrationError("unexpected migration file type")
            return True
        except FileNotFoundError:
            return False

    @contextlib.contextmanager
    def _locked(self):
        fcntl.flock(self.lock_fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(self.lock_fd, fcntl.LOCK_UN)

    def _state(self, migration_id: str, state: str, result: dict | None = None) -> None:
        self.db.execute("UPDATE migrations SET state=?,result=COALESCE(?,result) WHERE id=?",
                        (state, canonical.dumps(result) if result is not None else None, migration_id))
        self.checkpoint(state)

    def _digest_file(self, name: str) -> str:
        with self._open(name) as stream:
            before = os.fstat(stream.fileno())
            digest, _ = content_digest(self.backend, _chunks(stream))
            after = os.fstat(stream.fileno())
            if (before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise MigrationError("source changed during read")
            return digest

    def migrate(self, name: str, decoder: Callable[[BinaryIO], Iterable[bytes]], *,
                source_format: str, key_origin: str = "IMPORTED_LEGACY") -> dict:
        name = self._name(name)
        if source_format == "PLAINTEXT_IMPORT":
            raise MigrationError("in-place plaintext migration prohibited; use write_artifact to a separate private destination")
        with self._locked():
            if self.db.execute("SELECT 1 FROM migrations WHERE name=?", (name,)).fetchone():
                raise MigrationError("existing migration requires recovery or explicit retirement")
            source_digest = self._digest_file(name)
            migration_id = self.backend.random(16).hex()
            stage = "." + migration_id + ".staged"
            self.db.execute("INSERT INTO migrations VALUES (?,?,?,?,?,NULL)",
                            (migration_id, name, source_digest, source_format, "WRITING"))
            self.checkpoint("WRITING")
            try:
                with self._open(name) as source, self._open(stage, new=True) as target:
                    result = write_artifact(self.backend, target, decoder(source), kek_ref=self.kek_ref,
                                            artifact_id=migration_id, source_digest=source_digest,
                                            source_format=source_format, key_origin=key_origin)
                    target.flush()
                    os.fsync(target.fileno())
                os.fsync(self.directory_fd)
                with self._open(stage) as target:
                    checked = verify_artifact(self.backend, target, kek_ref=self.kek_ref, expected_artifact_id=migration_id)
                if result != checked or self._digest_file(name) != source_digest:
                    raise MigrationError("migration verification failed")
                self._state(migration_id, "STAGED", result)
                return self._recover_locked(migration_id)
            except BaseException:
                # The checkpoint remains actionable. Recovery never trusts a
                # partial ciphertext or overwrites a changed source.
                raise

    def recover(self, migration_id: str) -> dict:
        with self._locked():
            return self._recover_locked(migration_id)

    def _recover_locked(self, migration_id: str) -> dict:
        if not re.fullmatch(r"[0-9a-f]{32}", migration_id):
            raise MigrationError("migration id")
        row = self.db.execute("SELECT name,source_digest,source_format,state,result FROM migrations WHERE id=?", (migration_id,)).fetchone()
        if row is None:
            raise MigrationError("unknown migration")
        name, source_digest, source_format, state, encoded_result = row
        self._name(name)
        canonical.digest_hex(source_digest)
        stage, backup = "." + migration_id + ".staged", "." + migration_id + ".backup"
        if state == "WRITING":
            if not self._exists(name) or self._digest_file(name) != source_digest or self._exists(backup):
                raise MigrationError("incomplete migration source mismatch")
            if self._exists(stage):
                os.unlink(stage, dir_fd=self.directory_fd)
                os.fsync(self.directory_fd)
            self._state(migration_id, "ABORTED")
            return {"migration_id": migration_id, "state": "ABORTED", "source_preserved": True}
        if state in {"ABORTED", "ROLLED_BACK"}:
            if not self._exists(name) or self._digest_file(name) != source_digest:
                raise MigrationError("preserved source changed")
            return {"migration_id": migration_id, "state": state, "source_preserved": True}
        if state == "ROLLING_BACK":
            return self._rollback_locked(migration_id)
        result = canonical.loads(encoded_result, require_canonical=True)
        if result["header"]["artifact_id"] != migration_id or result["header"]["source_digest"] != source_digest:
            raise MigrationError("journal artifact binding")
        if state == "STAGED":
            with self._open(stage) as stream:
                checked = verify_artifact(self.backend, stream, kek_ref=self.kek_ref, expected_artifact_id=migration_id)
            if checked != result:
                raise MigrationError("staged result mismatch")
            if self._exists(backup):
                if self._exists(name) or self._digest_file(backup) != source_digest:
                    raise MigrationError("backup recovery conflict")
            else:
                if not self._exists(name) or self._digest_file(name) != source_digest:
                    raise MigrationError("source replacement refused")
                os.rename(name, backup, src_dir_fd=self.directory_fd, dst_dir_fd=self.directory_fd)
                os.fsync(self.directory_fd)
                self.checkpoint("SOURCE_RENAMED")
            self._state(migration_id, "BACKED_UP")
            state = "BACKED_UP"
        if state == "BACKED_UP":
            if not self._exists(backup) or self._digest_file(backup) != source_digest:
                raise MigrationError("backup verification failed")
            if self._exists(stage):
                if self._exists(name):
                    raise MigrationError("destination occupied")
                with self._open(stage) as stream:
                    if verify_artifact(self.backend, stream, kek_ref=self.kek_ref, expected_artifact_id=migration_id) != result:
                        raise MigrationError("staged object changed")
                os.rename(stage, name, src_dir_fd=self.directory_fd, dst_dir_fd=self.directory_fd)
                os.fsync(self.directory_fd)
                self.checkpoint("DESTINATION_RENAMED")
            with self._open(name) as stream:
                if verify_artifact(self.backend, stream, kek_ref=self.kek_ref, expected_artifact_id=migration_id) != result:
                    raise MigrationError("installed object verification failed")
            self._state(migration_id, "COMMITTED")
            state = "COMMITTED"
        if state not in {"COMMITTED", "RETIRED"}:
            raise MigrationError("unknown migration state")
        with self._open(name) as stream:
            if verify_artifact(self.backend, stream, kek_ref=self.kek_ref, expected_artifact_id=migration_id) != result:
                raise MigrationError("committed object changed")
        return {"migration_id": migration_id, "state": state, "result": result, "backup_retained": self._exists(backup)}

    def rollback(self, migration_id: str) -> dict:
        with self._locked():
            return self._rollback_locked(migration_id)

    def _rollback_locked(self, migration_id: str) -> dict:
        if not re.fullmatch(r"[0-9a-f]{32}", migration_id):
            raise MigrationError("migration id")
        row = self.db.execute("SELECT name,source_digest,state FROM migrations WHERE id=?", (migration_id,)).fetchone()
        if not row or row[2] not in {"STAGED", "BACKED_UP", "COMMITTED", "ROLLING_BACK"}:
            raise MigrationError("migration not rollbackable")
        name, digest, state = row
        self._name(name)
        canonical.digest_hex(digest)
        if state != "ROLLING_BACK":
            self._state(migration_id, "ROLLING_BACK")
        backup, staged = "." + migration_id + ".backup", "." + migration_id + ".staged"
        if not self._exists(backup):
            if self._digest_file(name) != digest:
                raise MigrationError("rollback source mismatch")
        else:
            if self._digest_file(backup) != digest:
                raise MigrationError("rollback backup mismatch")
            if self._exists(name):
                with self._open(name) as stream:
                    verify_artifact(self.backend, stream, kek_ref=self.kek_ref, expected_artifact_id=migration_id)
                if self._exists(staged):
                    raise MigrationError("rollback stage collision")
                os.rename(name, staged, src_dir_fd=self.directory_fd, dst_dir_fd=self.directory_fd)
                os.fsync(self.directory_fd)
                self.checkpoint("ROLLBACK_NEW_RENAMED")
            os.rename(backup, name, src_dir_fd=self.directory_fd, dst_dir_fd=self.directory_fd)
            os.fsync(self.directory_fd)
            self.checkpoint("ROLLBACK_SOURCE_RESTORED")
        self._state(migration_id, "ROLLED_BACK")
        return {"migration_id": migration_id, "state": "ROLLED_BACK", "source_preserved": True}

    def status(self) -> list[dict]:
        return [{"migration_id": row[0], "name": row[1], "state": row[2]}
                for row in self.db.execute("SELECT id,name,state FROM migrations ORDER BY rowid")]

    def retire_backup(self, migration_id: str, *, independently_verified_recovery: bool) -> dict:
        if independently_verified_recovery is not True:
            raise MigrationError("independent recovery verification required")
        with self._locked():
            result = self._recover_locked(migration_id)
            if result["state"] not in {"COMMITTED", "RETIRED"}:
                raise MigrationError("migration not committed")
            backup = "." + migration_id + ".backup"
            if self._exists(backup):
                os.unlink(backup, dir_fd=self.directory_fd)
                os.fsync(self.directory_fd)
            self._state(migration_id, "RETIRED")
            return {**result, "state": "RETIRED", "backup_retained": False}
