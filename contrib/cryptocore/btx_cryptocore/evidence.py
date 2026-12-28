"""PQ signed evidence, durable receipt chains, batches and renewal records."""
from __future__ import annotations

import contextlib
import os
import sqlite3
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

from . import canonical
from .backend import CryptoBackend

SIGNATURE_ALGORITHMS = frozenset({"ML-DSA-44", "ML-DSA-87", "SLH-DSA-SHAKE-128s"})
CONTEXT = b"BTX/CryptoCore/Evidence/v1"
ZERO_HASH = "0" * 96


class EvidenceError(ValueError):
    pass


@dataclass(frozen=True)
class HistoricalKey:
    key_id: str
    algorithm: str
    public_key: bytes
    valid_from_ms: int
    valid_until_ms: int
    revoked_at_ms: int | None = None
    purpose: str = "EVIDENCE"


def sign_document(backend: CryptoBackend, body: dict, key_ref: str,
                  key_id: str, algorithm: str) -> dict:
    if algorithm not in SIGNATURE_ALGORITHMS:
        raise EvidenceError("unqualified evidence signature algorithm")
    canonical.identifier(key_id)
    unsigned = {"version": 1, "canonicalization": "BTXCCJ1", "body": body,
                "signer_key_id": key_id, "algorithm": algorithm}
    signature = backend.sign(key_ref, algorithm, canonical.dumps(unsigned), CONTEXT)
    return {**unsigned, "signature_b64": canonical.b64(signature)}


def verify_document(backend: CryptoBackend, envelope: dict,
                    resolve_key: Callable[[str], HistoricalKey], *, now_ms: int,
                    trusted_observed_at_ms: int | None = None) -> dict:
    canonical.exact_keys(envelope, {"version", "canonicalization", "body", "signer_key_id", "algorithm", "signature_b64"})
    if envelope["version"] != 1 or envelope["canonicalization"] != "BTXCCJ1":
        raise EvidenceError("evidence version")
    key = resolve_key(canonical.identifier(envelope["signer_key_id"]))
    if key.key_id != envelope["signer_key_id"] or key.algorithm != envelope["algorithm"] or key.purpose != "EVIDENCE":
        raise EvidenceError("evidence key binding")
    if key.algorithm not in SIGNATURE_ALGORITHMS:
        raise EvidenceError("evidence algorithm")
    if trusted_observed_at_ms is not None:
        if type(trusted_observed_at_ms) is not int or trusted_observed_at_ms > now_ms:
            raise EvidenceError("invalid trusted observation time")
        evaluated_at = trusted_observed_at_ms
    else:
        evaluated_at = now_ms
    if not key.valid_from_ms <= evaluated_at < key.valid_until_ms:
        raise EvidenceError("key invalid at trusted observation time")
    if key.revoked_at_ms is not None and evaluated_at >= key.revoked_at_ms:
        raise EvidenceError("revoked evidence key")
    body = envelope["body"]
    if type(body) is not dict or type(body.get("created_at_ms")) is not int:
        raise EvidenceError("evidence timestamp missing")
    if not key.valid_from_ms <= body["created_at_ms"] <= evaluated_at:
        raise EvidenceError("evidence chronology")
    unsigned = {k: v for k, v in envelope.items() if k != "signature_b64"}
    if not backend.verify(key.algorithm, key.public_key, canonical.dumps(unsigned),
                          canonical.unb64(envelope["signature_b64"], maximum=65536), CONTEXT):
        raise EvidenceError("evidence signature invalid")
    return body


def record_hash(backend: CryptoBackend, record: dict) -> str:
    return backend.digest(b"BTXCC-RECORD-1\x00" + canonical.dumps(record)).hex()


def _leaf(backend: CryptoBackend, record: dict) -> bytes:
    return backend.digest(b"\x00" + canonical.dumps(record))


def merkle_root(backend: CryptoBackend, records: list[dict]) -> str:
    if not records:
        return backend.digest(b"\x02").hex()
    level = [_leaf(backend, record) for record in records]
    while len(level) > 1:
        level = [backend.digest(b"\x01" + level[i] + level[i + 1]) if i + 1 < len(level)
                 else level[i] for i in range(0, len(level), 2)]
    return level[0].hex()


def merkle_proof(backend: CryptoBackend, records: list[dict], index: int) -> dict:
    if type(index) is not int or not 0 <= index < len(records) or len(records) > 100_000:
        raise EvidenceError("Merkle index or count")
    proof: list[dict] = []
    original, count = index, len(records)
    level = [_leaf(backend, record) for record in records]
    while len(level) > 1:
        if index & 1:
            proof.append({"side": "left", "hash": level[index - 1].hex()})
        elif index + 1 < len(level):
            proof.append({"side": "right", "hash": level[index + 1].hex()})
        level = [backend.digest(b"\x01" + level[i] + level[i + 1]) if i + 1 < len(level)
                 else level[i] for i in range(0, len(level), 2)]
        index //= 2
    return {"version": 1, "index": original, "count": count, "path": proof, "root": level[0].hex()}


def verify_merkle_proof(backend: CryptoBackend, record: dict, proof: dict,
                        expected_root: str, *, expected_count: int | None = None) -> bool:
    try:
        canonical.exact_keys(proof, {"version", "index", "count", "path", "root"})
        canonical.digest_hex(expected_root)
        count, index = proof["count"], proof["index"]
        if (proof["version"] != 1 or proof["root"] != expected_root or type(count) is not int
                or type(index) is not int or not 0 <= index < count <= 100_000 or type(proof["path"]) is not list):
            return False
        if expected_count is not None and count != expected_count:
            return False
        value, offset = _leaf(backend, record), 0
        while count > 1:
            side = "left" if index & 1 else ("right" if index + 1 < count else None)
            if side is not None:
                entry = proof["path"][offset]
                canonical.exact_keys(entry, {"side", "hash"})
                if entry["side"] != side:
                    return False
                sibling = bytes.fromhex(canonical.digest_hex(entry["hash"]))
                value = backend.digest(b"\x01" + (sibling + value if side == "left" else value + sibling))
                offset += 1
            count, index = (count + 1) // 2, index // 2
        return offset == len(proof["path"]) and value.hex() == expected_root
    except (KeyError, IndexError, TypeError, ValueError):
        return False


def verify_batch_inclusion(backend: CryptoBackend, record: dict, proof: dict, batch: dict,
                            resolve_key: Callable[[str], HistoricalKey], *, now_ms: int,
                            trusted_observed_at_ms: int | None = None) -> bool:
    body = verify_document(backend, batch, resolve_key, now_ms=now_ms,
                           trusted_observed_at_ms=trusted_observed_at_ms)
    if body.get("type") != "RECEIPT_BATCH" or type(body.get("count")) is not int:
        raise EvidenceError("signed receipt batch required")
    receipt = verify_document(backend, record, resolve_key, now_ms=now_ms,
                              trusted_observed_at_ms=trusted_observed_at_ms)
    if (not isinstance(proof, dict)
            or type(body.get("first_sequence")) is not int
            or type(body.get("last_sequence")) is not int
            or type(proof.get("index")) is not int
            or type(receipt.get("sequence")) is not int
            or not isinstance(body.get("root"), str)):
        return False
    if (receipt.get("ledger_id") != body.get("ledger_id")
            or receipt["sequence"] != body["first_sequence"] + proof["index"]
            or body["last_sequence"] - body["first_sequence"] + 1 != body["count"]):
        return False
    return verify_merkle_proof(backend, record, proof, body["root"], expected_count=body["count"])


def secure_database(path: str) -> sqlite3.Connection:
    """Application-private database. The caller provisions the parent directory."""
    p = Path(path)
    if not p.is_absolute() or ".." in p.parts:
        raise EvidenceError("absolute private database path required")
    parent = p.parent
    for component in [parent, *parent.parents]:
        st = component.lstat()
        if stat.S_ISLNK(st.st_mode):
            raise EvidenceError("symlink in database path")
    pst = parent.stat()
    if pst.st_mode & 0o077 or pst.st_uid != os.geteuid():
        raise EvidenceError("database parent must be owner-only")
    fd = os.open(p, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_mode & 0o077 or st.st_uid != os.geteuid():
            raise EvidenceError("unsafe database file")
    finally:
        os.close(fd)
    conn = sqlite3.connect(str(p), isolation_level=None, timeout=30)
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


class ReceiptLedger:
    def __init__(self, path: str, backend: CryptoBackend, *, ledger_id: str,
                 key_ref: str, key_id: str, algorithm: str = "ML-DSA-44",
                 clock: Callable[[], int] = lambda: time.time_ns() // 1_000_000):
        self.db = secure_database(path)
        try:
            self.backend, self.ledger_id = backend, canonical.identifier(ledger_id)
            self.key_ref, self.key_id, self.algorithm, self.clock = key_ref, key_id, algorithm, clock
            self.db.execute("CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS receipts (sequence INTEGER PRIMARY KEY, operation_id TEXT UNIQUE NOT NULL, request_hash TEXT NOT NULL, record_hash TEXT UNIQUE NOT NULL, record BLOB NOT NULL)")
            self.db.execute("INSERT OR IGNORE INTO metadata VALUES ('ledger_id', ?)", (ledger_id,))
            if self.db.execute("SELECT value FROM metadata WHERE key='ledger_id'").fetchone()[0] != ledger_id:
                raise EvidenceError("ledger identity mismatch")
        except BaseException:
            self.db.close()
            raise

    def close(self) -> None:
        self.db.close()

    def append(self, operation_id: str, event: dict) -> dict:
        canonical.identifier(operation_id)
        encoded = canonical.dumps(event, max_bytes=1 << 20)
        request_hash = self.backend.digest(b"BTXCC-REQUEST-1\x00" + encoded).hex()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            duplicate = self.db.execute("SELECT request_hash, record FROM receipts WHERE operation_id=?", (operation_id,)).fetchone()
            if duplicate:
                if duplicate[0] != request_hash:
                    raise EvidenceError("operation id reused for different evidence")
                record = canonical.loads(duplicate[1], require_canonical=True)
                self.db.execute("COMMIT")
                return record
            previous = self.db.execute("SELECT sequence, record_hash, record FROM receipts ORDER BY sequence DESC LIMIT 1").fetchone()
            sequence = previous[0] + 1 if previous else 1
            now = self.clock()
            if previous and now < canonical.loads(previous[2])["body"]["created_at_ms"]:
                raise EvidenceError("clock rollback")
            body = {"type": "RECEIPT", "ledger_id": self.ledger_id, "sequence": sequence,
                    "previous_hash": previous[1] if previous else ZERO_HASH,
                    "operation_id": operation_id, "created_at_ms": now, "event": event,
                    "provider_evidence": self.backend.service_evidence()}
            record = sign_document(self.backend, body, self.key_ref, self.key_id, self.algorithm)
            self.db.execute("INSERT INTO receipts VALUES (?,?,?,?,?)",
                            (sequence, operation_id, request_hash, record_hash(self.backend, record), canonical.dumps(record)))
            self.db.execute("COMMIT")
            return record
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def export(self, first: int = 1, last: int | None = None) -> list[dict]:
        if type(first) is not int or first < 1 or (last is not None and (type(last) is not int or last < first)):
            raise EvidenceError("invalid receipt range")
        rows = self.db.execute("SELECT record FROM receipts WHERE sequence>=? AND sequence<=? ORDER BY sequence LIMIT 100001",
                               (first, last if last is not None else (1 << 63) - 1)).fetchall()
        if len(rows) > 100_000:
            raise EvidenceError("receipt batch limit")
        return [canonical.loads(row[0], require_canonical=True) for row in rows]

    def batch(self, first: int, last: int, previous_batch_hash: str = ZERO_HASH) -> dict:
        canonical.digest_hex(previous_batch_hash)
        records = self.export(first, last)
        if len(records) != last - first + 1:
            raise EvidenceError("missing batch receipt")
        body = {"type": "RECEIPT_BATCH", "ledger_id": self.ledger_id,
                "first_sequence": first, "last_sequence": last, "count": len(records),
                "root": merkle_root(self.backend, records), "previous_batch_hash": previous_batch_hash,
                "created_at_ms": self.clock()}
        return sign_document(self.backend, body, self.key_ref, self.key_id, self.algorithm)

    def checkpoint(self, *, application_state_digest: str | None = None) -> dict:
        """Produce a signed head for an independently monotonic witness.

        Saving this beside the same restorable database is not an external anchor.
        The caller snapshots related policy state under its own write lock and
        binds its digest here when financial-state rollback protection is needed.
        """
        if application_state_digest is not None:
            canonical.digest_hex(application_state_digest)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            head = self.db.execute("SELECT sequence,record_hash FROM receipts ORDER BY sequence DESC LIMIT 1").fetchone()
            body = {"type": "LEDGER_CHECKPOINT", "ledger_id": self.ledger_id,
                    "sequence": head[0] if head else 0, "head_hash": head[1] if head else ZERO_HASH,
                    "application_state_digest": application_state_digest, "created_at_ms": self.clock()}
            signed = sign_document(self.backend, body, self.key_ref, self.key_id, self.algorithm)
            self.db.execute("COMMIT")
            return signed
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def assert_checkpoint(self, checkpoint: dict, resolve_key: Callable[[str], HistoricalKey], *,
                           now_ms: int, trusted_observed_at_ms: int | None = None,
                           application_state_digest: str | None = None) -> dict:
        body = verify_document(self.backend, checkpoint, resolve_key, now_ms=now_ms,
                               trusted_observed_at_ms=trusted_observed_at_ms)
        canonical.exact_keys(body, {"type", "ledger_id", "sequence", "head_hash", "application_state_digest", "created_at_ms"})
        if body["type"] != "LEDGER_CHECKPOINT" or body["ledger_id"] != self.ledger_id or type(body["sequence"]) is not int or body["sequence"] < 0:
            raise EvidenceError("checkpoint identity or sequence")
        canonical.digest_hex(body["head_hash"])
        if application_state_digest is not None and body["application_state_digest"] != canonical.digest_hex(application_state_digest):
            raise EvidenceError("application snapshot differs from independently anchored state")
        self.db.execute("BEGIN")
        try:
            head = self.db.execute("SELECT sequence,record_hash FROM receipts ORDER BY sequence DESC LIMIT 1").fetchone()
            local_sequence = head[0] if head else 0
            if local_sequence < body["sequence"]:
                raise EvidenceError("ledger rollback behind independently anchored checkpoint")
            anchored = self.db.execute("SELECT record_hash FROM receipts WHERE sequence=?", (body["sequence"],)).fetchone()
            if (anchored[0] if anchored else ZERO_HASH) != body["head_hash"] or (body["sequence"] > 0 and anchored is None):
                raise EvidenceError("ledger divergence from independently anchored checkpoint")
            suffix = self.export(body["sequence"] + 1)
            final_hash = verify_chain(self.backend, suffix, resolve_key, now_ms=now_ms,
                                      ledger_id=self.ledger_id, first_sequence=body["sequence"] + 1,
                                      previous_hash=body["head_hash"],
                                      trusted_observed_at_ms=trusted_observed_at_ms)
            if final_hash != (head[1] if head else ZERO_HASH):
                raise EvidenceError("ledger suffix verification failure")
            self.db.execute("COMMIT")
            return {"anchored_sequence": body["sequence"], "local_sequence": local_sequence, "head_hash": final_hash}
        except BaseException:
            self.db.execute("ROLLBACK")
            raise


def verify_chain(backend: CryptoBackend, records: Iterable[dict],
                 resolve_key: Callable[[str], HistoricalKey], *, now_ms: int,
                 ledger_id: str, first_sequence: int = 1, previous_hash: str = ZERO_HASH,
                 trusted_observed_at_ms: int | None = None) -> str:
    canonical.digest_hex(previous_hash)
    sequence, last_time = first_sequence, -1
    for record in records:
        body = verify_document(backend, record, resolve_key, now_ms=now_ms,
                               trusted_observed_at_ms=trusted_observed_at_ms)
        if (body.get("type") != "RECEIPT" or body.get("ledger_id") != ledger_id
                or body.get("sequence") != sequence or body.get("previous_hash") != previous_hash
                or body["created_at_ms"] < last_time):
            raise EvidenceError("receipt chain discontinuity")
        previous_hash = record_hash(backend, record)
        last_time, sequence = body["created_at_ms"], sequence + 1
    return previous_hash


def renew_evidence(backend: CryptoBackend, historical_records: list[dict], *,
                   verify_historical: Callable[[dict], Any], key_ref: str, key_id: str,
                   algorithm: str, created_at_ms: int, anchor_ref: str) -> dict:
    if not historical_records or len(historical_records) > 100_000:
        raise EvidenceError("renewal count")
    canonical.identifier(anchor_ref, maximum=512)
    for record in historical_records:
        verify_historical(record)
    body = {"type": "EVIDENCE_RENEWAL", "created_at_ms": created_at_ms,
            "root": merkle_root(backend, historical_records), "count": len(historical_records),
            "anchor_ref": anchor_ref, "previous_encoding": "BTXCCJ1",
            "provider_evidence": backend.service_evidence()}
    return sign_document(backend, body, key_ref, key_id, algorithm)
