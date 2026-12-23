# Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
"""Buyer for one pinned public ComputeNet purchase.

The buyer drives the existing native RPC client. It discovers signed offers,
requests one exact quote, checks the purchase bindings, and submits requester
records only after an explicit owner mandate is supplied. Original operation
ids and signed bytes are written to the journal before the RPC that submits
them. A lost local quote is not requested again. A lost reservation, job,
start, acceptance, or cancel is retried with the original bytes.

This module does not sign an owner mandate, renew a lease, select a second
provider, or spend while listing offers. Native CryptoCore remains the signer
and verifier. A queued mailbox record is not delivery, acceptance, or payment.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
from typing import Any

from computenet import (
    MAX_ATOMS,
    ComputeNetClient,
    ComputeNetError,
    PageRequest,
    ProtocolError,
    QuoteRequest,
    SignedEnvelope,
    TransportError,
    _identity,
    cumulative_atoms,
)


PUBLIC_PROFILE = "btx-cpu-matmul-v1"
PINNED_ISOLATION = "linux-exec-sealed-seccomp-cpu-v1"
ZERO_ID = "0" * 64
OUTPUT_BYTES = 32
PRIVATE_VALIDITY_MAX_MS = 23 * 60 * 60 * 1000
JOURNAL_VERSION = 1
JOURNAL_BYTES = 1 << 20
# The node mailbox holds at most 8192 records and a page holds 64.
MAX_PAGES = 128
SIGNER_KINDS = frozenset({"quote_request", "reservation", "job", "start", "acceptance", "cancel"})
PROVIDER_KINDS = frozenset({
    "offer", "quote", "lease_ack", "ready", "usage", "fault", "stop", "result", "capability",
})
OFFER_FIELDS = frozenset({
    "asset", "capacity_slots", "egress_policy", "isolation_profile", "max_active_ms",
    "policy_digest", "price_atoms_per_hour", "profile_id", "region", "runtime_profile",
})
QUOTE_FIELDS = frozenset({
    "artifact_digest", "asset", "fee_cap_atoms", "input_digest", "max_active_ms", "max_atoms",
    "offer_id", "policy_digest", "price_atoms_per_hour", "profile_id", "ready_deadline_ms",
    "request_id", "requester_identity", "runtime_profile", "slots",
})
MANDATE_FIELDS = frozenset({
    "asset", "max_active_ms", "max_atoms", "provider_identity", "quote_id",
    "requester_identity", "revocation_epoch", "slots",
})
ACK_FIELDS = frozenset({"attempt_id", "lease_id", "max_active_ms", "profile_id", "quote_id"})
READY_FIELDS = frozenset({
    "artifact_digest", "attempt_id", "job_id", "lease_id", "meter_epoch", "policy_digest",
    "profile_id", "quote_id", "sandbox_profile",
})
USAGE_FIELDS = frozenset({
    "attempt_id", "cumulative_active_ms", "cumulative_charge_atoms", "evidence_digest",
    "job_id", "lease_id", "meter_epoch", "prev_receipt_id", "profile_id", "quote_id",
    "receipt_sequence", "window_end_ns", "window_start_ns",
})
RESULT_FIELDS = frozenset({
    "attempt_id", "evidence_digest", "job_id", "lease_id", "output_digest", "output_hex",
    "output_size_bytes", "result_class",
})
_DECIMAL = re.compile(r"^(0|[1-9][0-9]*)$")
_HEX_ID = re.compile(r"[0-9a-f]{64}")
_TOKEN = re.compile(r"[A-Za-z0-9_.:-]{1,128}")


class BuyerError(ComputeNetError):
    """The buyer stopped. Nothing in this process retries the failed step."""


class TermsRejected(BuyerError):
    """The signed record does not match the pinned purchase."""


class MandateRequired(BuyerError):
    """Reserve needs an owner-signed mandate. The buyer does not create one."""


class OutcomeUnknown(BuyerError):
    """A previous attempt may have reached the node. A replacement is refused."""


class NotObserved(BuyerError):
    """The required provider record is not in the local evidence page."""


def cpu_input_digest(seed: int, dimension: int, iterations: int) -> str:
    """SHA-256 of the published CPU input encoding.

    The bytes are the native writer layout: a 32-bit length and the ASCII
    domain, a 32-bit length and ``btx-cpu-matmul-v1``, then big-endian seed,
    dimension, and iterations. The provider still checks this digest with
    CryptoCore before preparing a job.
    """

    def text(value: str) -> bytes:
        raw = value.encode("ascii")
        if len(raw) > 256:
            raise ValueError("CPU input label exceeds the native string bound")
        return len(raw).to_bytes(4, "big") + raw

    if type(seed) is not int or isinstance(seed, bool) or not 0 <= seed <= (1 << 64) - 1:
        raise ValueError("workload seed must be an integer from 0 through 2^64-1")
    if type(dimension) is not int or isinstance(dimension, bool) or not 16 <= dimension <= 64:
        raise ValueError("workload dimension must be an integer from 16 through 64")
    if type(iterations) is not int or isinstance(iterations, bool) or not 1 <= iterations <= 1_000_000:
        raise ValueError("workload iterations must be an integer from 1 through 1000000")
    payload = b"".join((
        text("BTX/ComputeNet/CPUInput/v1"),
        text(PUBLIC_PROFILE),
        seed.to_bytes(8, "big"),
        dimension.to_bytes(4, "big"),
        iterations.to_bytes(8, "big"),
    ))
    return hashlib.sha256(payload).hexdigest()


def _decimal(value: Any, name: str, minimum: int = 0, maximum: int = MAX_ATOMS) -> int:
    if isinstance(value, bool) or value is None:
        raise ProtocolError(f"{name} must be a canonical integer")
    if type(value) is int:
        text = str(value)
    elif isinstance(value, str):
        text = value
    else:
        raise ProtocolError(f"{name} must be a canonical integer")
    if _DECIMAL.fullmatch(text) is None or len(text) > 20:
        raise ProtocolError(f"{name} must be a canonical integer")
    number = int(text)
    if number < minimum or number > maximum:
        raise TermsRejected(f"{name} is outside the pinned bound")
    return number


def _millis(value: Any, name: str) -> int:
    return _decimal(value, name, 1, (1 << 63) - 1)


def _fields(view: Mapping[str, Any], expected: frozenset[str]) -> dict[str, str]:
    fields = view.get("fields")
    if not isinstance(fields, dict):
        raise ProtocolError("signed field view required")
    result: dict[str, str] = {}
    for key, value in fields.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ProtocolError("signed fields are strings")
        result[key] = value
    if set(result) != expected:
        raise TermsRejected("signed fields differ from the native record kind")
    return result


def _hex_id(value: Any, name: str, *, allow_zero: bool = False) -> str:
    if not isinstance(value, str) or _HEX_ID.fullmatch(value) is None:
        raise ProtocolError(f"{name} must be a 32-byte lowercase hex id")
    if value == ZERO_ID and not allow_zero:
        raise TermsRejected(f"{name} must be a nonzero id")
    return value


@dataclass(frozen=True)
class PurchaseTerms:
    """One selected provider, one offer, and the pinned public workload."""

    route: str
    network_genesis: str
    provider_identity: str
    requester_identity: str
    offer_id: str
    artifact_digest: str
    input_digest: str
    seed: int
    dimension: int
    iterations: int
    max_active_ms: int
    max_atoms: int
    peer_id: int | None = None
    regtest: bool = False
    validity_ms: int = 3_600_000

    def __post_init__(self) -> None:
        if self.route not in ("local", "remote"):
            raise ValueError("route must be local or remote")
        if type(self.regtest) is not bool:
            raise ValueError("regtest must be a boolean")
        if type(self.validity_ms) is not int or not 1 <= self.validity_ms <= PRIVATE_VALIDITY_MAX_MS:
            raise ValueError("validity must fit the 24-hour private transport horizon")
        for name in ("network_genesis", "provider_identity", "requester_identity", "offer_id", "artifact_digest"):
            _identity(getattr(self, name), name)
        if self.provider_identity == self.requester_identity:
            raise ValueError("provider and requester identities must be distinct")
        digest = cpu_input_digest(self.seed, self.dimension, self.iterations)
        if self.input_digest != digest:
            raise ValueError("input digest must be the pinned public CPU input encoding")
        if self.route == "local" and self.peer_id is not None:
            raise ValueError("local route has no peer")
        if self.route == "remote":
            if type(self.peer_id) is not int or isinstance(self.peer_id, bool) or not 0 <= self.peer_id <= (1 << 63) - 1:
                raise ValueError("remote route requires an explicit peer id")
        QuoteRequest(
            self.offer_id, self.requester_identity, self.artifact_digest, self.input_digest,
            self.max_active_ms, self.max_atoms, 1,
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "route": self.route,
            "network_genesis": self.network_genesis,
            "provider_identity": self.provider_identity,
            "requester_identity": self.requester_identity,
            "offer_id": self.offer_id,
            "artifact_digest": self.artifact_digest,
            "input_digest": self.input_digest,
            "seed": self.seed,
            "dimension": self.dimension,
            "iterations": self.iterations,
            "max_active_ms": self.max_active_ms,
            "max_atoms": self.max_atoms,
            "peer_id": self.peer_id,
            "regtest": self.regtest,
            "validity_ms": self.validity_ms,
        }


class Journal:
    """Owner-only file of original ids and signed bytes."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self._temporary = self.path.with_name(self.path.name + ".tmp")
        self.data: dict[str, Any] = {
            "version": JOURNAL_VERSION,
            "records": {},
        }
        if self.path.exists() or self.path.is_symlink():
            self.data = self._load()

    def _load(self) -> dict[str, Any]:
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        try:
            descriptor = os.open(self.path, flags)
        except OSError as exc:
            raise BuyerError("journal must be a regular owner-only file") from exc
        with os.fdopen(descriptor, "rb") as handle:
            metadata = os.fstat(handle.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
                raise BuyerError("journal must be a regular owner-only file")
            if metadata.st_size > JOURNAL_BYTES:
                raise BuyerError("journal exceeds its size bound")
            raw = handle.read(JOURNAL_BYTES + 1)
        if len(raw) > JOURNAL_BYTES:
            raise BuyerError("journal exceeds its size bound")
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise BuyerError("journal is not the buyer JSON document") from exc
        if not isinstance(value, dict) or value.get("version") != JOURNAL_VERSION or not isinstance(value.get("records"), dict):
            raise BuyerError("journal version is not the current buyer document")
        return value

    def flush(self) -> None:
        payload = json.dumps(self.data, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(payload) > JOURNAL_BYTES:
            raise BuyerError("journal exceeds its size bound")
        if not self.path.parent.is_dir():
            raise BuyerError("journal directory must already exist")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        try:
            descriptor = os.open(self._temporary, flags, 0o600)
        except OSError as exc:
            raise BuyerError("journal temporary file must be a new regular file") from exc
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(self._temporary, self.path)
        os.chmod(self.path, 0o600)
        directory = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        if self.path.stat().st_mode & 0o077:
            raise BuyerError("journal must stay owner-only")


class Signer:
    """Signs one reviewed requester request. Implementations must not be a wallet."""

    def sign(self, request: Mapping[str, Any]) -> dict[str, Any]:
        raise NotImplementedError


class NativeToolSigner(Signer):
    """``btx-computenet-tool sign`` for requester records.

    Owner mandates and provider evidence are refused here. The tool's exit
    status is the decision; its stderr is not copied into the buyer error.
    """

    def __init__(self, tool: Path, manifest: Path):
        self.tool = Path(tool)
        self.manifest = Path(manifest)
        if not self.tool.is_absolute() or not self.manifest.is_absolute():
            raise BuyerError("signing tool and manifest paths must be absolute")

    def sign(self, request: Mapping[str, Any]) -> dict[str, Any]:
        kind = request.get("kind")
        if kind in PROVIDER_KINDS or kind in ("mandate", "revoke", "channel_hello"):
            raise BuyerError("buyer signer cannot create an owner or provider record")
        if kind not in SIGNER_KINDS:
            raise BuyerError("buyer signer kind is outside the requester purchase set")
        payload = json.dumps(dict(request), separators=(",", ":"), sort_keys=True).encode("utf-8")
        if len(payload) > 32 * 1024:
            raise BuyerError("signing request exceeds its bound")
        try:
            completed = subprocess.run(
                [str(self.tool), "sign", "--manifest", str(self.manifest)],
                input=payload, capture_output=True, timeout=30, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise BuyerError("native signing tool did not return a record") from exc
        if completed.returncode != 0 or len(completed.stdout) > 128 * 1024:
            raise BuyerError("native signing tool refused the request")
        try:
            view = json.loads(completed.stdout.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise BuyerError("native signing tool returned an unreadable record") from exc
        if not isinstance(view, dict):
            raise BuyerError("native signing tool returned an unreadable record")
        return view


class Buyer:
    """One journal, one provider, one pinned ``btx-cpu-matmul-v1`` job."""

    def __init__(self, client: ComputeNetClient, journal: Journal, signer: Signer, *,
                 now_ms: Callable[[], int] | None = None, ids: Callable[[], str] | None = None):
        self._client = client
        self._journal = journal
        self._signer = signer
        self._clock = now_ms or (lambda: time_ms())
        self._id_source = ids or (lambda: secrets.token_hex(32))
        self._last_now = 0

    @property
    def route(self) -> str:
        return str(self.terms["route"])

    @property
    def terms(self) -> dict[str, Any]:
        value = self._journal.data.get("terms")
        if not isinstance(value, dict):
            raise NotObserved("purchase terms")
        return value

    def require_regtest(self, regtest: bool) -> None:
        if type(regtest) is not bool or regtest != self.terms["regtest"]:
            raise TermsRejected("regtest selection must match the original purchase")

    def discover(self, page: PageRequest = PageRequest()) -> dict[str, Any]:
        """List one page of signed unexpired offers. This does not quote or reserve."""
        status = self._client.status()
        _require_closed(status)
        listed = self._client.list_offers(page)
        if listed.get("complete") is not False:
            raise ProtocolError("offer discovery is an incomplete page")
        records = listed.get("records")
        if not isinstance(records, list):
            raise ProtocolError("offer page is a list of records")
        accepted: list[dict[str, Any]] = []
        rejected = 0
        for record in records:
            if not isinstance(record, dict) or not isinstance(record.get("envelope_hex"), str):
                rejected += 1
                continue
            try:
                verified = self._verify(record["envelope_hex"])
                _require_live(verified, self._now())
            except (BuyerError, ProtocolError, ValueError):
                rejected += 1
                continue
            if verified.get("kind") != "offer" or verified.get("signer_role") != "provider":
                rejected += 1
                continue
            accepted.append(verified)
        cursor = listed.get("next_cursor", "")
        if cursor in (None, ""):
            cursor = ""
        elif not isinstance(cursor, str):
            raise ProtocolError("next cursor must be a string")
        else:
            _identity(cursor, "next_cursor")
        return {
            "complete": False,
            "automatic_spend_atoms": "0",
            "payment_confirmed": False,
            "records": accepted,
            "rejected": rejected,
            "next_cursor": cursor,
        }

    def request_quote(self, terms: PurchaseTerms) -> dict[str, Any]:
        self._bind(terms)
        status = self._status()
        if self._hex("quote"):
            view = self._reverify("quote")
            self._check_quote(view, live=True, request_id=self._bound_request_id())
            return self._summary("quote", {"request_id": self._bound_request_id()})
        attempt = self._journal.data.get("quote_attempt")
        if attempt == "unknown":
            raise OutcomeUnknown("local quote")
        if attempt == "rejected":
            raise TermsRejected("the quote was refused and will not be requested again")
        self._fetch_offer(status)
        if terms.route == "local":
            return self._local_quote()
        return self._remote_quote()

    def mandate_template(self) -> dict[str, Any]:
        """Fields the owner signs. This method does not sign or submit."""
        caps = self._journal.data.get("quote_caps")
        quote = self._journal.data["records"].get("quote") if isinstance(self._journal.data.get("records"), dict) else None
        if not isinstance(caps, dict) or not isinstance(quote, dict) or not quote.get("record_id"):
            raise NotObserved("quote")
        terms = self.terms
        return {
            "kind": "mandate",
            "signer": "owner",
            "buyer_signs_mandate": False,
            "genesis": terms["network_genesis"],
            "recipient": terms["provider_identity"],
            "fields": {
                "asset": "BTX",
                "max_active_ms": caps["max_active_ms"],
                "max_atoms": caps["max_atoms"],
                "provider_identity": terms["provider_identity"],
                "quote_id": quote["record_id"],
                "requester_identity": terms["requester_identity"],
                "slots": "1",
            },
            "owner_supplied": ["revocation_epoch", "sequence", "created_ms", "expires_ms"],
            "payment_confirmed": False,
        }

    def reserve(self, mandate_hex: str) -> dict[str, Any]:
        if not self._hex("quote"):
            raise NotObserved("quote")
        quote = self._reverify("quote")
        self._check_quote(quote, live=True, request_id=self._bound_request_id())
        try:
            supplied = SignedEnvelope(mandate_hex)
        except ValueError as exc:
            raise MandateRequired("owner mandate envelope") from exc
        verified = self._verify(supplied.envelope_hex)
        self._check_mandate(verified, quote, self._status())
        self._put_hex("mandate", supplied.envelope_hex, str(verified["record_id"]), replace=False)
        self._ensure_ids()
        self._ensure_signed("reservation", "reservation", self._reservation_fields(verified, quote))
        return self._submit_reservation()

    def submit_job(self) -> dict[str, Any]:
        self._require_hex("reservation")
        if not self._hex("job"):
            self._require_hold()
        quote = self._reverify("quote")
        self._check_quote(quote, live=False, request_id=self._bound_request_id())
        self._ensure_signed("job", "job", self._job_fields(quote))
        result = self._submit("job")
        return self._summary("job", {"submitted": True, "ready_observed": False, "payment_confirmed": False,
                                    "record_id": result.get("record_id", self._record("job").get("record_id"))})

    def observe_ready(self) -> dict[str, Any]:
        self._require_hex("job")
        lease_id = self._operation_ids()["lease_id"]
        matches = self._matching("ready", lambda view: _fields(view, READY_FIELDS).get("lease_id") == lease_id)
        if not matches:
            raise NotObserved("READY")
        if len(matches) != 1:
            raise TermsRejected("one READY record is required")
        ready = matches[0]
        self._check_ready(ready)
        if self.route == "local":
            self._check_lease_unstarted()
        self._put_hex("ready", str(ready["envelope_hex"]), str(ready["record_id"]), replace=False)
        return self._summary("ready", {"state": "READY", "active_ms": 0, "payment_confirmed": False})

    def sign_start(self) -> dict[str, Any]:
        if not self._hex("ready"):
            raise NotObserved("READY")
        ready = self._reverify("ready")
        self._check_ready(ready)
        if self.route == "local":
            self._check_lease_unstarted()
        ready_fields = _fields(ready, READY_FIELDS)
        ids = self._operation_ids()
        self._ensure_signed("start", "start", {
            "attempt_id": ids["attempt_id"],
            "job_id": ids["job_id"],
            "lease_id": ids["lease_id"],
            "meter_epoch": ready_fields["meter_epoch"],
            "ready_id": str(ready["record_id"]),
        })
        self._submit("start")
        return self._summary("start", {"payment_confirmed": False})

    def read_result(self) -> dict[str, Any]:
        self._require_hex("start")
        lease_id = self._operation_ids()["lease_id"]
        results = self._matching("result", lambda view: _fields(view, RESULT_FIELDS).get("lease_id") == lease_id)
        if len(results) != 1:
            raise NotObserved("result") if not results else TermsRejected("one result record is required")
        usages = self._matching("usage", lambda view: _fields(view, USAGE_FIELDS).get("lease_id") == lease_id)
        for view in usages:
            self._check_common(view, "usage", "provider")
            if view.get("recipient") != self.terms["requester_identity"]:
                raise TermsRejected("usage recipient is the requester")
        head = _usage_head(usages, self._operation_ids(), self._ready_fields(), self._quote_fields())
        _require_live(head, self._now())
        result = results[0]
        output = self._checked_output(result)
        replace = not self._hex("acceptance")
        if self._hex("usage") and self._record("usage").get("record_id") != head["record_id"]:
            if not replace or not _chain_extends(usages, str(self._record("usage")["record_id"]), str(head["record_id"])):
                raise TermsRejected("usage receipt already selected")
        self._put_hex("result", str(result["envelope_hex"]), str(result["record_id"]), replace=False)
        self._put_hex("usage", str(head["envelope_hex"]), str(head["record_id"]), replace=replace)
        usage_fields = _fields(head, USAGE_FIELDS)
        return self._summary("result", {
            "output_hex": output.hex(),
            "evaluation": "native_digest_correspondence",
            "accepted": False,
            "payment_confirmed": False,
            "cumulative_active_ms": usage_fields["cumulative_active_ms"],
            "cumulative_charge_atoms": usage_fields["cumulative_charge_atoms"],
            "receipt_id": head["record_id"],
        })

    def accept(self, expect_output: bytes) -> dict[str, Any]:
        if not isinstance(expect_output, (bytes, bytearray)) or isinstance(expect_output, memoryview) or len(expect_output) != OUTPUT_BYTES:
            raise TermsRejected("acceptance requires the pinned 32-byte output")
        pinned = bytes(expect_output)
        if not self._hex("result") or not self._hex("usage"):
            raise NotObserved("result")
        result = self._reverify("result")
        usage = self._reverify("usage")
        self._check_common(usage, "usage", "provider")
        if usage.get("recipient") != self.terms["requester_identity"]:
            raise TermsRejected("usage recipient is the requester")
        _require_live(usage, self._now())
        _check_usage_binding(usage, self._operation_ids(), self._ready_fields(), self._quote_fields())
        output = self._checked_output(result)
        if output != pinned:
            raise TermsRejected("result bytes differ from the pinned output")
        usage_fields = _fields(usage, USAGE_FIELDS)
        if self._hex("acceptance"):
            signed = _fields_of_request(self._record("acceptance"))
            if signed.get("receipt_id") != usage["record_id"] or signed.get("accepted_charge_atoms") != usage_fields["cumulative_charge_atoms"]:
                raise TermsRejected("original acceptance already persisted")
            dispatched = self._submit("acceptance")
            return self._acceptance_summary(dispatched, usage_fields)
        ids = self._operation_ids()
        self._ensure_signed("acceptance", "acceptance", {
            "accepted_active_ms": usage_fields["cumulative_active_ms"],
            "accepted_charge_atoms": usage_fields["cumulative_charge_atoms"],
            "attempt_id": ids["attempt_id"],
            "lease_id": ids["lease_id"],
            "receipt_id": str(usage["record_id"]),
        })
        dispatched = self._submit("acceptance")
        return self._acceptance_summary(dispatched, usage_fields)

    def cancel(self, reason: str) -> dict[str, Any]:
        if not isinstance(reason, str) or _TOKEN.fullmatch(reason) is None:
            raise TermsRejected("cancel reason must be one bounded token")
        ids = self._operation_ids()
        self._ensure_signed("cancel", "cancel", {
            "attempt_id": ids["attempt_id"],
            "lease_id": ids["lease_id"],
            "reason": reason,
        })
        self._submit("cancel")
        return self._summary("cancel", {"payment_confirmed": False})

    def reconnect(self, peer: int) -> dict[str, Any]:
        """Continue the journaled purchase over a new connection to the same provider."""
        if self.route != "remote":
            raise TermsRejected("local route has no peer")
        PurchaseTerms(**{**self.terms, "peer_id": peer})
        self._status()
        self._set_peer(peer)
        return self._summary("reconnect", {"peer_id": peer, "payment_confirmed": False})

    def show(self) -> dict[str, Any]:
        records = self._journal.data.get("records")
        persisted = sorted(name for name, value in records.items() if isinstance(value, dict) and value.get("envelope_hex")) if isinstance(records, dict) else []
        identifiers = self._journal.data.get("operation_ids") if isinstance(self._journal.data.get("operation_ids"), dict) else {}
        return {
            "terms_present": isinstance(self._journal.data.get("terms"), dict),
            "operation_ids": identifiers,
            "persisted_records": persisted,
            "quote_attempt": self._journal.data.get("quote_attempt", ""),
            "payment_confirmed": False,
        }

    def _acceptance_summary(self, dispatched: Mapping[str, Any], usage_fields: Mapping[str, str]) -> dict[str, Any]:
        if self.route == "local":
            settlement = self._client.settlement(self._operation_ids()["lease_id"])
            _require_unpaid(settlement, usage_fields["cumulative_charge_atoms"])
            observed = True
        else:
            observed = False
        return self._summary("acceptance", {
            "payment_confirmed": False,
            "obligation_observed": observed,
            "accepted_charge_atoms": usage_fields["cumulative_charge_atoms"],
            "accepted_active_ms": usage_fields["cumulative_active_ms"],
            "receipt_id": self._record("usage").get("record_id", ""),
            "delivery_confirmed": False if self.route == "remote" else dispatched.get("delivery_confirmed", False),
        })

    def _bind(self, terms: PurchaseTerms) -> None:
        current = self._journal.data.get("terms")
        incoming = terms.as_dict()
        if current is None:
            self._journal.data["terms"] = incoming
            self._journal.flush()
            return
        if {**current, "peer_id": None} != {**incoming, "peer_id": None}:
            raise TermsRejected("the journal already holds a different purchase")
        if current != incoming:
            self._set_peer(terms.peer_id)

    def _set_peer(self, peer: int | None) -> None:
        # The peer id names one live connection of the local node, not the
        # provider. The terms and every signed record keep the provider identity.
        self._journal.data["terms"]["peer_id"] = peer
        self._journal.flush()

    def _status(self) -> dict[str, Any]:
        status = self._client.status()
        _require_closed(status)
        if status.get("network_genesis") != self.terms["network_genesis"]:
            raise TermsRejected("node network must be the selected network")
        local_identity = status.get("provider_identity")
        if self.route == "local" and local_identity != self.terms["provider_identity"]:
            raise TermsRejected("local route uses the selected provider node")
        if self.route == "remote" and local_identity != self.terms["requester_identity"]:
            raise TermsRejected("remote route uses the requester node")
        return status

    def _fetch_offer(self, status: Mapping[str, Any]) -> dict[str, Any]:
        del status
        if self._hex("offer"):
            view = self._reverify("offer")
        else:
            fetched = self._client.get_offer(self.terms["offer_id"])
            if not isinstance(fetched.get("envelope_hex"), str):
                raise ProtocolError("offer response requires envelope bytes")
            view = self._verify(fetched["envelope_hex"])
            if view.get("record_id") != self.terms["offer_id"] or fetched.get("record_id") != self.terms["offer_id"]:
                raise TermsRejected("selected offer id is the fetched record")
        self._check_offer(view, live=True)
        self._put_hex("offer", str(view["envelope_hex"]), str(view["record_id"]), replace=False)
        if self.route == "local":
            capabilities = self._client.capabilities()
            if capabilities.get("worker_sha256") != self.terms["artifact_digest"]:
                raise TermsRejected("local worker digest must be the pinned artifact")
            profiles = capabilities.get("profiles")
            if not isinstance(profiles, list) or PUBLIC_PROFILE not in profiles:
                raise TermsRejected("local node must publish the pinned CPU profile")
        return view

    def _local_quote(self) -> dict[str, Any]:
        self._journal.data["quote_attempt"] = "unknown"
        self._journal.flush()
        request = self._quote_request()
        try:
            view = self._client.quote(request)
        except TransportError:
            raise
        try:
            if not isinstance(view.get("envelope_hex"), str):
                raise ProtocolError("quote response requires envelope bytes")
            verified = self._verify(view["envelope_hex"])
            if verified.get("record_id") != view.get("record_id"):
                raise ProtocolError("quote record id mismatch")
            self._check_quote(verified, live=True, request_id=ZERO_ID)
        except (BuyerError, ProtocolError, ValueError):
            self._journal.data["quote_attempt"] = "rejected"
            self._journal.flush()
            raise
        self._remember_quote(verified)
        return self._summary("quote", {"request_id": ZERO_ID})

    def _remote_quote(self) -> dict[str, Any]:
        self._ensure_signed("quote_request", "quote_request", self._quote_request().as_signed_fields())
        self._submit("quote_request")
        request_id = str(self._record("quote_request")["record_id"])
        matches = self._matching("quote", lambda view: _fields(view, QUOTE_FIELDS).get("request_id") == request_id)
        if not matches:
            raise NotObserved("quote")
        if len(matches) != 1:
            raise TermsRejected("one quote must bind the original request")
        try:
            self._check_quote(matches[0], live=True, request_id=request_id)
        except (BuyerError, ProtocolError, ValueError):
            self._journal.data["quote_attempt"] = "rejected"
            self._journal.flush()
            raise
        self._remember_quote(matches[0])
        return self._summary("quote", {"request_id": request_id, "delivery_confirmed": False})

    def _remember_quote(self, verified: Mapping[str, Any]) -> None:
        fields = _fields(verified, QUOTE_FIELDS)
        self._put_hex("quote", str(verified["envelope_hex"]), str(verified["record_id"]), replace=False)
        self._journal.data["quote_caps"] = {
            "max_active_ms": fields["max_active_ms"],
            "max_atoms": fields["max_atoms"],
            "price_atoms_per_hour": fields["price_atoms_per_hour"],
        }
        self._journal.data["quote_attempt"] = "complete"
        self._journal.flush()

    def _quote_request(self) -> QuoteRequest:
        terms = self.terms
        return QuoteRequest(
            terms["offer_id"], terms["requester_identity"], terms["artifact_digest"], terms["input_digest"],
            terms["max_active_ms"], terms["max_atoms"], 1,
        )

    def _bound_request_id(self) -> str:
        if self.route == "local":
            return ZERO_ID
        return str(self._record("quote_request")["record_id"])

    def _check_offer(self, view: Mapping[str, Any], *, live: bool) -> None:
        self._check_common(view, "offer", "provider")
        if view.get("recipient") != ZERO_ID:
            raise TermsRejected("public offer recipient is the zero id")
        fields = _fields(view, OFFER_FIELDS)
        self._check_profile(fields)
        if fields["asset"] != "BTX" or fields["egress_policy"] != "DENY" or fields["isolation_profile"] != PINNED_ISOLATION:
            raise TermsRejected("offer asset, egress, and isolation must match the pinned public profile")
        if not isinstance(fields["region"], str) or _TOKEN.fullmatch(fields["region"]) is None:
            raise TermsRejected("offer region must be a bounded token")
        if _hex_id(fields["policy_digest"], "policy_digest") != fields["policy_digest"]:
            raise TermsRejected("offer policy digest is required")
        duration = _decimal(fields["max_active_ms"], "max_active_ms", 1, 3_600_000)
        slots = _decimal(fields["capacity_slots"], "capacity_slots", 0, 32)
        price = _decimal(fields["price_atoms_per_hour"], "price_atoms_per_hour")
        if slots < 1 or duration < self.terms["max_active_ms"]:
            raise TermsRejected("offer capacity must cover one pinned slot and duration")
        if cumulative_atoms(price, self.terms["max_active_ms"]) > self.terms["max_atoms"]:
            raise TermsRejected("offer price exceeds the pinned atom cap")
        if live:
            _require_live(view, self._now())

    def _check_quote(self, view: Mapping[str, Any], *, live: bool, request_id: str) -> None:
        self._check_common(view, "quote", "provider")
        if view.get("recipient") != self.terms["requester_identity"]:
            raise TermsRejected("quote recipient is the requester")
        fields = _fields(view, QUOTE_FIELDS)
        self._check_profile(fields)
        if fields["asset"] != "BTX" or fields["slots"] != "1" or fields["fee_cap_atoms"] != "0":
            raise TermsRejected("quote asset, slot, and fee must be the pinned public terms")
        if fields["offer_id"] != self.terms["offer_id"] or fields["artifact_digest"] != self.terms["artifact_digest"]:
            raise TermsRejected("quote must bind the selected offer and artifact")
        if fields["input_digest"] != self.terms["input_digest"] or fields["requester_identity"] != self.terms["requester_identity"]:
            raise TermsRejected("quote must bind the requester and pinned input")
        if _hex_id(fields["request_id"], "request_id", allow_zero=True) != request_id:
            raise TermsRejected("quote must bind the original request id")
        if _decimal(fields["max_active_ms"], "max_active_ms", 1, 3_600_000) != self.terms["max_active_ms"]:
            raise TermsRejected("quote duration must equal the requested duration")
        price = _decimal(fields["price_atoms_per_hour"], "price_atoms_per_hour")
        cap = _decimal(fields["max_atoms"], "max_atoms")
        if str(cap) != fields["max_atoms"] or cap != cumulative_atoms(price, self.terms["max_active_ms"]) or cap > self.terms["max_atoms"]:
            raise TermsRejected("quote cap must be the exact cumulative price within the pinned ceiling")
        offer = self._reverify("offer")
        offer_fields = _fields(offer, OFFER_FIELDS)
        if fields["price_atoms_per_hour"] != offer_fields["price_atoms_per_hour"] or fields["policy_digest"] != offer_fields["policy_digest"]:
            raise TermsRejected("quote price and policy must match the selected offer")
        if _millis(fields["ready_deadline_ms"], "ready_deadline_ms") <= self._now():
            raise TermsRejected("quote ready deadline is still open")
        if live:
            _require_live(view, self._now())

    def _check_mandate(self, view: Mapping[str, Any], quote: Mapping[str, Any], status: Mapping[str, Any]) -> None:
        if view.get("kind") != "mandate" or view.get("signer_role") != "owner":
            raise MandateRequired("owner-signed mandate")
        self._check_network(view)
        _hex_id(view.get("sender"), "mandate sender")
        if view.get("recipient") != self.terms["provider_identity"]:
            raise TermsRejected("mandate recipient is the selected provider")
        fields = _fields(view, MANDATE_FIELDS)
        quote_fields = _fields(quote, QUOTE_FIELDS)
        if fields["asset"] != "BTX" or fields["slots"] != "1":
            raise TermsRejected("mandate asset and slot must equal the quote")
        if fields["provider_identity"] != self.terms["provider_identity"] or fields["requester_identity"] != self.terms["requester_identity"]:
            raise TermsRejected("mandate principals must equal the purchase")
        if fields["quote_id"] != quote.get("record_id"):
            raise TermsRejected("mandate must name the original quote")
        duration = _decimal(fields["max_active_ms"], "max_active_ms", 1, 3_600_000)
        cap = _decimal(fields["max_atoms"], "max_atoms")
        quote_duration = _decimal(quote_fields["max_active_ms"], "max_active_ms", 1, 3_600_000)
        quote_cap = _decimal(quote_fields["max_atoms"], "max_atoms")
        if duration != quote_duration or cap != quote_cap or duration != self.terms["max_active_ms"] or cap > self.terms["max_atoms"]:
            raise TermsRejected("mandate caps must equal the quoted caps")
        _decimal(fields["revocation_epoch"], "revocation_epoch")
        if self.route == "local":
            if status.get("owner_identity") != view.get("sender"):
                raise TermsRejected("mandate signer must be the provider's configured owner")
            if _decimal(status.get("owner_epoch"), "owner_epoch") != _decimal(fields["revocation_epoch"], "revocation_epoch"):
                raise TermsRejected("mandate epoch must match the provider")
        _require_live(view, self._now())

    def _check_ready(self, view: Mapping[str, Any]) -> None:
        self._check_common(view, "ready", "provider")
        if view.get("recipient") != self.terms["requester_identity"]:
            raise TermsRejected("READY recipient is the requester")
        fields = _fields(view, READY_FIELDS)
        ids = self._operation_ids()
        quote = self._quote_fields()
        if fields["lease_id"] != ids["lease_id"] or fields["attempt_id"] != ids["attempt_id"] or fields["job_id"] != ids["job_id"]:
            raise TermsRejected("READY must bind the original lease, attempt, and job")
        if fields["quote_id"] != self._record("quote").get("record_id") or fields["artifact_digest"] != self.terms["artifact_digest"]:
            raise TermsRejected("READY must bind the original quote and artifact")
        if fields["policy_digest"] != quote["policy_digest"] or fields["profile_id"] != PUBLIC_PROFILE:
            raise TermsRejected("READY profile and policy must stay pinned")
        if fields["sandbox_profile"] != PINNED_ISOLATION:
            raise TermsRejected("READY sandbox must be the pinned public isolation profile")
        _hex_id(fields["meter_epoch"], "meter_epoch")
        _require_live(view, self._now())

    def _checked_output(self, view: Mapping[str, Any]) -> bytes:
        self._check_common(view, "result", "provider")
        if view.get("recipient") != self.terms["requester_identity"]:
            raise TermsRejected("result recipient is the requester")
        fields = _fields(view, RESULT_FIELDS)
        ids = self._operation_ids()
        if fields["lease_id"] != ids["lease_id"] or fields["job_id"] != ids["job_id"] or fields["attempt_id"] != ids["attempt_id"]:
            raise TermsRejected("result must bind the original lease, job, and attempt")
        if fields["result_class"] != "BATCH_CPU" or fields["output_size_bytes"] != "32":
            raise TermsRejected("result must be the 32-byte public CPU output")
        _require_live(view, self._now())
        output = self._client.verified_result_bytes(SignedEnvelope(str(view["envelope_hex"])))
        if hashlib.sha256(output).hexdigest() != fields["output_digest"] or output.hex() != fields["output_hex"]:
            raise TermsRejected("result bytes, hex, and digest must match")
        return output

    def _check_lease_unstarted(self) -> None:
        lease = self._client.get_lease(self._operation_ids()["lease_id"])
        self._check_lease_identity(lease)
        if lease.get("state") != "READY":
            raise NotObserved("READY")
        if _decimal(lease.get("active_ms"), "active_ms", 0, 3_600_000) != 0 or lease.get("charged_atoms") != "0":
            raise TermsRejected("READY time is unbilled")

    def _require_hold(self) -> None:
        ids = self._operation_ids()
        if self.route == "local":
            lease = self._client.get_lease(ids["lease_id"])
            self._check_lease_identity(lease)
            if lease.get("state") not in ("HELD", "ACKNOWLEDGED"):
                raise NotObserved("reservation hold")
            if _decimal(lease.get("active_ms"), "active_ms", 0, 3_600_000) != 0 or lease.get("charged_atoms") != "0":
                raise TermsRejected("a hold is unbilled")
            if lease.get("job_id") not in (ZERO_ID, ids["job_id"]):
                raise TermsRejected("hold job id must still be unset or original")
            return
        lease_id = ids["lease_id"]
        matches = self._matching("lease_ack", lambda view: _fields(view, ACK_FIELDS).get("lease_id") == lease_id)
        if len(matches) != 1:
            raise NotObserved("lease acknowledgment")
        ack = matches[0]
        self._check_common(ack, "lease_ack", "provider")
        if ack.get("recipient") != self.terms["requester_identity"]:
            raise TermsRejected("lease acknowledgment recipient is the requester")
        fields = _fields(ack, ACK_FIELDS)
        if fields["lease_id"] != ids["lease_id"] or fields["attempt_id"] != ids["attempt_id"]:
            raise TermsRejected("lease acknowledgment must bind the original operation")
        if fields["quote_id"] != self._record("quote").get("record_id") or fields["profile_id"] != PUBLIC_PROFILE:
            raise TermsRejected("lease acknowledgment must keep the pinned profile and quote")
        if _decimal(fields["max_active_ms"], "max_active_ms", 1, 3_600_000) != self.terms["max_active_ms"]:
            raise TermsRejected("lease acknowledgment duration must equal the quote")

    def _check_lease_identity(self, lease: Mapping[str, Any]) -> None:
        ids = self._operation_ids()
        if lease.get("lease_id") != ids["lease_id"] or lease.get("quote_id") != self._record("quote").get("record_id"):
            raise TermsRejected("lease must keep the original lease and quote")
        if lease.get("attempt_id") != ids["attempt_id"] or lease.get("mandate_id") != self._record("mandate").get("record_id"):
            raise TermsRejected("lease must keep the original attempt and mandate")
        if lease.get("provider_identity") != self.terms["provider_identity"] or lease.get("requester_identity") != self.terms["requester_identity"]:
            raise TermsRejected("lease principals must stay pinned")

    def _reservation_fields(self, mandate: Mapping[str, Any], quote: Mapping[str, Any]) -> dict[str, str]:
        ids = self._operation_ids()
        return {
            "attempt_id": ids["attempt_id"],
            "idempotency_key": ids["idempotency_key"],
            "lease_id": ids["lease_id"],
            "mandate_id": str(mandate["record_id"]),
            "quote_id": str(quote["record_id"]),
        }

    def _job_fields(self, quote: Mapping[str, Any]) -> dict[str, str]:
        ids = self._operation_ids()
        fields = _fields(quote, QUOTE_FIELDS)
        return {
            "artifact_digest": self.terms["artifact_digest"],
            "attempt_id": ids["attempt_id"],
            "data_class": "PUBLIC",
            "input_digest": self.terms["input_digest"],
            "job_id": ids["job_id"],
            "lease_id": ids["lease_id"],
            "max_output_bytes": str(OUTPUT_BYTES),
            "policy_digest": fields["policy_digest"],
            "quote_id": str(quote["record_id"]),
            "runtime_profile": PUBLIC_PROFILE,
            "workload_dimension": str(self.terms["dimension"]),
            "workload_iterations": str(self.terms["iterations"]),
            "workload_seed": str(self.terms["seed"]),
        }

    def _submit_reservation(self) -> dict[str, Any]:
        if self.route == "remote":
            self._submit("mandate_send")
        result = self._submit("reservation")
        if self.route == "local":
            self._check_lease_identity(result)
            if result.get("state") not in ("HELD", "ACKNOWLEDGED"):
                raise TermsRejected("reservation remains a hold")
            if _decimal(result.get("active_ms"), "active_ms", 0, 3_600_000) != 0 or result.get("charged_atoms") != "0":
                raise TermsRejected("reservation is unbilled")
            duplicate = result.get("duplicate")
            if type(duplicate) is not bool:
                raise ProtocolError("reservation duplicate flag must be a boolean")
        return self._summary("reservation", {
            "lease_id": self._operation_ids()["lease_id"],
            "duplicate": result.get("duplicate") is True,
            "delivery_confirmed": False,
            "payment_confirmed": False,
        })

    def _submit(self, name: str) -> dict[str, Any]:
        if name == "mandate_send":
            envelope = SignedEnvelope(self._require_hex("mandate"))
            if self.route != "remote":
                raise BuyerError("local reserve carries the mandate in the reserve call")
            return self._check_remote(self._client.send_record(envelope, self._peer()), self._record("mandate"))
        if name == "quote_request":
            envelope = SignedEnvelope(self._require_hex("quote_request"))
            return self._check_remote(self._client.send_record(envelope, self._peer()), self._record("quote_request"))
        envelope = SignedEnvelope(self._require_hex(name))
        record = self._record(name)
        if self.route == "local":
            if name == "reservation":
                mandate = SignedEnvelope(self._require_hex("mandate"))
                return self._client.reserve(mandate, envelope)
            if name in ("job", "start"):
                result = self._client.start_job(envelope)
            elif name == "cancel":
                result = self._client.cancel_job(envelope)
            elif name == "acceptance":
                result = self._client.import_record(envelope)
            else:
                raise BuyerError("local submission kind is outside the purchase set")
            if result.get("record_id") != record.get("record_id"):
                raise TermsRejected("node record id must be the original operation")
            return result
        return self._check_remote(self._client.send_record(envelope, self._peer()), record)

    def _check_remote(self, result: Mapping[str, Any], record: Mapping[str, Any]) -> dict[str, Any]:
        if result.get("queued") is False:
            raise BuyerError("the node did not queue the record for this peer id; after a new connection run reconnect with its peer id, then repeat this command")
        if result.get("queued") is not True or result.get("delivery_confirmed") is not False:
            raise BuyerError("remote submission only records a local queue")
        if result.get("record_id") != record.get("record_id"):
            raise TermsRejected("queued record id must be the original operation")
        if type(result.get("duplicate")) is not bool:
            raise ProtocolError("queue duplicate flag must be a boolean")
        return dict(result)

    def _ensure_signed(self, name: str, kind: str, fields: dict[str, str]) -> None:
        if kind not in SIGNER_KINDS:
            raise BuyerError("refusing to sign outside the requester purchase set")
        record = self._record(name)
        if record.get("envelope_hex"):
            saved = record.get("signing_request")
            if not isinstance(saved, dict) or saved.get("kind") != kind or saved.get("fields") != fields:
                raise TermsRejected("original signed fields already persisted")
            if saved.get("recipient") != self.terms["provider_identity"] or saved.get("regtest") != self.terms["regtest"]:
                raise TermsRejected("original signed request already persisted")
            return
        if record.get("signing_request"):
            raise OutcomeUnknown(name)
        created, expires = self._expiry(kind)
        sequence = self._allocate_sequence()
        request = {
            "genesis": self.terms["network_genesis"],
            "kind": kind,
            "recipient": self.terms["provider_identity"],
            "sequence": sequence,
            "created_ms": created,
            "expires_ms": expires,
            "fields": fields,
            "regtest": self.terms["regtest"],
        }
        record["signing_request"] = request
        self._journal.flush()
        view = self._signer.sign(request)
        checked = self._check_signer(request, view)
        if record.get("envelope_hex"):
            raise OutcomeUnknown(name)
        record["envelope_hex"] = checked["envelope_hex"]
        record["record_id"] = checked["record_id"]
        self._journal.flush()

    def _check_signer(self, request: Mapping[str, Any], view: Mapping[str, Any]) -> dict[str, str]:
        if not isinstance(view, dict):
            raise TermsRejected("signer output must be an object")
        try:
            envelope = SignedEnvelope(str(view.get("envelope_hex")))
        except (TypeError, ValueError) as exc:
            raise TermsRejected("signer output requires canonical envelope bytes") from exc
        record_id = _hex_id(view.get("record_id"), "record_id")
        if view.get("kind") != request["kind"] or view.get("signer_role") != "requester":
            raise TermsRejected("signer output must be the requested requester record")
        if view.get("genesis") != request["genesis"] or view.get("recipient") != request["recipient"]:
            raise TermsRejected("signer output must keep the requested network and recipient")
        if view.get("sender") != self.terms["requester_identity"]:
            raise TermsRejected("signer output sender must be the requester")
        if _decimal(view.get("sequence"), "sequence", 1, (1 << 64) - 1) != request["sequence"]:
            raise TermsRejected("signer output must keep the original sequence")
        if _millis(view.get("created_ms"), "created_ms") != request["created_ms"] or _millis(view.get("expires_ms"), "expires_ms") != request["expires_ms"]:
            raise TermsRejected("signer output must keep the original expiry")
        if view.get("fields") != request["fields"]:
            raise TermsRejected("signer output fields must equal the reviewed request")
        return {"envelope_hex": envelope.envelope_hex, "record_id": record_id}

    def _allocate_sequence(self) -> int:
        # Another purchase of this identity may have used later numbers since the
        # last step, and the provider refuses a number that does not advance.
        current = _decimal(self._status().get("next_local_sequence"), "next_local_sequence", 1, (1 << 64) - 1)
        saved = self._journal.data.get("next_sequence")
        if saved is not None:
            current = max(current, _decimal(saved, "next_sequence", 1, (1 << 64) - 1))
        self._journal.data["next_sequence"] = current + 1
        return current

    def _expiry(self, kind: str) -> tuple[int, int]:
        created = self._now()
        expires = created + int(self.terms["validity_ms"])
        # A cancellation or an acceptance refers to a lease that already exists. It
        # is signed once and may be sent again after the quote has expired.
        bounds = () if kind in ("cancel", "acceptance") else ("quote", "mandate")
        for name in bounds:
            record = self._journal.data["records"].get(name)
            if isinstance(record, dict) and record.get("envelope_hex"):
                view = self._reverify(name)
                bound = _millis(view.get("expires_ms"), "expires_ms")
                if bound > created:
                    expires = min(expires, bound)
        if expires <= created or expires - created > PRIVATE_VALIDITY_MAX_MS:
            raise TermsRejected("signed expiry must fit the open quote or mandate")
        return created, expires

    def _ensure_ids(self) -> dict[str, str]:
        current = self._journal.data.get("operation_ids")
        if isinstance(current, dict):
            self._validate_ids(current)
            return current
        lease_id = self._fresh_id()
        attempt_id = self._fresh_id()
        job_id = self._fresh_id()
        identifiers = {
            "lease_id": lease_id,
            "attempt_id": attempt_id,
            "job_id": job_id,
            "idempotency_key": lease_id,
        }
        self._journal.data["operation_ids"] = identifiers
        self._journal.flush()
        return identifiers

    def _fresh_id(self) -> str:
        used = set(self._used_ids())
        for _ in range(8):
            value = self._id_source()
            _identity(value, "operation id")
            if value not in used:
                used.add(value)
                return value
        raise BuyerError("operation id source did not yield a fresh id")

    def _used_ids(self) -> list[str]:
        terms = self._journal.data.get("terms") if isinstance(self._journal.data.get("terms"), dict) else {}
        identifiers = self._journal.data.get("operation_ids") if isinstance(self._journal.data.get("operation_ids"), dict) else {}
        values = [terms.get("network_genesis"), terms.get("provider_identity"), terms.get("requester_identity"), terms.get("offer_id")]
        values.extend(identifiers.values())
        return [value for value in values if isinstance(value, str)]

    def _validate_ids(self, identifiers: Mapping[str, Any]) -> None:
        expected = ("lease_id", "attempt_id", "job_id", "idempotency_key")
        if set(identifiers) != set(expected):
            raise TermsRejected("original operation ids are incomplete")
        values = [_identity(str(identifiers[name]), name) for name in expected]
        if len(set(values)) != 3 or identifiers["idempotency_key"] != identifiers["lease_id"]:
            raise TermsRejected("idempotency key must be the original lease id")

    def _operation_ids(self) -> dict[str, str]:
        identifiers = self._journal.data.get("operation_ids")
        if not isinstance(identifiers, dict):
            raise NotObserved("operation ids")
        self._validate_ids(identifiers)
        return {key: str(value) for key, value in identifiers.items()}

    def _quote_fields(self) -> dict[str, str]:
        return _fields(self._reverify("quote"), QUOTE_FIELDS)

    def _ready_fields(self) -> dict[str, str]:
        return _fields(self._reverify("ready"), READY_FIELDS)

    def _matching(self, kind: str, predicate: Callable[[Mapping[str, Any]], bool]) -> list[dict[str, Any]]:
        source = "receipts" if self.route == "local" and kind != "quote" else "inbox"
        if kind == "quote":
            source = "inbox"
        matches: list[dict[str, Any]] = []
        seen: set[str] = set()
        lease_id = self._operation_ids()["lease_id"] if kind != "quote" else None
        for view in self._collect(source, kind, lease_id):
            if view.get("kind") != kind:
                continue
            record_id = str(view.get("record_id", ""))
            if record_id in seen:
                continue
            try:
                if predicate(view):
                    seen.add(record_id)
                    matches.append(view)
            except (BuyerError, ProtocolError, ValueError):
                continue
        return matches

    def _collect(self, source: str, kind: str, lease_id: str | None) -> list[dict[str, Any]]:
        cursor = ""
        seen_cursors: set[str] = set()
        found: list[dict[str, Any]] = []
        for _ in range(MAX_PAGES):
            if cursor in seen_cursors:
                raise ProtocolError("evidence cursor repeated")
            seen_cursors.add(cursor)
            page_request = PageRequest(64, cursor)
            if source == "inbox":
                page = self._client.list_messages("inbox", page_request)
                if page.get("evidence_only") is not True or page.get("payment_confirmed") is not False:
                    raise ProtocolError("mailbox remains evidence and unpaid")
            elif source == "receipts":
                page = self._client.list_receipts(self._operation_ids()["lease_id"], page_request)
            else:
                raise BuyerError("evidence source is inbox or receipts")
            if page.get("complete") is not False:
                raise ProtocolError("evidence pages stay incomplete")
            records = page.get("records")
            if not isinstance(records, list):
                raise ProtocolError("evidence page is a list")
            for record in records:
                if not isinstance(record, dict) or not isinstance(record.get("envelope_hex"), str):
                    continue
                # The inbox also holds earlier purchases. Verify only records that can match.
                fields = record.get("fields")
                if record.get("kind", kind) != kind:
                    continue
                if lease_id is not None and isinstance(fields, dict) and fields.get("lease_id", lease_id) != lease_id:
                    continue
                try:
                    verified = self._verify(record["envelope_hex"])
                except TermsRejected:
                    continue
                found.append(verified)
            next_cursor = page.get("next_cursor", "")
            if next_cursor in ("", None):
                return found
            if not isinstance(next_cursor, str):
                raise ProtocolError("evidence cursor must be a string")
            cursor = _identity(next_cursor, "next_cursor")
        raise ProtocolError("evidence page limit reached before the record")

    def _verify(self, envelope_hex: str) -> dict[str, Any]:
        verified = self._client.verify_receipt(SignedEnvelope(envelope_hex))
        if verified.get("signature_valid") is not True or verified.get("payment_confirmed") is not False:
            raise TermsRejected("native signature verification is required")
        if verified.get("envelope_hex") != envelope_hex:
            raise ProtocolError("verifier returned different bytes")
        _hex_id(verified.get("record_id"), "record_id")
        return verified

    def _reverify(self, name: str) -> dict[str, Any]:
        record = self._record(name)
        verified = self._verify(str(record["envelope_hex"]))
        if verified.get("record_id") != record.get("record_id"):
            raise TermsRejected("persisted record id differs from native verification")
        return verified

    def _put_hex(self, name: str, envelope_hex: str, record_id: str, *, replace: bool) -> None:
        record = self._record(name)
        current = record.get("envelope_hex")
        if current:
            if current == envelope_hex and record.get("record_id") == record_id:
                return
            if not replace:
                raise TermsRejected("original signed bytes already persisted")
        record["envelope_hex"] = envelope_hex
        record["record_id"] = record_id
        self._journal.flush()

    def _record(self, name: str) -> dict[str, Any]:
        records = self._journal.data["records"]
        value = records.get(name)
        if not isinstance(value, dict):
            value = {}
            records[name] = value
        return value

    def _hex(self, name: str) -> str:
        record = self._journal.data["records"].get(name)
        if isinstance(record, dict) and isinstance(record.get("envelope_hex"), str):
            return record["envelope_hex"]
        return ""

    def _require_hex(self, name: str) -> str:
        value = self._hex(name)
        if not value:
            raise NotObserved(name)
        return value

    def _peer(self) -> int:
        peer = self.terms["peer_id"]
        if type(peer) is not int or isinstance(peer, bool):
            raise TermsRejected("remote peer id is required")
        return peer

    def _check_common(self, view: Mapping[str, Any], kind: str, role: str) -> None:
        self._check_network(view)
        if view.get("kind") != kind or view.get("signer_role") != role:
            raise TermsRejected(f"{kind} signature role is required")
        if view.get("sender") != self.terms["provider_identity"]:
            raise TermsRejected(f"{kind} signer is the selected provider")

    def _check_network(self, view: Mapping[str, Any]) -> None:
        if view.get("genesis") != self.terms["network_genesis"]:
            raise TermsRejected("record network must be the selected network")

    def _check_profile(self, fields: Mapping[str, str]) -> None:
        if fields.get("profile_id") != PUBLIC_PROFILE or fields.get("runtime_profile") != PUBLIC_PROFILE:
            raise TermsRejected("profile must be the pinned public CPU engine")

    def _summary(self, name: str, extra: Mapping[str, Any] | None = None) -> dict[str, Any]:
        record = self._journal.data["records"].get(name, {})
        result: dict[str, Any] = {
            "operation": name,
            "record_id": record.get("record_id", "") if isinstance(record, dict) else "",
            "persisted": bool(isinstance(record, dict) and record.get("envelope_hex")),
            "payment_confirmed": False,
            "route": self.route,
            "offer_id": self.terms["offer_id"],
            "provider_identity": self.terms["provider_identity"],
        }
        identifiers = self._journal.data.get("operation_ids")
        if isinstance(identifiers, dict):
            result["lease_id"] = identifiers.get("lease_id", "")
            result["attempt_id"] = identifiers.get("attempt_id", "")
            result["job_id"] = identifiers.get("job_id", "")
        if extra:
            result.update(dict(extra))
        result["payment_confirmed"] = False
        return result

    def _now(self) -> int:
        current = self._clock()
        if type(current) is not int or isinstance(current, bool) or not 1 <= current <= (1 << 63) - 1:
            raise BuyerError("clock reading must be positive milliseconds")
        if self._last_now and current < self._last_now:
            raise BuyerError("clock rollback")
        self._last_now = current
        return current


def _require_closed(status: Mapping[str, Any]) -> None:
    if status.get("automatic_spend_atoms") != "0":
        raise BuyerError("automatic spend stays at zero")
    if status.get("wallet_authority_present") is not False:
        raise BuyerError("wallet authority stays absent")
    if status.get("settlement_qualified") is not False:
        raise BuyerError("settlement stays unqualified")


def _require_live(view: Mapping[str, Any], now: int) -> None:
    if view.get("currently_expired") is not False:
        raise TermsRejected("record must still be inside its signed lifetime")
    if _millis(view.get("expires_ms"), "expires_ms") <= now:
        raise TermsRejected("record expiry must still be in the future")


def _require_unpaid(settlement: Mapping[str, Any], amount: str) -> None:
    if settlement.get("status") != "PAYMENT_UNQUALIFIED" or settlement.get("payment_confirmed") is not False:
        raise TermsRejected("acceptance remains an unqualified obligation")
    if settlement.get("withdrawable") is not False or settlement.get("automatic_spend_atoms") != "0":
        raise TermsRejected("acceptance does not create a withdrawable balance")
    obligations = settlement.get("obligations")
    if not isinstance(obligations, list):
        raise NotObserved("accepted obligation")
    if amount == "0" and len(obligations) == 0:
        return
    if len(obligations) != 1:
        raise NotObserved("accepted obligation")
    obligation = obligations[0]
    if not isinstance(obligation, dict) or obligation.get("amount_atoms") != amount or obligation.get("status") not in (None, "ACCRUED_UNSETTLED"):
        raise TermsRejected("obligation amount must equal the accepted cumulative receipt")


def _fields_of_request(record: Mapping[str, Any]) -> dict[str, str]:
    request = record.get("signing_request")
    if not isinstance(request, dict) or not isinstance(request.get("fields"), dict):
        raise TermsRejected("original signing request is required")
    return dict(request["fields"])


_UINT64_MAX = (1 << 64) - 1


def _usage_head(records: list[dict[str, Any]], identifiers: Mapping[str, str], ready: Mapping[str, str], quote: Mapping[str, str]) -> dict[str, Any]:
    if not records:
        raise NotObserved("usage")
    ordered: dict[int, dict[str, Any]] = {}
    for view in records:
        fields = _check_usage_binding(view, identifiers, ready, quote)
        sequence = _decimal(fields["receipt_sequence"], "receipt_sequence", 1, 1_000_000)
        previous = ordered.get(sequence)
        if previous is not None and previous.get("record_id") != view.get("record_id"):
            raise TermsRejected("usage sequence must identify one receipt")
        ordered[sequence] = view
    sequences = sorted(ordered)
    if sequences != list(range(1, sequences[-1] + 1)):
        raise TermsRejected("usage chain must be contiguous from the first receipt")
    previous_id = ZERO_ID
    prev_active = 0
    prev_charge = 0
    prev_window_end = 0
    for sequence in sequences:
        view = ordered[sequence]
        fields = _fields(view, USAGE_FIELDS)
        if _hex_id(fields["prev_receipt_id"], "prev_receipt_id", allow_zero=True) != previous_id:
            raise TermsRejected("usage chain must link the previous receipt")
        active = _decimal(fields["cumulative_active_ms"], "cumulative_active_ms", 0, 3_600_000)
        charge = _decimal(fields["cumulative_charge_atoms"], "cumulative_charge_atoms")
        window_start = _decimal(fields["window_start_ns"], "window_start_ns", 0, _UINT64_MAX)
        window_end = _decimal(fields["window_end_ns"], "window_end_ns", 0, _UINT64_MAX)
        if sequence > 1 and (active < prev_active or charge < prev_charge):
            raise TermsRejected("usage cumulative counters must be monotonic")
        if sequence > 1 and window_start < prev_window_end:
            raise TermsRejected("usage windows must not overlap or move backward")
        prev_active = active
        prev_charge = charge
        prev_window_end = window_end
        previous_id = str(view["record_id"])
    return ordered[sequences[-1]]


def _check_usage_binding(view: Mapping[str, Any], identifiers: Mapping[str, str], ready: Mapping[str, str], quote: Mapping[str, str]) -> dict[str, str]:
    if view.get("kind") != "usage":
        raise TermsRejected("usage record required")
    fields = _fields(view, USAGE_FIELDS)
    if fields["lease_id"] != identifiers["lease_id"] or fields["attempt_id"] != identifiers["attempt_id"] or fields["job_id"] != identifiers["job_id"]:
        raise TermsRejected("usage must bind the original operation")
    if fields["quote_id"] != ready["quote_id"]:
        raise TermsRejected("usage must bind the original quote")
    if fields["profile_id"] != PUBLIC_PROFILE or fields["meter_epoch"] != ready["meter_epoch"]:
        raise TermsRejected("usage profile and meter epoch must stay pinned")
    active = _decimal(fields["cumulative_active_ms"], "cumulative_active_ms", 0, 3_600_000)
    charge = _decimal(fields["cumulative_charge_atoms"], "cumulative_charge_atoms")
    price = _decimal(quote["price_atoms_per_hour"], "price_atoms_per_hour")
    duration = _decimal(quote["max_active_ms"], "max_active_ms", 1, 3_600_000)
    cap = _decimal(quote["max_atoms"], "max_atoms")
    if active > duration or charge > cap or charge != cumulative_atoms(price, active):
        raise TermsRejected("usage charge must be the exact cumulative price inside the quote")
    if _decimal(fields["window_end_ns"], "window_end_ns", 0, _UINT64_MAX) < _decimal(fields["window_start_ns"], "window_start_ns", 0, _UINT64_MAX):
        raise TermsRejected("usage window must move forward")
    _hex_id(fields["evidence_digest"], "evidence_digest")
    return fields


def _chain_extends(records: list[dict[str, Any]], previous: str, head: str) -> bool:
    identifiers = {str(record.get("record_id")): record for record in records}
    cursor = head
    seen: set[str] = set()
    while cursor and cursor not in seen:
        if cursor == previous:
            return True
        seen.add(cursor)
        view = identifiers.get(cursor)
        if view is None:
            return False
        cursor = _fields(view, USAGE_FIELDS)["prev_receipt_id"]
    return False


def time_ms() -> int:
    import time
    value = time.time_ns() // 1_000_000
    if value <= 0:
        raise BuyerError("clock reading must be positive milliseconds")
    return value
