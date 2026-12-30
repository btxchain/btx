# Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
"""Typed, bounded local RPC client for the native ComputeNet service.

This client is an owner/requester tool. It must never be placed inside a worker
sandbox or receive a wallet cookie on behalf of an untrusted compute provider.
The native service verifies canonical CryptoCore signatures. JSON is only an
RPC transport representation and is never signed or treated as spend authority.

The method list below is the native registry. Purchase orchestration is
buyer.py; it calls these methods and does not add a wallet or generic RPC.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat
import threading
from typing import Any, Protocol, TypeAlias
import urllib.error
import urllib.parse
import urllib.request


Json: TypeAlias = None | bool | int | str | list["Json"] | dict[str, "Json"]
Object: TypeAlias = Mapping[str, Json]
PROTOCOL_VERSION = 1
MAX_REQUEST_BYTES = 512 * 1024
# A legal page can contain 64 envelopes of 32 KiB, expanded to hex, plus a
# decoded field view. Keep the response finite without rejecting that page.
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_ENVELOPE_BYTES = 32 * 1024
MAX_JSON_DEPTH = 16
MAX_ATOMS = 2_100_000_000_000_000
MAX_ACTIVE_MS = 7 * 24 * 3_600_000


class Method(str, Enum):
    STATUS = "getcomputenetstatus"
    CAPABILITIES = "getcomputenetcapabilities"
    LIST_OFFERS = "listcomputenetoffers"
    GET_OFFER = "getcomputenetoffer"
    QUOTE = "quotecomputenetlease"
    SET_POLICY = "setcomputenetpolicy"
    GET_POLICY = "getcomputenetpolicy"
    RESERVE = "reservecomputenetlease"
    GET_LEASE = "getcomputenetlease"
    START_JOB = "startcomputenetjob"
    CANCEL_JOB = "cancelcomputenetjob"
    GET_JOB = "getcomputenetjob"
    LIST_RECEIPTS = "listcomputenetreceipts"
    VERIFY_RECEIPT = "verifycomputenetreceipt"
    SETTLEMENT = "getcomputenetsettlementstatus"
    IMPORT_RECORD = "importcomputenetrecord"
    PUBLISH_OFFER = "publishcomputenetoffer"
    SEND_RECORD = "sendcomputenetrecord"
    LIST_MESSAGES = "listcomputenetmessages"
    PAUSE_LEASE = "pausecomputenetlease"
    RESUME_LEASE = "resumecomputenetlease"
    CHECKPOINT = "checkpointcomputenetledger"
    PAY_OBLIGATION = "paycomputenetobligation"


class ComputeNetError(RuntimeError):
    """Base error, with no automatic retry or hidden mock fallback."""


class TransportError(ComputeNetError):
    """The outcome may be unknown; reconcile the original ID before retrying."""


class ProtocolError(ComputeNetError):
    """The local node returned an invalid or unsupported RPC representation."""


class RPCError(ComputeNetError):
    def __init__(self, code: int, message: str, data: Json = None):
        self.code = code
        self.message = message
        self.data = data
        # Do not stringify remote data: it may contain credentials or payloads.
        super().__init__(f"ComputeNet RPC error {code}")


@dataclass(frozen=True)
class SignedEnvelope:
    """Opaque canonical native envelope; structural checks are not verification."""

    envelope_hex: str

    def __post_init__(self) -> None:
        value = self.envelope_hex
        if not isinstance(value, str) or not value or len(value) > 2 * MAX_ENVELOPE_BYTES:
            raise ValueError("bounded canonical envelope hexadecimal text required")
        if len(value) % 2 or re.fullmatch(r"[0-9a-f]+", value) is None:
            raise ValueError("envelope must be even-length lowercase hexadecimal")


@dataclass(frozen=True)
class PageRequest:
    limit: int = 32
    cursor: str = ""

    def __post_init__(self) -> None:
        if type(self.limit) is not int or not 1 <= self.limit <= 64:
            raise ValueError("page limit must be an integer from 1 through 64")
        if not isinstance(self.cursor, str):
            raise ValueError("pagination cursor must be an empty string or exact record ID")
        if self.cursor:
            _identity(self.cursor, "pagination cursor")

    def as_object(self) -> dict[str, Json]:
        result: dict[str, Json] = {"limit": self.limit}
        if self.cursor:
            result["cursor"] = self.cursor
        return result


def _identity(value: str, name: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None or value == "0" * 64:
        raise ValueError(f"{name} requires a nonzero lowercase 32-byte identity")
    return value


def _integer(value: int, maximum: int, name: str, minimum: int = 0) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{name} is outside its exact integer bound")
    return value


@dataclass(frozen=True)
class QuoteRequest:
    offer_id: str
    requester_identity: str
    artifact_digest: str
    input_digest: str
    max_active_ms: int
    max_atoms: int
    slots: int = 1

    def as_object(self) -> dict[str, Json]:
        return {"offer_id": _identity(self.offer_id, "offer_id"),
                "requester_identity": _identity(self.requester_identity, "requester_identity"),
                "artifact_digest": _identity(self.artifact_digest, "artifact_digest"),
                "input_digest": _identity(self.input_digest, "input_digest"),
                "max_active_ms": _integer(self.max_active_ms, 3_600_000, "max_active_ms", 1),
                "max_atoms": str(_integer(self.max_atoms, 2_100_000_000_000_000, "max_atoms")),
                "slots": _integer(self.slots, 1, "slots", 1)}

    def as_signed_fields(self) -> dict[str, str]:
        """Fields for kind quote_request; the signer supplies the requester ID."""
        value = self.as_object()
        return {key: str(item) for key, item in value.items() if key != "requester_identity"}


@dataclass(frozen=True)
class ProviderPolicy:
    hosting_enabled: bool = False
    draining: bool = False
    capacity_slots: int = 0
    per_requester_slots: int = 1
    max_active_ms: int = 3_600_000
    price_atoms_per_hour: int = 0
    region: str = "UNSPECIFIED"

    def as_object(self) -> dict[str, Json]:
        if type(self.hosting_enabled) is not bool or type(self.draining) is not bool:
            raise ValueError("hosting and draining require booleans")
        capacity = _integer(self.capacity_slots, 32, "capacity_slots")
        if self.hosting_enabled and capacity == 0:
            raise ValueError("hosting requires positive operator capacity")
        if not isinstance(self.region, str) or re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", self.region) is None:
            raise ValueError("bounded region token required")
        return {"hosting_enabled": self.hosting_enabled, "draining": self.draining,
                "capacity_slots": capacity,
                "per_requester_slots": _integer(self.per_requester_slots, 32, "per_requester_slots", 1),
                "max_active_ms": _integer(self.max_active_ms, 3_600_000, "max_active_ms", 1),
                "price_atoms_per_hour": str(_integer(self.price_atoms_per_hour, 2_100_000_000_000_000, "price_atoms_per_hour")),
                "region": self.region}


class Transport(Protocol):
    def request(self, method: Method, request: Object) -> dict[str, Json]:
        """Submit one native method with exactly one positional object."""


def _check_json(value: Any, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise ValueError("JSON nesting limit exceeded")
    if value is None or type(value) in (bool, int, str):
        if type(value) is int and not -(1 << 63) <= value < (1 << 64):
            raise ValueError("JSON integer outside 64-bit transport range")
        return
    if isinstance(value, Mapping):
        if len(value) > 128 or any(not isinstance(key, str) for key in value):
            raise ValueError("bounded string-keyed JSON object required")
        for item in value.values():
            _check_json(item, depth + 1)
        return
    if type(value) is list:
        if len(value) > 1024:
            raise ValueError("JSON array limit exceeded")
        for item in value:
            _check_json(item, depth + 1)
        return
    raise ValueError("floats and non-JSON values are prohibited")


def _unique_object(pairs: Sequence[tuple[str, Json]]) -> dict[str, Json]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ProtocolError("duplicate JSON key")
        result[key] = value
    return result


def _reject_fraction(value: str) -> None:
    raise ProtocolError("fractional/nonfinite JSON number")


def _parse(data: bytes, request_id: str) -> dict[str, Json]:
    if len(data) > MAX_RESPONSE_BYTES:
        raise ProtocolError("response exceeds size limit")
    try:
        reply = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object,
                           parse_float=_reject_fraction, parse_constant=_reject_fraction)
        _check_json(reply)
    except (UnicodeError, ValueError, TypeError, RecursionError) as exc:
        raise ProtocolError("malformed bounded JSON response") from exc
    if not isinstance(reply, dict) or reply.get("id") != request_id:
        raise ProtocolError("response correlation ID mismatch")
    if reply.get("jsonrpc", "2.0") != "2.0":
        raise ProtocolError("unsupported JSON-RPC version")
    error = reply.get("error")
    if error is not None:
        if not isinstance(error, dict) or type(error.get("code")) is not int or not isinstance(error.get("message"), str):
            raise ProtocolError("malformed RPC error")
        raise RPCError(error["code"], error["message"], error.get("data"))
    result = reply.get("result")
    if not isinstance(result, dict):
        raise ProtocolError("ComputeNet result must be an object")
    if type(result.get("protocol_version")) is not int or result["protocol_version"] != PROTOCOL_VERSION:
        raise ProtocolError("unsupported or absent native ComputeNet protocol version")
    return result


def read_cookie(path: Path) -> str:
    """Read a private local RPC cookie without exposing it in command arguments."""
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        raise TransportError("secure cookie-file import requires POSIX O_NOFOLLOW")
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
        with os.fdopen(descriptor, "rb") as handle:
            metadata = os.fstat(handle.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
                raise TransportError("RPC cookie must be an owner-only regular file")
            data = handle.read(4097)
        if len(data) > 4096:
            raise TransportError("RPC cookie exceeds limit")
        cookie = data.decode("ascii").strip()
        if not cookie or ":" not in cookie or any(ord(char) < 33 or ord(char) > 126 for char in cookie):
            raise TransportError("invalid RPC cookie representation")
        return cookie
    except (OSError, UnicodeError) as exc:
        raise TransportError("cannot read private local RPC cookie") from exc


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        raise TransportError("RPC redirects are prohibited")


class LocalHTTPTransport:
    """Explicit loopback-only RPC, no redirects, proxies, retry, or wallet calls.

    Use a loopback SSH tunnel for a node on a separate machine. A local cookie
    is node RPC authority; restricting this client is not a server-side access
    control boundary. Keep owner credentials out of applications that do not
    have owner authority, and configure native owner principal allowlists.
    """

    def __init__(self, endpoint: str, cookie_file: Path, *, timeout: float = 10.0):
        parsed = urllib.parse.urlsplit(endpoint)
        try:
            address = ipaddress.ip_address(parsed.hostname or "")
            port = parsed.port
        except ValueError as exc:
            raise ValueError("numeric loopback endpoint required") from exc
        if parsed.scheme not in ("http", "https") or not address.is_loopback:
            raise ValueError("RPC endpoint must use HTTP(S) on numeric loopback")
        if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
            raise ValueError("credentials, wallet path, query, and fragment are prohibited in RPC URL")
        if port is None or not 1 <= port <= 65535:
            raise ValueError("explicit local RPC port required")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 120:
            raise ValueError("timeout must be positive and no more than 120 seconds")
        self._endpoint = endpoint
        self._cookie_file = Path(cookie_file)
        self._timeout = float(timeout)
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        self._prefix = secrets.token_hex(16)
        self._counter = 0
        self._lock = threading.Lock()

    def request(self, method: Method, request: Object) -> dict[str, Json]:
        # Enum conversion enforces an allowlist even when a caller ignores type hints.
        method = Method(method)
        if not isinstance(request, Mapping):
            raise ValueError("one JSON object request is required")
        _check_json(request)
        with self._lock:
            self._counter += 1
            request_id = f"{self._prefix}-{self._counter}"
        payload = json.dumps({"jsonrpc": "2.0", "id": request_id,
                              "method": method.value, "params": [dict(request)]},
                             separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        if len(payload) > MAX_REQUEST_BYTES:
            raise ValueError("request exceeds byte limit")
        cookie = read_cookie(self._cookie_file)
        authorization = base64.b64encode(cookie.encode("ascii")).decode("ascii")
        http_request = urllib.request.Request(self._endpoint, data=payload, method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json", "Authorization": f"Basic {authorization}"})
        try:
            try:
                response = self._opener.open(http_request, timeout=self._timeout)
            except urllib.error.HTTPError as exc:
                # BTX may send a JSON-RPC error using HTTP 4xx/5xx. Parse its bounded
                # envelope but never follow a redirect or retry an ambiguous mutation.
                if 300 <= exc.code < 400:
                    raise TransportError("RPC redirects are prohibited") from None
                response = exc
            with response:
                data = response.read(MAX_RESPONSE_BYTES + 1)
            return _parse(data, request_id)
        except (OSError, urllib.error.URLError) as exc:
            raise TransportError("local RPC transport failed; reconcile original IDs before retrying") from exc


class ComputeNetClient:
    """Allowlisted typed methods; requests are the native method's object schema."""

    def __init__(self, transport: Transport):
        self._transport = transport

    def _invoke(self, method: Method, request: Object | None = None) -> dict[str, Json]:
        value: Object = {} if request is None else request
        if not isinstance(value, Mapping):
            raise ValueError("one JSON object request is required")
        _check_json(value)
        return self._transport.request(method, value)

    def status(self) -> dict[str, Json]:
        return self._invoke(Method.STATUS)

    def capabilities(self) -> dict[str, Json]:
        return self._invoke(Method.CAPABILITIES)

    def list_offers(self, page: PageRequest = PageRequest()) -> dict[str, Json]:
        return self._invoke(Method.LIST_OFFERS, page.as_object())

    def get_offer(self, offer_id: str) -> dict[str, Json]:
        return self._invoke(Method.GET_OFFER, {"offer_id": _identity(offer_id, "offer_id")})

    def quote(self, request: QuoteRequest) -> dict[str, Json]:
        return self._invoke(Method.QUOTE, request.as_object())

    def set_policy(self, request: ProviderPolicy) -> dict[str, Json]:
        return self._invoke(Method.SET_POLICY, request.as_object())

    def get_policy(self) -> dict[str, Json]:
        return self._invoke(Method.GET_POLICY)

    def reserve(self, mandate: SignedEnvelope, reservation: SignedEnvelope) -> dict[str, Json]:
        return self._invoke(Method.RESERVE, {"mandate_hex": mandate.envelope_hex, "reservation_hex": reservation.envelope_hex})

    def get_lease(self, lease_id: str) -> dict[str, Json]:
        return self._invoke(Method.GET_LEASE, {"lease_id": _identity(lease_id, "lease_id")})

    def start_job(self, record: SignedEnvelope) -> dict[str, Json]:
        return self._invoke(Method.START_JOB, {"envelope_hex": record.envelope_hex})

    def cancel_job(self, record: SignedEnvelope) -> dict[str, Json]:
        return self._invoke(Method.CANCEL_JOB, {"envelope_hex": record.envelope_hex})

    def get_job(self, job_id: str) -> dict[str, Json]:
        return self._invoke(Method.GET_JOB, {"job_id": _identity(job_id, "job_id")})

    def list_receipts(self, lease_id: str, page: PageRequest = PageRequest()) -> dict[str, Json]:
        return self._invoke(Method.LIST_RECEIPTS, {"lease_id": _identity(lease_id, "lease_id"), **page.as_object()})

    def verify_receipt(self, record: SignedEnvelope) -> dict[str, Json]:
        return self._invoke(Method.VERIFY_RECEIPT, {"envelope_hex": record.envelope_hex})

    def verified_result_bytes(self, record: SignedEnvelope) -> bytes:
        """Use native CryptoCore verification; a digest does not prove correct work."""
        result = self.verify_receipt(record)
        if result.get("kind") != "result" or result.get("signature_valid") is not True or result.get("output_digest_valid") is not True:
            raise ProtocolError("native signature and output digest verification are required")
        fields = result.get("fields")
        if not isinstance(fields, Mapping) or fields.get("output_size_bytes") != "32" or fields.get("result_class") != "BATCH_CPU":
            raise ProtocolError("unsupported native result profile or size")
        value = fields.get("output_hex")
        if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
            raise ProtocolError("bounded canonical CPU result bytes required")
        return bytes.fromhex(value)

    def settlement(self, lease_id: str) -> dict[str, Json]:
        return self._invoke(Method.SETTLEMENT, {"lease_id": _identity(lease_id, "lease_id")})

    def import_record(self, record: SignedEnvelope) -> dict[str, Json]:
        return self._invoke(Method.IMPORT_RECORD, {"envelope_hex": record.envelope_hex})

    def publish_offer(self) -> dict[str, Json]:
        return self._invoke(Method.PUBLISH_OFFER)

    def send_record(self, record: SignedEnvelope, peer_id: int) -> dict[str, Json]:
        """Durably queue local signed bytes; queued is not delivery confirmation."""
        return self._invoke(Method.SEND_RECORD, {"envelope_hex": record.envelope_hex,
            "peer_id": _integer(peer_id, (1 << 63) - 1, "peer_id")})

    def list_messages(self, direction: str = "inbox", page: PageRequest = PageRequest()) -> dict[str, Json]:
        """Read authenticated evidence; receiving it does not accept usage."""
        if direction not in ("inbox", "outbox"):
            raise ValueError("message direction must be inbox or outbox")
        return self._invoke(Method.LIST_MESSAGES, {"direction": direction, **page.as_object()})


def cumulative_atoms(rate_atoms_per_hour: int, active_ms: int) -> int:
    """Display-side check only; native accepted usage remains authoritative."""
    _integer(rate_atoms_per_hour, MAX_ATOMS, "rate_atoms_per_hour")
    _integer(active_ms, MAX_ACTIVE_MS, "active_ms")
    amount = (rate_atoms_per_hour * active_ms + 1_800_000) // 3_600_000
    return _integer(amount, MAX_ATOMS, "cumulative charge")
